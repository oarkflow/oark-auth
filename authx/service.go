package authx

import (
	"context"
	"errors"
	"strings"
	"time"
)

type ServiceConfig struct {
	DefaultTenantID       string
	JITProvisioning       bool
	AutoLinkVerifiedEmail bool
	AutoLinkProviders     []string
	DefaultRoles          []string
	DefaultScopes         []string
	DefaultPermissions    []string
}

type LoginResult struct {
	Principal    Principal
	Session      Session
	SessionToken string
	CSRFToken    string
	Tokens       TokenPair
	User         User
	Membership   Membership
}

type Service struct {
	Store      Store
	Providers  *ProviderRegistry
	Sessions   *SessionManager
	Tokens     *TokenManager
	APIKeys    *APIKeyManager
	Authorizer *Authorizer
	Audit      *AuditLogger
	Config     ServiceConfig
	Now        func() time.Time
}

func NewService(store Store, providers *ProviderRegistry, sessions *SessionManager, tokens *TokenManager, apiKeys *APIKeyManager, authorizer *Authorizer, audit *AuditLogger, cfg ServiceConfig) (*Service, error) {
	if store == nil || providers == nil || sessions == nil || tokens == nil || apiKeys == nil || authorizer == nil {
		return nil, ErrInvalidInput
	}
	return &Service{Store: store, Providers: providers, Sessions: sessions, Tokens: tokens, APIKeys: apiKeys, Authorizer: authorizer, Audit: audit, Config: cfg, Now: time.Now}, nil
}

func (s *Service) TenantID(value string) string {
	if value != "" {
		return value
	}
	return s.Config.DefaultTenantID
}

func (s *Service) LoginCredential(ctx context.Context, providerID string, req CredentialRequest, deviceID string) (LoginResult, error) {
	req.TenantID = s.TenantID(req.TenantID)
	p, ok := s.Providers.Get(providerID)
	if !ok {
		return LoginResult{}, ErrProviderDisabled
	}
	provider, ok := p.(CredentialProvider)
	if !ok {
		return LoginResult{}, ErrNotSupported
	}
	identity, err := provider.VerifyCredential(ctx, req)
	if err != nil {
		s.auditAuth(req.TenantID, "", "login_failed", providerID, req.IP, req.UserAgent, err)
		return LoginResult{}, err
	}
	return s.CompleteIdentityLogin(ctx, identity, req.TenantID, req.IP, req.UserAgent, deviceID)
}

func (s *Service) CompleteInteractive(ctx context.Context, providerID string, req CallbackRequest, deviceID string) (LoginResult, error) {
	p, ok := s.Providers.Get(providerID)
	if !ok {
		return LoginResult{}, ErrProviderDisabled
	}
	provider, ok := p.(InteractiveProvider)
	if !ok {
		return LoginResult{}, ErrNotSupported
	}
	identity, err := provider.Complete(ctx, req)
	tenantID := req.TenantID
	if identity.LoginTenantID != "" {
		if tenantID != "" && tenantID != identity.LoginTenantID {
			err = ErrProviderMismatch
		} else {
			tenantID = identity.LoginTenantID
		}
	}
	tenantID = s.TenantID(tenantID)
	if err != nil {
		s.auditAuth(tenantID, "", "login_failed", providerID, req.IP, req.UserAgent, err)
		return LoginResult{}, err
	}
	return s.CompleteIdentityLogin(ctx, identity, tenantID, req.IP, req.UserAgent, deviceID)
}

func (s *Service) CompleteIdentityLogin(ctx context.Context, identity ExternalIdentity, tenantID, ip, userAgent, deviceID string) (LoginResult, error) {
	tenantID = s.TenantID(tenantID)
	if tenantID == "" || identity.ProviderID == "" || identity.ProviderSubject == "" {
		return LoginResult{}, ErrInvalidInput
	}
	now := s.Now().UTC()
	var user User
	linked, err := s.Store.GetExternalIdentity(ctx, identity.ProviderID, identity.Issuer, identity.ProviderSubject)
	switch {
	case err == nil:
		user, err = s.Store.GetUser(ctx, linked.UserID)
		if err != nil {
			return LoginResult{}, err
		}
	case !errors.Is(err, ErrCredentialNotFound):
		return LoginResult{}, err
	default:
		user, err = s.resolveUnlinkedIdentity(ctx, identity)
		if err != nil {
			return LoginResult{}, err
		}
		identity.ID, _ = RandomToken(18)
		identity.UserID = user.ID
		identity.LoginTenantID = "" // interactive state is not durable identity data
		identity.CreatedAt, identity.UpdatedAt = now, now
		if err := s.Store.LinkExternalIdentity(ctx, identity); err != nil {
			return LoginResult{}, err
		}
	}
	if user.Status != UserActive {
		return LoginResult{}, ErrUserDisabled
	}
	membership, err := s.Store.GetMembership(ctx, user.ID, tenantID)
	if err != nil {
		if !s.Config.JITProvisioning {
			return LoginResult{}, ErrAuthorization
		}
		membership = Membership{UserID: user.ID, TenantID: tenantID, Status: UserActive, Roles: append([]string(nil), s.Config.DefaultRoles...), Scopes: append([]string(nil), s.Config.DefaultScopes...), Permissions: append([]string(nil), s.Config.DefaultPermissions...), EntitlementVersion: 1, TenantPolicyVersion: 1, CreatedAt: now, UpdatedAt: now}
		if err := s.Store.UpsertMembership(ctx, membership); err != nil {
			return LoginResult{}, err
		}
	}
	if membership.Status != UserActive {
		return LoginResult{}, ErrUserDisabled
	}
	principal := Principal{
		SubjectID: user.ID, TenantID: tenantID,
		Roles: append([]string(nil), membership.Roles...), Scopes: append([]string(nil), membership.Scopes...), Permissions: append([]string(nil), membership.Permissions...),
		AuthMethod: identity.Methods, Assurance: identity.Assurance, AuthenticatedAt: identity.AuthenticatedAt,
		CredentialVersion: user.CredentialVersion, EntitlementVersion: membership.EntitlementVersion, TenantPolicyVersion: membership.TenantPolicyVersion,
		PhishingResistant: identity.PhishingResistant, ExternalProviderID: identity.ProviderID,
	}
	if principal.AuthenticatedAt.IsZero() {
		principal.AuthenticatedAt = now
	}
	sessionToken, csrfToken, session, err := s.Sessions.Create(ctx, principal, ip, userAgent, deviceID)
	if err != nil {
		return LoginResult{}, err
	}
	principal.SessionID = session.ID
	tokens, err := s.Tokens.Issue(ctx, principal)
	if err != nil {
		_ = s.Sessions.Revoke(ctx, session.ID, "token_issue_failed")
		return LoginResult{}, err
	}
	s.auditAuth(tenantID, user.ID, "login_succeeded", identity.ProviderID, ip, userAgent, nil)
	return LoginResult{Principal: principal, Session: session, SessionToken: sessionToken, CSRFToken: csrfToken, Tokens: tokens, User: user, Membership: membership}, nil
}

func (s *Service) resolveUnlinkedIdentity(ctx context.Context, identity ExternalIdentity) (User, error) {
	if identity.UserID != "" {
		return s.Store.GetUser(ctx, identity.UserID)
	}
	canonical := ""
	if identity.Email != "" {
		canonical, _ = CanonicalEmail(identity.Email)
	}
	if canonical != "" && identity.EmailVerified && s.Config.AutoLinkVerifiedEmail && (len(s.Config.AutoLinkProviders) == 0 || ContainsString(s.Config.AutoLinkProviders, identity.ProviderID)) {
		if user, err := s.Store.GetUserByEmail(ctx, canonical); err == nil {
			// Automatic linking is opt-in and requires a provider-asserted verified email.
			return user, nil
		}
	}
	if !s.Config.JITProvisioning || canonical == "" || !identity.EmailVerified {
		return User{}, ErrAuthorization
	}
	id, err := RandomToken(18)
	if err != nil {
		return User{}, err
	}
	now := s.Now().UTC()
	user := User{ID: id, Email: identity.Email, EmailCanonical: canonical, EmailVerified: true, DisplayName: identity.DisplayName, Status: UserActive, CredentialVersion: 1, CreatedAt: now, UpdatedAt: now}
	if err := s.Store.CreateUser(ctx, user); err != nil {
		if errors.Is(err, ErrConflict) {
			// Never silently link on a uniqueness race. Force the user through an
			// authenticated account-linking flow instead.
			return User{}, ErrConflict
		}
		return User{}, err
	}
	return user, nil
}

func (s *Service) AuthenticateSession(ctx context.Context, token, ip, userAgent string) (Principal, Session, error) {
	session, err := s.Sessions.Authenticate(ctx, token, ip, userAgent)
	if err != nil {
		return Principal{}, Session{}, err
	}
	principal, err := s.Sessions.Principal(ctx, session)
	if err != nil {
		_ = s.Sessions.Revoke(ctx, session.ID, "principal_version_mismatch")
		return Principal{}, Session{}, err
	}
	return principal, session, nil
}

func (s *Service) AuthenticateBearer(ctx context.Context, token string) (Principal, error) {
	return s.Tokens.VerifyAccess(ctx, token)
}

func (s *Service) AuthenticateAPIKey(ctx context.Context, token, ip, origin string) (Principal, error) {
	return s.APIKeys.Authenticate(ctx, token, ip, origin)
}

func (s *Service) Authorize(ctx context.Context, policyID string, req *RequestContext) Decision {
	decision := s.Authorizer.Authorize(ctx, policyID, req)
	if s.Audit != nil && req != nil {
		s.Audit.Emit(AuditEvent{At: s.Now().UTC(), TenantID: req.Principal.TenantID, ActorID: req.Principal.SubjectID, SubjectID: req.Principal.SubjectID, SessionID: req.Principal.SessionID, Type: "authorization", Action: req.Action, Resource: req.Resource, Decision: decisionCodeString(decision.Code), Reason: decision.Reason, IP: req.IP.String(), UserAgent: req.UserAgent, Policy: policyID})
	}
	return decision
}

func (s *Service) auditAuth(tenant, subject, event, provider, ip, ua string, err error) {
	if s.Audit == nil {
		return
	}
	reason := ""
	decision := "allow"
	if err != nil {
		reason = err.Error()
		decision = "deny"
	}
	s.Audit.Emit(AuditEvent{At: s.Now().UTC(), TenantID: tenant, ActorID: subject, SubjectID: subject, Type: event, Action: provider, Decision: decision, Reason: reason, IP: ip, UserAgent: ua})
}

func decisionCodeString(code DecisionCode) string {
	switch code {
	case DecisionAllow:
		return "allow"
	case DecisionStepUp:
		return "step_up"
	case DecisionChallenge:
		return "challenge"
	case DecisionUnavailable:
		return "unavailable"
	default:
		return "deny"
	}
}

func ParseBearer(value string) string {
	if len(value) < 8 || !strings.EqualFold(value[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(value[7:])
}

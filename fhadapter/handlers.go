package fhadapter

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/oarkflow/authx/authx"
	"github.com/oarkflow/fh"
)

type Handlers struct {
	Service           *authx.Service
	Password          *authx.PasswordProvider
	EmailOTP          *authx.EmailOTPProvider
	Magic             *authx.MagicLinkProvider
	Passkeys          *authx.PasskeyManager
	TOTP              *authx.TOTPManager
	SecureCookies     bool
	AllowRegistration bool
}

func (h *Handlers) RegisterPublic(app *fh.App) {
	app.Get("/v1/auth/providers", h.ListProviders)
	app.Post("/v1/auth/register", h.RegisterPassword)
	app.Post("/v1/auth/login/password", h.LoginPassword)
	app.Post("/v1/auth/email/start", h.StartEmailOTP)
	app.Post("/v1/auth/email/verify", h.VerifyEmailOTP)
	app.Post("/v1/auth/magic/start", h.StartMagicLink)
	app.Post("/v1/auth/magic/verify", h.VerifyMagicLink)
	app.Get("/v1/auth/providers/:provider/begin", h.BeginProvider)
	app.Get("/v1/auth/providers/:provider/callback", h.CompleteProvider)
	app.Post("/v1/auth/token/refresh", h.Refresh)
	app.Post("/v1/auth/passkeys/login/begin", h.BeginPasskeyLogin)
	app.Post("/v1/auth/passkeys/login/finish", h.FinishPasskeyLogin)
}

func (h *Handlers) RegisterProtected(app *fh.App, authn fh.HandlerFunc, csrf fh.HandlerFunc) {
	manageAPIKeys := Authorize(AuthorizeConfig{Service: h.Service, PolicyID: "manage_api_keys", Action: "manage", Resource: "api_key"})
	manageFactors := Authorize(AuthorizeConfig{Service: h.Service, PolicyID: "factor_management", Action: "manage", Resource: "authentication_factor"})
	app.Post("/v1/auth/logout", authn, csrf, h.Logout)
	app.Get("/v1/auth/me", authn, h.Me)
	app.Get("/v1/auth/sessions", authn, h.ListSessions)
	app.Delete("/v1/auth/sessions/:id", authn, csrf, h.RevokeSession)
	app.Get("/v1/auth/identities", authn, h.ListIdentities)
	app.Get("/v1/auth/api-keys", authn, manageAPIKeys, h.ListAPIKeys)
	app.Post("/v1/auth/api-keys", authn, csrf, manageAPIKeys, h.CreateAPIKey)
	app.Delete("/v1/auth/api-keys/:id", authn, csrf, manageAPIKeys, h.RevokeAPIKey)
	app.Get("/v1/auth/passkeys", authn, h.ListPasskeys)
	app.Post("/v1/auth/passkeys/register/begin", authn, csrf, manageFactors, h.BeginPasskeyRegistration)
	app.Post("/v1/auth/passkeys/register/finish", authn, csrf, manageFactors, h.FinishPasskeyRegistration)
	app.Delete("/v1/auth/passkeys/:id", authn, csrf, manageFactors, h.RevokePasskey)
	app.Get("/v1/auth/totp", authn, h.TOTPStatus)
	app.Post("/v1/auth/totp/enroll/begin", authn, csrf, manageFactors, h.BeginTOTPEnrollment)
	app.Post("/v1/auth/totp/enroll/confirm", authn, csrf, manageFactors, h.ConfirmTOTPEnrollment)
	app.Post("/v1/auth/totp/verify", authn, csrf, h.VerifyTOTP)
	app.Post("/v1/auth/totp/recovery/regenerate", authn, csrf, manageFactors, h.RegenerateRecoveryCodes)
	app.Delete("/v1/auth/totp", authn, csrf, manageFactors, h.DisableTOTP)
	app.Post("/v1/auth/password/change", authn, csrf, manageFactors, h.ChangePassword)
	app.Post("/v1/auth/password/reset", authn, csrf, manageFactors, h.ResetPassword)
}

func (h *Handlers) ListProviders(c fh.Ctx) error {
	providers := h.Service.Providers.List()
	out := make([]map[string]any, 0, len(providers))
	for _, provider := range providers {
		_, interactive := provider.(authx.InteractiveProvider)
		_, credential := provider.(authx.CredentialProvider)
		out = append(out, map[string]any{
			"id": provider.ID(), "kind": provider.Kind(), "capabilities": provider.Capabilities(),
			"interactive": interactive, "credential": credential,
		})
	}
	return c.JSON(map[string]any{
		"providers":            out,
		"registration_enabled": h.AllowRegistration,
		"email_otp_enabled":    h.EmailOTP != nil,
		"magic_link_enabled":   h.Magic != nil,
		"passkeys_enabled":     h.Passkeys != nil,
	})
}

type registerPasswordRequest struct {
	TenantID    string `json:"tenant_id"`
	UserID      string `json:"user_id"`
	Email       string `json:"email"`
	Password    string `json:"password"`
	DisplayName string `json:"display_name"`
}

func (h *Handlers) RegisterPassword(c fh.Ctx) error {
	if !h.AllowRegistration {
		return authError(c, fh.StatusForbidden, "REGISTRATION_DISABLED", "registration is disabled")
	}
	if h.Password == nil {
		return authError(c, fh.StatusNotImplemented, "PROVIDER_DISABLED", "password registration is unavailable")
	}
	var req registerPasswordRequest
	if err := c.BodyParser(&req); err != nil {
		return authError(c, fh.StatusBadRequest, "INVALID_REQUEST", "invalid request")
	}
	if req.UserID == "" {
		req.UserID, _ = authx.RandomToken(18)
	}
	tenantID := h.Service.TenantID(req.TenantID)
	membership := authx.Membership{Roles: append([]string(nil), h.Service.Config.DefaultRoles...), Scopes: append([]string(nil), h.Service.Config.DefaultScopes...), Permissions: append([]string(nil), h.Service.Config.DefaultPermissions...)}
	err := h.Password.Register(c.Context(), authx.User{ID: req.UserID, Email: req.Email, DisplayName: req.DisplayName, EmailVerified: false}, tenantID, []byte(req.Password), membership)
	if err != nil {
		return handleDomainError(c, err)
	}
	return c.Status(fh.StatusCreated).JSON(map[string]any{"user_id": req.UserID, "status": "created"})
}

type loginRequest struct {
	TenantID string `json:"tenant_id"`
	Email    string `json:"email"`
	Password string `json:"password"`
	DeviceID string `json:"device_id"`
}

func (h *Handlers) LoginPassword(c fh.Ctx) error {
	var req loginRequest
	if c.BodyParser(&req) != nil {
		return authError(c, fh.StatusBadRequest, "INVALID_REQUEST", "invalid request")
	}
	result, err := h.Service.LoginCredential(c.Context(), h.Password.ID(), authx.CredentialRequest{TenantID: req.TenantID, Identifier: req.Email, Secret: []byte(req.Password), IP: c.IP(), UserAgent: c.Get(fh.HeaderUserAgentStr), Now: time.Now().UTC()}, req.DeviceID)
	if err != nil {
		return handleDomainError(c, err)
	}
	return h.renderLogin(c, result)
}

type emailStartRequest struct {
	TenantID string `json:"tenant_id"`
	Email    string `json:"email"`
	ReturnTo string `json:"return_to"`
}

func (h *Handlers) StartEmailOTP(c fh.Ctx) error {
	if h.EmailOTP == nil {
		return authError(c, fh.StatusNotImplemented, "PROVIDER_DISABLED", "email OTP is unavailable")
	}
	var req emailStartRequest
	if c.BodyParser(&req) != nil {
		return authError(c, fh.StatusBadRequest, "INVALID_REQUEST", "invalid request")
	}
	id, expires, err := h.EmailOTP.Start(c.Context(), h.Service.TenantID(req.TenantID), req.Email, c.IP(), c.Get(fh.HeaderUserAgentStr))
	if err != nil {
		return handleDomainError(c, err)
	}
	return c.Status(fh.StatusAccepted).JSON(map[string]any{"challenge_id": id, "expires_at": expires, "message": "If the account is eligible, a code has been sent."})
}

type emailVerifyRequest struct {
	TenantID    string `json:"tenant_id"`
	ChallengeID string `json:"challenge_id"`
	Code        string `json:"code"`
	DeviceID    string `json:"device_id"`
}

func (h *Handlers) VerifyEmailOTP(c fh.Ctx) error {
	var req emailVerifyRequest
	if c.BodyParser(&req) != nil {
		return authError(c, fh.StatusBadRequest, "INVALID_REQUEST", "invalid request")
	}
	result, err := h.Service.LoginCredential(c.Context(), h.EmailOTP.ID(), authx.CredentialRequest{TenantID: req.TenantID, Identifier: req.ChallengeID, Secret: []byte(req.Code), IP: c.IP(), UserAgent: c.Get(fh.HeaderUserAgentStr), Now: time.Now().UTC()}, req.DeviceID)
	if err != nil {
		return handleDomainError(c, err)
	}
	return h.renderLogin(c, result)
}
func (h *Handlers) StartMagicLink(c fh.Ctx) error {
	if h.Magic == nil {
		return authError(c, fh.StatusNotImplemented, "PROVIDER_DISABLED", "magic link is unavailable")
	}
	var req emailStartRequest
	if c.BodyParser(&req) != nil {
		return authError(c, fh.StatusBadRequest, "INVALID_REQUEST", "invalid request")
	}
	id, expires, err := h.Magic.Start(c.Context(), h.Service.TenantID(req.TenantID), req.Email, req.ReturnTo)
	if err != nil {
		return handleDomainError(c, err)
	}
	return c.Status(fh.StatusAccepted).JSON(map[string]any{"challenge_id": id, "expires_at": expires, "message": "If the account is eligible, a link has been sent."})
}

type magicVerifyRequest struct {
	TenantID    string `json:"tenant_id"`
	ChallengeID string `json:"challenge_id"`
	Token       string `json:"token"`
	DeviceID    string `json:"device_id"`
}

func (h *Handlers) VerifyMagicLink(c fh.Ctx) error {
	var req magicVerifyRequest
	if c.BodyParser(&req) != nil {
		return authError(c, fh.StatusBadRequest, "INVALID_REQUEST", "invalid request")
	}
	result, err := h.Service.LoginCredential(c.Context(), h.Magic.ID(), authx.CredentialRequest{TenantID: req.TenantID, Identifier: req.ChallengeID, Secret: []byte(req.Token), IP: c.IP(), UserAgent: c.Get(fh.HeaderUserAgentStr), Now: time.Now().UTC()}, req.DeviceID)
	if err != nil {
		return handleDomainError(c, err)
	}
	return h.renderLogin(c, result)
}

func (h *Handlers) BeginProvider(c fh.Ctx) error {
	providerID := c.Param("provider")
	provider, ok := h.Service.Providers.Get(providerID)
	if !ok {
		return authError(c, fh.StatusNotFound, "PROVIDER_NOT_FOUND", "provider not found")
	}
	interactive, ok := provider.(authx.InteractiveProvider)
	if !ok {
		return authError(c, fh.StatusBadRequest, "PROVIDER_NOT_INTERACTIVE", "provider does not support browser login")
	}
	returnTo := safeReturnTo(c.Query("return_to"))
	if returnTo != "" {
		c.SetCookie(&fh.Cookie{Name: "authx_login_return", Value: returnTo, Path: "/", Secure: h.SecureCookies, HttpOnly: true, SameSite: fh.SameSiteLax, MaxAge: 600})
	}
	challenge, err := interactive.Begin(c.Context(), authx.BeginRequest{TenantID: h.Service.TenantID(c.Query("tenant_id")), RedirectURI: c.Query("redirect_uri"), LoginHint: c.Query("login_hint"), ReturnTo: returnTo, IP: c.IP(), UserAgent: c.Get(fh.HeaderUserAgentStr), Now: time.Now().UTC()})
	if err != nil {
		return handleDomainError(c, err)
	}
	return c.Redirect(challenge.RedirectURL, fh.StatusFound)
}
func (h *Handlers) CompleteProvider(c fh.Ctx) error {
	providerID := c.Param("provider")
	result, err := h.Service.CompleteInteractive(c.Context(), providerID, authx.CallbackRequest{TenantID: c.Query("tenant_id"), Code: c.Query("code"), State: c.Query("state"), RedirectURI: c.Query("redirect_uri"), IP: c.IP(), UserAgent: c.Get(fh.HeaderUserAgentStr), Now: time.Now().UTC()}, c.Query("device_id"))
	if err != nil {
		return handleDomainError(c, err)
	}
	return h.renderLogin(c, result)
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

func (h *Handlers) Refresh(c fh.Ctx) error {
	var req refreshRequest
	if c.BodyParser(&req) != nil || req.RefreshToken == "" {
		return authError(c, fh.StatusBadRequest, "INVALID_REQUEST", "refresh_token is required")
	}
	tokens, err := h.Service.Tokens.Refresh(c.Context(), req.RefreshToken)
	if err != nil {
		return handleDomainError(c, err)
	}
	c.Set(fh.HeaderCacheControlStr, "no-store")
	return c.JSON(tokens)
}
func (h *Handlers) Logout(c fh.Ctx) error {
	p, ok := Principal(c)
	if !ok {
		return authError(c, fh.StatusUnauthorized, "AUTH_REQUIRED", "authentication is required")
	}
	if p.SessionID != "" {
		_ = h.Service.Sessions.Revoke(c.Context(), p.SessionID, "logout")
		_ = h.Service.Tokens.RevokeSession(c.Context(), p.SessionID, time.Now().UTC().Add(45*24*time.Hour))
	}
	ClearSessionCookies(c, h.Service.Sessions)
	return c.Status(fh.StatusNoContent).Send(nil)
}
func (h *Handlers) Me(c fh.Ctx) error {
	p, _ := Principal(c)
	user, err := h.Service.Store.GetUser(c.Context(), p.SubjectID)
	if err != nil {
		return handleDomainError(c, err)
	}
	membership, err := h.Service.Store.GetMembership(c.Context(), p.SubjectID, p.TenantID)
	if err != nil {
		return handleDomainError(c, err)
	}
	return c.JSON(map[string]any{"user": user, "membership": membership, "principal": p})
}
func (h *Handlers) ListSessions(c fh.Ctx) error {
	p, _ := Principal(c)
	sessions, err := h.Service.Store.ListSessions(c.Context(), p.SubjectID)
	if err != nil {
		return handleDomainError(c, err)
	}
	for i := range sessions {
		sessions[i].SecretHash = nil
		sessions[i].CSRFHash = nil
		sessions[i].DeviceHash = nil
		sessions[i].UserAgentHash = nil
	}
	return c.JSON(map[string]any{"sessions": sessions})
}

func (h *Handlers) RevokeSession(c fh.Ctx) error {
	p, _ := Principal(c)
	session, err := h.Service.Store.GetSession(c.Context(), c.Param("id"))
	if err != nil {
		return handleDomainError(c, err)
	}
	if session.UserID != p.SubjectID {
		return authError(c, fh.StatusNotFound, "NOT_FOUND", "resource not found")
	}
	if err := h.Service.Sessions.Revoke(c.Context(), session.ID, "user_revoked"); err != nil {
		return handleDomainError(c, err)
	}
	_ = h.Service.Tokens.RevokeSession(c.Context(), session.ID, session.AbsoluteExpiresAt)
	if session.ID == p.SessionID {
		ClearSessionCookies(c, h.Service.Sessions)
	}
	return c.Status(fh.StatusNoContent).Send(nil)
}

func (h *Handlers) ListIdentities(c fh.Ctx) error {
	p, _ := Principal(c)
	identities, err := h.Service.Store.ListExternalIdentities(c.Context(), p.SubjectID)
	if err != nil {
		return handleDomainError(c, err)
	}
	for i := range identities {
		identities[i].ClaimsJSON = nil
	}
	return c.JSON(map[string]any{"identities": identities})
}

func (h *Handlers) ListAPIKeys(c fh.Ctx) error {
	p, _ := Principal(c)
	keys, err := h.Service.Store.ListAPIKeys(c.Context(), p.SubjectID, p.TenantID)
	if err != nil {
		return handleDomainError(c, err)
	}
	for i := range keys {
		keys[i].Hash = ""
	}
	return c.JSON(map[string]any{"api_keys": keys})
}

type createAPIKeyRequest struct {
	Name           string    `json:"name"`
	ExpiresAt      time.Time `json:"expires_at"`
	Scopes         []string  `json:"scopes"`
	Permissions    []string  `json:"permissions"`
	AllowedCIDRs   []string  `json:"allowed_cidrs"`
	AllowedOrigins []string  `json:"allowed_origins"`
}

func (h *Handlers) CreateAPIKey(c fh.Ctx) error {
	p, _ := Principal(c)
	var req createAPIKeyRequest
	if c.BodyParser(&req) != nil {
		return authError(c, fh.StatusBadRequest, "INVALID_REQUEST", "invalid request")
	}
	plain, record, err := h.Service.APIKeys.Create(c.Context(), authx.APIKey{OwnerID: p.SubjectID, TenantID: p.TenantID, Name: req.Name, Scopes: req.Scopes, Permissions: req.Permissions, AllowedCIDRs: req.AllowedCIDRs, AllowedOrigins: req.AllowedOrigins, ExpiresAt: req.ExpiresAt})
	if err != nil {
		return handleDomainError(c, err)
	}
	record.Hash = ""
	return c.Status(fh.StatusCreated).JSON(map[string]any{"key": plain, "record": record, "warning": "The plaintext key is shown once."})
}
func (h *Handlers) RevokeAPIKey(c fh.Ctx) error {
	p, _ := Principal(c)
	keys, err := h.Service.Store.ListAPIKeys(c.Context(), p.SubjectID, p.TenantID)
	if err != nil {
		return handleDomainError(c, err)
	}
	var owned *authx.APIKey
	for i := range keys {
		if keys[i].ID == c.Param("id") {
			owned = &keys[i]
			break
		}
	}
	if owned == nil {
		return authError(c, fh.StatusNotFound, "NOT_FOUND", "resource not found")
	}
	if err := h.Service.APIKeys.Revoke(c.Context(), owned.ID, owned.LookupPrefix); err != nil {
		return handleDomainError(c, err)
	}
	return c.Status(fh.StatusNoContent).Send(nil)
}

func (h *Handlers) ListPasskeys(c fh.Ctx) error {
	p, _ := Principal(c)
	items, err := h.Service.Store.ListPasskeys(c.Context(), p.SubjectID)
	if err != nil {
		return handleDomainError(c, err)
	}
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		out = append(out, map[string]any{
			"id": base64.RawURLEncoding.EncodeToString(item.ID), "name": item.Name,
			"algorithm": item.Algorithm, "transports": item.Transports,
			"backup_eligible": item.BackupEligible, "backup_state": item.BackupState,
			"created_at": item.CreatedAt, "last_used_at": item.LastUsedAt, "revoked_at": item.RevokedAt,
		})
	}
	return c.JSON(map[string]any{"passkeys": out})
}

func (h *Handlers) RevokePasskey(c fh.Ctx) error {
	p, _ := Principal(c)
	id, err := base64.RawURLEncoding.DecodeString(c.Param("id"))
	if err != nil || len(id) == 0 {
		return authError(c, fh.StatusBadRequest, "INVALID_REQUEST", "invalid passkey id")
	}
	credential, err := h.Service.Store.GetPasskey(c.Context(), id)
	if err != nil || credential.UserID != p.SubjectID {
		return authError(c, fh.StatusNotFound, "NOT_FOUND", "resource not found")
	}
	if err := h.Service.Store.RevokePasskey(c.Context(), id, time.Now().UTC()); err != nil {
		return handleDomainError(c, err)
	}
	return c.Status(fh.StatusNoContent).Send(nil)
}

func (h *Handlers) BeginPasskeyRegistration(c fh.Ctx) error {
	if h.Passkeys == nil {
		return authError(c, fh.StatusNotImplemented, "PROVIDER_DISABLED", "passkeys are unavailable")
	}
	p, _ := Principal(c)
	user, err := h.Service.Store.GetUser(c.Context(), p.SubjectID)
	if err != nil {
		return handleDomainError(c, err)
	}
	options, err := h.Passkeys.BeginRegistration(c.Context(), user)
	if err != nil {
		return handleDomainError(c, err)
	}
	return c.JSON(options)
}
func (h *Handlers) FinishPasskeyRegistration(c fh.Ctx) error {
	p, _ := Principal(c)
	var req authx.PasskeyRegistrationResponse
	if c.BodyParser(&req) != nil {
		return authError(c, fh.StatusBadRequest, "INVALID_REQUEST", "invalid request")
	}
	cred, err := h.Passkeys.FinishRegistration(c.Context(), p.SubjectID, req)
	if err != nil {
		return handleDomainError(c, err)
	}
	cred.PublicKeyCOSE = nil
	return c.Status(fh.StatusCreated).JSON(cred)
}

type passkeyBeginRequest struct {
	UserID string `json:"user_id"`
}

func (h *Handlers) BeginPasskeyLogin(c fh.Ctx) error {
	var req passkeyBeginRequest
	_ = c.BodyParser(&req)
	options, err := h.Passkeys.BeginAuthentication(c.Context(), req.UserID)
	if err != nil {
		return handleDomainError(c, err)
	}
	return c.JSON(options)
}

type passkeyFinishRequest struct {
	TenantID string                              `json:"tenant_id"`
	DeviceID string                              `json:"device_id"`
	Response authx.PasskeyAuthenticationResponse `json:"response"`
}

func (h *Handlers) FinishPasskeyLogin(c fh.Ctx) error {
	var req passkeyFinishRequest
	if c.BodyParser(&req) != nil {
		return authError(c, fh.StatusBadRequest, "INVALID_REQUEST", "invalid request")
	}
	identity, err := h.Passkeys.FinishAuthentication(c.Context(), req.Response)
	if err != nil {
		return handleDomainError(c, err)
	}
	result, err := h.Service.CompleteIdentityLogin(c.Context(), identity, req.TenantID, c.IP(), c.Get(fh.HeaderUserAgentStr), req.DeviceID)
	if err != nil {
		return handleDomainError(c, err)
	}
	return h.renderLogin(c, result)
}

func (h *Handlers) TOTPStatus(c fh.Ctx) error {
	p, _ := Principal(c)
	factor, enabled, err := h.TOTP.Status(c.Context(), p.SubjectID)
	if err != nil {
		return handleDomainError(c, err)
	}
	return c.JSON(map[string]any{"enabled": enabled, "factor": factor})
}

func (h *Handlers) DisableTOTP(c fh.Ctx) error {
	p, _ := Principal(c)
	if err := h.TOTP.Disable(c.Context(), p.SubjectID); err != nil {
		return handleDomainError(c, err)
	}
	return c.Status(fh.StatusNoContent).Send(nil)
}

func (h *Handlers) RegenerateRecoveryCodes(c fh.Ctx) error {
	p, _ := Principal(c)
	var req struct {
		Code string `json:"code"`
	}
	if c.BodyParser(&req) != nil || req.Code == "" {
		return authError(c, fh.StatusBadRequest, "INVALID_REQUEST", "code is required")
	}
	codes, err := h.TOTP.RegenerateRecoveryCodes(c.Context(), p.SubjectID, req.Code)
	if err != nil {
		return handleDomainError(c, err)
	}
	return c.JSON(map[string]any{"recovery_codes": codes, "warning": "These codes are shown once."})
}

func (h *Handlers) BeginTOTPEnrollment(c fh.Ctx) error {
	p, _ := Principal(c)
	user, err := h.Service.Store.GetUser(c.Context(), p.SubjectID)
	if err != nil {
		return handleDomainError(c, err)
	}
	factor, uri, err := h.TOTP.BeginEnrollment(c.Context(), user)
	if err != nil {
		return handleDomainError(c, err)
	}
	payload, err := json.Marshal(factor)
	if err != nil {
		return handleDomainError(c, err)
	}
	enrollmentID, err := authx.RandomToken(24)
	if err != nil {
		return handleDomainError(c, err)
	}
	now := time.Now().UTC()
	if err := h.Service.Store.CreateChallenge(c.Context(), authx.Challenge{
		ID:          enrollmentID,
		Type:        "totp_enrollment",
		ProviderID:  "totp",
		UserID:      p.SubjectID,
		TenantID:    p.TenantID,
		Payload:     payload,
		MaxAttempts: 5,
		CreatedAt:   now,
		ExpiresAt:   now.Add(10 * time.Minute),
	}); err != nil {
		return handleDomainError(c, err)
	}
	return c.JSON(map[string]any{"enrollment_id": enrollmentID, "otpauth_uri": uri, "expires_at": now.Add(10 * time.Minute)})
}

type confirmTOTPRequest struct {
	EnrollmentID string `json:"enrollment_id"`
	Code         string `json:"code"`
}

func (h *Handlers) ConfirmTOTPEnrollment(c fh.Ctx) error {
	p, _ := Principal(c)
	var req confirmTOTPRequest
	if c.BodyParser(&req) != nil || req.EnrollmentID == "" || strings.TrimSpace(req.Code) == "" {
		return authError(c, fh.StatusBadRequest, "INVALID_REQUEST", "invalid request")
	}
	now := time.Now().UTC()
	challenge, err := h.Service.Store.GetChallenge(c.Context(), req.EnrollmentID)
	if err != nil {
		return handleDomainError(c, err)
	}
	if challenge.Type != "totp_enrollment" || challenge.UserID != p.SubjectID || !challenge.ConsumedAt.IsZero() {
		return authError(c, fh.StatusBadRequest, "INVALID_REQUEST", "invalid request")
	}
	if !now.Before(challenge.ExpiresAt) {
		return handleDomainError(c, authx.ErrChallengeExpired)
	}
	if challenge.MaxAttempts > 0 && challenge.Attempts >= challenge.MaxAttempts {
		return handleDomainError(c, authx.ErrRateLimited)
	}
	var factor authx.TOTPFactor
	if err := json.Unmarshal(challenge.Payload, &factor); err != nil || factor.UserID != p.SubjectID {
		return authError(c, fh.StatusBadRequest, "INVALID_REQUEST", "invalid request")
	}
	codes, err := h.TOTP.ConfirmEnrollment(c.Context(), factor, req.Code)
	if err != nil {
		_ = h.Service.Store.IncrementChallengeAttempts(c.Context(), challenge.ID, now)
		return handleDomainError(c, err)
	}
	if _, err := h.Service.Store.ConsumeChallenge(c.Context(), challenge.ID, nil, now); err != nil {
		return handleDomainError(c, err)
	}
	response := map[string]any{"recovery_codes": codes, "warning": "Store these codes securely. They are shown once."}
	if p.SessionID != "" {
		upgraded, stepErr := h.Service.Sessions.StepUp(c.Context(), p.SessionID, authx.MethodTOTP, authx.AAL2)
		if stepErr != nil {
			return handleDomainError(c, stepErr)
		}
		principal, stepErr := h.Service.Sessions.Principal(c.Context(), upgraded)
		if stepErr != nil {
			return handleDomainError(c, stepErr)
		}
		tokens, stepErr := h.Service.Tokens.Issue(c.Context(), principal)
		if stepErr != nil {
			return handleDomainError(c, stepErr)
		}
		response["principal"] = principal
		response["tokens"] = tokens
	}
	return c.Status(fh.StatusCreated).JSON(response)
}

type verifyTOTPRequest struct {
	Code     string `json:"code"`
	Recovery bool   `json:"recovery"`
}

func (h *Handlers) VerifyTOTP(c fh.Ctx) error {
	p, _ := Principal(c)
	var req verifyTOTPRequest
	if c.BodyParser(&req) != nil {
		return authError(c, fh.StatusBadRequest, "INVALID_REQUEST", "invalid request")
	}
	var err error
	method := authx.MethodTOTP
	if req.Recovery {
		method = authx.MethodRecoveryCode
		err = h.TOTP.VerifyRecovery(c.Context(), p.SubjectID, req.Code)
	} else {
		err = h.TOTP.Verify(c.Context(), p.SubjectID, req.Code)
	}
	if err != nil {
		return handleDomainError(c, err)
	}
	if p.SessionID == "" {
		return authError(c, fh.StatusBadRequest, "SESSION_REQUIRED", "step-up requires an interactive session")
	}
	upgraded, err := h.Service.Sessions.StepUp(c.Context(), p.SessionID, method, authx.AAL2)
	if err != nil {
		return handleDomainError(c, err)
	}
	principal, err := h.Service.Sessions.Principal(c.Context(), upgraded)
	if err != nil {
		return handleDomainError(c, err)
	}
	tokens, err := h.Service.Tokens.Issue(c.Context(), principal)
	if err != nil {
		return handleDomainError(c, err)
	}
	return c.JSON(map[string]any{"verified": true, "principal": principal, "tokens": tokens})
}

type passwordChangeRequest struct {
	OldPassword string `json:"old_password"`
	NewPassword string `json:"new_password"`
}

func (h *Handlers) ChangePassword(c fh.Ctx) error {
	p, _ := Principal(c)
	var req passwordChangeRequest
	if c.BodyParser(&req) != nil || req.OldPassword == "" || req.NewPassword == "" {
		return authError(c, fh.StatusBadRequest, "INVALID_REQUEST", "old_password and new_password are required")
	}
	if err := h.Password.ChangePassword(c.Context(), p.SubjectID, []byte(req.OldPassword), []byte(req.NewPassword)); err != nil {
		return handleDomainError(c, err)
	}
	ClearSessionCookies(c, h.Service.Sessions)
	return c.Status(fh.StatusNoContent).Send(nil)
}

type passwordResetRequest struct {
	NewPassword string `json:"new_password"`
}

func (h *Handlers) ResetPassword(c fh.Ctx) error {
	p, _ := Principal(c)
	if !p.AuthMethod.Has(authx.MethodEmailOTP) && !p.AuthMethod.Has(authx.MethodMagicLink) {
		return authError(c, fh.StatusForbidden, "RECOVERY_AUTH_REQUIRED", "sign in with an email code or magic link before resetting the password")
	}
	var req passwordResetRequest
	if c.BodyParser(&req) != nil || req.NewPassword == "" {
		return authError(c, fh.StatusBadRequest, "INVALID_REQUEST", "new_password is required")
	}
	if err := h.Password.ResetPassword(c.Context(), p.SubjectID, []byte(req.NewPassword)); err != nil {
		return handleDomainError(c, err)
	}
	ClearSessionCookies(c, h.Service.Sessions)
	return c.Status(fh.StatusNoContent).Send(nil)
}

func (h *Handlers) renderLogin(c fh.Ctx, result authx.LoginResult) error {
	SetSessionCookies(c, h.Service.Sessions, result.SessionToken, result.CSRFToken, h.SecureCookies)
	c.Set(fh.HeaderCacheControlStr, "no-store")
	if returnTo := safeReturnTo(c.GetCookie("authx_login_return")); returnTo != "" {
		c.SetCookie(&fh.Cookie{Name: "authx_login_return", Value: "", Path: "/", Secure: h.SecureCookies, HttpOnly: true, SameSite: fh.SameSiteLax, MaxAge: -1, Expires: time.Unix(0, 0)})
		return c.Redirect(returnTo, fh.StatusSeeOther)
	}
	return c.JSON(map[string]any{"user": result.User, "membership": result.Membership, "principal": result.Principal, "tokens": result.Tokens, "csrf_token": result.CSRFToken})
}

func safeReturnTo(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || strings.ContainsAny(value, ";,\r\n\x00") {
		return ""
	}
	return value
}

func handleDomainError(c fh.Ctx, err error) error {
	switch {
	case errors.Is(err, authx.ErrInvalidInput):
		return authError(c, fh.StatusBadRequest, "INVALID_REQUEST", "invalid request")
	case errors.Is(err, authx.ErrInvalidCredential), errors.Is(err, authx.ErrSessionExpired), errors.Is(err, authx.ErrSessionRevoked), errors.Is(err, authx.ErrChallengeExpired), errors.Is(err, authx.ErrChallengeConsumed):
		return authError(c, fh.StatusUnauthorized, "AUTHENTICATION_FAILED", "authentication failed")
	case errors.Is(err, authx.ErrAuthorization), errors.Is(err, authx.ErrUserDisabled):
		return authError(c, fh.StatusForbidden, "ACCESS_DENIED", "access denied")
	case errors.Is(err, authx.ErrRateLimited):
		return authError(c, fh.StatusTooManyRequests, "RATE_LIMITED", "too many attempts")
	case errors.Is(err, authx.ErrConflict):
		return authError(c, fh.StatusConflict, "CONFLICT", "resource conflict")
	case errors.Is(err, authx.ErrProviderDisabled), errors.Is(err, authx.ErrCredentialNotFound), errors.Is(err, authx.ErrUserNotFound):
		return authError(c, fh.StatusNotFound, "NOT_FOUND", "resource not found")
	default:
		return authError(c, fh.StatusInternalServerError, "INTERNAL_ERROR", "request failed")
	}
}

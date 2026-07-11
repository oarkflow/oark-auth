package fhadapter

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/oarkflow/authx/authx"
	"github.com/oarkflow/fh"
)

const (
	LocalPrincipal = "authx.principal"
	LocalSession   = "authx.session"
	LocalAuthError = "authx.error"
)

type MTLSAuthenticator func(context.Context, fh.Ctx) (authx.Principal, error)

type MiddlewareConfig struct {
	Service               *authx.Service
	Optional              bool
	APIKeyHeader          string
	SessionCookieName     string
	MTLS                  MTLSAuthenticator
	ExposeInternalHeaders bool
}

func Authentication(cfg MiddlewareConfig) fh.HandlerFunc {
	if cfg.APIKeyHeader == "" {
		cfg.APIKeyHeader = "X-API-Key"
	}
	if cfg.SessionCookieName == "" && cfg.Service != nil && cfg.Service.Sessions != nil {
		cfg.SessionCookieName = cfg.Service.Sessions.Config().CookieName
	}
	return func(c fh.Ctx) error {
		if cfg.Service == nil {
			return authError(c, fh.StatusInternalServerError, "AUTH_CONFIG", "authentication is unavailable")
		}
		stripInternalHeaders(c)
		var principal authx.Principal
		var session authx.Session
		var err error
		credentialPresented := false

		if cfg.MTLS != nil {
			principal, err = cfg.MTLS(c.Context(), c)
			if err == nil && principal.Authenticated() {
				credentialPresented = true
			}
		}
		if !principal.Authenticated() {
			authorization := c.Get(fh.HeaderAuthorizationStr)
			if token := authx.ParseBearer(authorization); token != "" {
				credentialPresented = true
				principal, err = cfg.Service.AuthenticateBearer(c.Context(), token)
			} else if strings.HasPrefix(strings.ToLower(authorization), "apikey ") {
				credentialPresented = true
				principal, err = cfg.Service.AuthenticateAPIKey(c.Context(), strings.TrimSpace(authorization[7:]), c.IP(), c.Get(fh.HeaderOriginStr))
			}
		}
		if !principal.Authenticated() {
			if key := strings.TrimSpace(c.Get(cfg.APIKeyHeader)); key != "" {
				credentialPresented = true
				principal, err = cfg.Service.AuthenticateAPIKey(c.Context(), key, c.IP(), c.Get(fh.HeaderOriginStr))
			}
		}
		if !principal.Authenticated() && cfg.SessionCookieName != "" {
			if token := c.GetCookie(cfg.SessionCookieName); token != "" {
				credentialPresented = true
				principal, session, err = cfg.Service.AuthenticateSession(c.Context(), token, c.IP(), c.Get(fh.HeaderUserAgentStr))
			}
		}
		if err != nil || (credentialPresented && !principal.Authenticated()) {
			c.Locals(LocalAuthError, err)
			return authError(c, fh.StatusUnauthorized, "INVALID_CREDENTIAL", "authentication failed")
		}
		if !principal.Authenticated() {
			if cfg.Optional {
				return c.Next()
			}
			return authError(c, fh.StatusUnauthorized, "AUTH_REQUIRED", "authentication is required")
		}
		c.Locals(LocalPrincipal, principal)
		if session.ID != "" {
			c.Locals(LocalSession, session)
		}
		fh.SetPrincipal(c, fh.Principal{
			ID: principal.SubjectID, Type: principalType(principal), TenantID: principal.TenantID, Subject: principal.SubjectID,
			Roles: principal.Roles, Scopes: principal.Scopes, Permissions: principal.Permissions,
			AuthMethod: fmt.Sprint(uint32(principal.AuthMethod)),
			Claims:     map[string]any{"session_id": principal.SessionID, "client_id": principal.ClientID, "api_key_id": principal.APIKeyID, "aal": principal.Assurance},
		})
		setInternalHeaders(c, principal)
		err = c.Next()
		if !cfg.ExposeInternalHeaders {
			stripInternalHeaders(c)
		}
		return err
	}
}

func RequireAuthenticated() fh.HandlerFunc {
	return func(c fh.Ctx) error {
		if _, ok := Principal(c); !ok {
			return authError(c, fh.StatusUnauthorized, "AUTH_REQUIRED", "authentication is required")
		}
		return c.Next()
	}
}

func Principal(c fh.Ctx) (authx.Principal, bool) {
	if c == nil {
		return authx.Principal{}, false
	}
	p, ok := c.Locals(LocalPrincipal).(authx.Principal)
	return p, ok && p.Authenticated()
}

func Session(c fh.Ctx) (authx.Session, bool) {
	if c == nil {
		return authx.Session{}, false
	}
	s, ok := c.Locals(LocalSession).(authx.Session)
	return s, ok && s.ID != ""
}

type AuthorizeConfig struct {
	Service    *authx.Service
	PolicyID   string
	Action     string
	Resource   string
	ResourceID func(fh.Ctx) string
	Amount     func(fh.Ctx) (int64, string, error)
	Attributes func(fh.Ctx) (map[string]any, error)
	OnStepUp   func(fh.Ctx, authx.Decision) error
}

func Authorize(cfg AuthorizeConfig) fh.HandlerFunc {
	return func(c fh.Ctx) error {
		principal, ok := Principal(c)
		if !ok {
			return authError(c, fh.StatusUnauthorized, "AUTH_REQUIRED", "authentication is required")
		}
		ip, _ := netip.ParseAddr(c.IP())
		req := &authx.RequestContext{Context: c.Context(), Principal: principal, Action: cfg.Action, Resource: cfg.Resource, Method: c.Method(), Path: c.Path(), IP: ip, Origin: c.Get(fh.HeaderOriginStr), UserAgent: c.Get(fh.HeaderUserAgentStr), Now: time.Now().UTC()}
		if cfg.ResourceID != nil {
			req.ResourceID = cfg.ResourceID(c)
		}
		if cfg.Amount != nil {
			amount, currency, err := cfg.Amount(c)
			if err != nil {
				return authError(c, fh.StatusBadRequest, "INVALID_BUSINESS_CONTEXT", "invalid request context")
			}
			req.Amount, req.Currency = amount, currency
		}
		if cfg.Attributes != nil {
			attrs, err := cfg.Attributes(c)
			if err != nil {
				return authError(c, fh.StatusBadRequest, "INVALID_AUTHZ_CONTEXT", "invalid authorization context")
			}
			req.Attributes = attrs
		}
		decision := cfg.Service.Authorize(c.Context(), cfg.PolicyID, req)
		switch decision.Code {
		case authx.DecisionAllow:
			c.Locals("authx.decision", decision)
			c.Locals("authx.request_context", req)
			setBusinessHeaders(c, req)
			return c.Next()
		case authx.DecisionStepUp, authx.DecisionChallenge:
			if cfg.OnStepUp != nil {
				return cfg.OnStepUp(c, decision)
			}
			return c.Status(fh.StatusUnauthorized).JSON(map[string]any{"error": "STEP_UP_REQUIRED", "reason": decision.Reason, "policy": decision.PolicyID, "obligations": decision.Obligations})
		case authx.DecisionUnavailable:
			return authError(c, fh.StatusServiceUnavailable, "AUTHZ_UNAVAILABLE", "authorization service is unavailable")
		default:
			return authError(c, fh.StatusForbidden, "ACCESS_DENIED", "access denied")
		}
	}
}

func CSRF(service *authx.Service) fh.HandlerFunc {
	return func(c fh.Ctx) error {
		if c.Method() == fh.MethodGETStr || c.Method() == fh.MethodHEADStr || c.Method() == fh.MethodOPTIONSStr {
			return c.Next()
		}
		session, ok := Session(c)
		if !ok {
			// Bearer, API-key, and mTLS credentials are not ambient browser credentials.
			return c.Next()
		}
		cfg := service.Sessions.Config()
		if err := service.Sessions.ValidateCSRF(session, c.GetCookie(cfg.CSRFCookieName), c.Get(cfg.CSRFHeader)); err != nil {
			return authError(c, fh.StatusForbidden, "CSRF_INVALID", "request verification failed")
		}
		return c.Next()
	}
}

func SetSessionCookies(c fh.Ctx, manager *authx.SessionManager, sessionToken, csrfToken string, secure bool) {
	cfg := manager.Config()
	c.SetCookie(&fh.Cookie{Name: cfg.CookieName, Value: sessionToken, Path: "/", Secure: secure, HttpOnly: true, SameSite: fh.SameSiteLax, MaxAge: int(cfg.AbsoluteTTL.Seconds())})
	c.SetCookie(&fh.Cookie{Name: cfg.CSRFCookieName, Value: csrfToken, Path: "/", Secure: secure, HttpOnly: false, SameSite: fh.SameSiteLax, MaxAge: int(cfg.AbsoluteTTL.Seconds())})
}

func ClearSessionCookies(c fh.Ctx, manager *authx.SessionManager) {
	cfg := manager.Config()
	c.DelCookie(cfg.CookieName)
	c.DelCookie(cfg.CSRFCookieName)
}

func authError(c fh.Ctx, status int, code, message string) error {
	c.Set(fh.HeaderCacheControlStr, "no-store")
	if status == fh.StatusUnauthorized {
		c.Set(fh.HeaderWWWAuthenticateStr, `Bearer realm="api"`)
	}
	return c.Status(status).JSON(map[string]any{"error": code, "message": message})
}

func principalType(p authx.Principal) string {
	if p.APIKeyID != "" || p.ClientID != "" {
		return "service"
	}
	return "user"
}

func stripInternalHeaders(c fh.Ctx) {
	for _, name := range []string{"X-Auth-Subject", "X-Auth-Tenant", "X-Auth-Session", "X-Auth-Roles", "X-Auth-Permissions", "X-Auth-Method", "X-Auth-AAL", "X-Business-Action", "X-Business-Resource", "X-Business-Amount", "X-Business-Currency"} {
		c.RequestHeader().Del(name)
	}
}
func setInternalHeaders(c fh.Ctx, p authx.Principal) {
	c.RequestHeader().Set("X-Auth-Subject", p.SubjectID)
	c.RequestHeader().Set("X-Auth-Tenant", p.TenantID)
	c.RequestHeader().Set("X-Auth-Session", p.SessionID)
	c.RequestHeader().Set("X-Auth-Roles", strings.Join(p.Roles, ","))
	c.RequestHeader().Set("X-Auth-Permissions", strings.Join(p.Permissions, ","))
	c.RequestHeader().Set("X-Auth-Method", fmt.Sprint(uint32(p.AuthMethod)))
	c.RequestHeader().Set("X-Auth-AAL", fmt.Sprint(uint8(p.Assurance)))
}
func setBusinessHeaders(c fh.Ctx, req *authx.RequestContext) {
	c.RequestHeader().Set("X-Business-Action", req.Action)
	c.RequestHeader().Set("X-Business-Resource", req.Resource)
	if req.Amount != 0 {
		c.RequestHeader().Set("X-Business-Amount", fmt.Sprint(req.Amount))
		c.RequestHeader().Set("X-Business-Currency", req.Currency)
	}
}

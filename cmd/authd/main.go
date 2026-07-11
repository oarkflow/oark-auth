package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/oarkflow/authx/authx"
	"github.com/oarkflow/authx/config"
	authdemo "github.com/oarkflow/authx/demo"
	"github.com/oarkflow/authx/fhadapter"
	"github.com/oarkflow/authx/frontend"
	"github.com/oarkflow/authx/mailer"
	"github.com/oarkflow/authx/store/sqlstore"
	"github.com/oarkflow/fh"
	"github.com/oarkflow/fh/mw/bodylimit"
	"github.com/oarkflow/fh/mw/logger"
	"github.com/oarkflow/fh/mw/ratelimiter"
	"github.com/oarkflow/fh/mw/recover"
	"github.com/oarkflow/fh/mw/requestid"
	"github.com/oarkflow/fh/mw/security"
	"github.com/oarkflow/securetoken/pkg/apikey"
	securepassword "github.com/oarkflow/securetoken/pkg/password"
	"github.com/oarkflow/tcpguard"
)

func main() {
	configPath := flag.String("config", "config.json", "path to JSON configuration")
	flag.Parse()
	if err := run(*configPath); err != nil {
		slog.Error("auth server stopped", "error", err)
		os.Exit(1)
	}
}

func run(path string) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	secrets, err := cfg.DecodeSecrets()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store, err := sqlstore.Open(ctx, sqlstore.Config{
		Driver: cfg.Database.Driver, DSN: cfg.Database.DSN, ID: cfg.Database.ID,
		MaxOpenConns: cfg.Database.MaxOpenConns, MaxIdleConns: cfg.Database.MaxIdleConns,
		ConnMaxLifetime: cfg.Database.ConnMaxLifetime.Duration, ConnMaxIdleTime: cfg.Database.ConnMaxIdleTime.Duration,
		Migrate: cfg.Database.Migrate,
	})
	if err != nil {
		return err
	}
	defer store.Close()

	passwordPolicy := securepassword.DefaultHashPolicy()
	passwordPolicy.Pepper = secrets.PasswordPepper
	passwordPolicy.MinPasswordBytes = cfg.Password.MinBytes
	passwordPolicy.MaxPasswordBytes = cfg.Password.MaxBytes
	passwordPolicy.Blocklist = securepassword.NewMemoryBlocklist(cfg.Password.Blocked...)
	passwordProvider, err := authx.NewPasswordProvider("password", store, passwordPolicy, secrets.PepperVersion)
	if err != nil {
		return err
	}
	passwordProvider.RequireVerifiedEmail = cfg.Auth.RequireVerifiedEmail

	cookieName, csrfCookieName := "__Host-authx_session", "__Host-authx_csrf"
	if !cfg.Server.SecureCookies {
		// __Host- cookies are valid only with Secure. Local HTTP development uses
		// unprefixed names while production keeps the hardened prefix.
		cookieName, csrfCookieName = "authx_session", "authx_csrf"
	}
	sessions, err := authx.NewSessionManager(store, authx.SessionConfig{
		CookieName: cookieName, CSRFCookieName: csrfCookieName,
		SecretPepper: secrets.SessionPepper, CSRFPepper: secrets.CSRFPepper, DevicePepper: secrets.DevicePepper,
		IdleTTL: cfg.Session.IdleTTL.Duration, AbsoluteTTL: cfg.Session.AbsoluteTTL.Duration,
		CacheTTL: cfg.Session.CacheTTL.Duration, TouchInterval: cfg.Session.TouchInterval.Duration,
		BindIPPrefix: cfg.Session.BindIPPrefix, BindUserAgent: cfg.Session.BindUserAgent,
	})
	if err != nil {
		return err
	}
	defer sessions.Close()
	tokens, err := authx.NewTokenManager(store, authx.TokenConfig{
		Issuer: cfg.Token.Issuer, AccessAudience: cfg.Token.AccessAudience, RefreshAudience: cfg.Token.RefreshAudience,
		AuthKey: secrets.TokenAuthKey, AccessTTL: cfg.Token.AccessTTL.Duration, RefreshTTL: cfg.Token.RefreshTTL.Duration,
	})
	if err != nil {
		return err
	}
	sessions.SetRevocationCallback(func(sessionID string) {
		tokens.Invalidate(authx.Invalidation{Kind: "revocation", Key: "session:" + sessionID})
	})
	passwordProvider.OnMaintenanceError = func(err error) {
		slog.Warn("password credential upgrade failed", "error", err)
	}
	passwordProvider.OnSessionRevoked = func(sessionID string) {
		sessions.Invalidate(authx.Invalidation{Kind: "session", Key: sessionID})
		tokens.Invalidate(authx.Invalidation{Kind: "revocation", Key: "session:" + sessionID})
	}
	apiKeys, err := authx.NewAPIKeyManager(store, authx.APIKeyConfig{Pepper: secrets.APIKeyPepper, PepperVersion: secrets.PepperVersion, Prefix: "ak", Environment: apikey.Live})
	if err != nil {
		return err
	}
	defer apiKeys.Close()
	audit, err := authx.NewAuditLogger(store, authx.AuditConfig{OnError: func(err error) { slog.Error("audit append failed", "error", err) }})
	if err != nil {
		return err
	}
	defer audit.Close()

	funds := authdemo.NewMemoryFunds()
	funds.Seed(cfg.Auth.DefaultTenantID, "account-1", "USD", 100000)
	authorizer := authx.NewAuthorizer(authx.FundsCheck{Provider: funds, AccountAttribute: "account_id", ReserveTTL: 2 * time.Minute})
	if err := authorizer.Publish([]authx.PolicySpec{
		{ID: "authenticated", DenyByDefault: true},
		{ID: "manage_api_keys", RequiredPermissions: []string{"api_keys:manage"}, MinAssurance: authx.AAL2, MaxAuthenticationAge: 15 * time.Minute, DenyByDefault: true},
		{ID: "factor_management", MaxAuthenticationAge: 10 * time.Minute, DenyByDefault: true, Obligations: []authx.Obligation{{Kind: authx.ObligationAudit}}},
		{ID: "sensitive_operation", MinAssurance: authx.AAL2, MaxAuthenticationAge: 5 * time.Minute, DenyByDefault: true, Obligations: []authx.Obligation{{Kind: authx.ObligationAudit}}},
		{ID: "payments.create", RequiredPermissions: []string{"payments:create"}, MinAssurance: authx.AAL2, MaxAuthenticationAge: 5 * time.Minute, CheckNames: []string{"funds"}, DenyByDefault: true, Obligations: []authx.Obligation{{Kind: authx.ObligationAudit}}},
	}); err != nil {
		return err
	}

	providers := []authx.Provider{passwordProvider}
	var sender authx.EmailSender
	var devMailbox *mailer.DevelopmentMailbox
	if cfg.SMTP.Enabled {
		sender, err = mailer.NewSMTP(mailer.SMTPConfig{Address: cfg.SMTP.Address, Host: cfg.SMTP.Host, Username: cfg.SMTP.Username, Password: cfg.SMTP.Password, From: cfg.SMTP.From, FromName: cfg.SMTP.FromName, ImplicitTLS: cfg.SMTP.ImplicitTLS, RequireSTARTTLS: cfg.SMTP.RequireSTARTTLS, InsecureSkipVerify: cfg.SMTP.InsecureSkipVerify, Timeout: cfg.SMTP.Timeout.Duration})
		if err != nil {
			return err
		}
	} else if config.EnvBool("AUTHX_DEV_MAILBOX", true) && !cfg.Server.SecureCookies {
		devMailbox = mailer.NewDevelopmentMailbox(100)
		sender = devMailbox
	} else if config.EnvBool("AUTHX_DEV_MAIL_LOG", false) {
		sender = mailer.LogSender{Writer: os.Stdout}
	}
	var emailOTP *authx.EmailOTPProvider
	var magic *authx.MagicLinkProvider
	if sender != nil {
		emailOTP, err = authx.NewEmailOTPProvider(authx.EmailOTPConfig{Store: store, Sender: sender, HashPepper: secrets.CSRFPepper})
		if err != nil {
			return err
		}
		magic, err = authx.NewMagicLinkProvider(authx.MagicLinkConfig{Store: store, Sender: sender, HashPepper: secrets.CSRFPepper, BaseURL: cfg.Passkey.Origins[0] + "/auth/magic/callback"})
		if err != nil {
			return err
		}
		providers = append(providers, emailOTP, magic)
	}
	for _, item := range cfg.OIDC {
		provider, err := authx.NewOIDCProvider(ctx, store, authx.OIDCConfig{ID: item.ID, Issuer: item.Issuer, ClientID: item.ClientID, ClientSecret: item.ClientSecret, Scopes: item.Scopes, RedirectURIs: item.RedirectURIs, AllowedAlgorithms: item.AllowedAlgorithms, AllowedHosts: item.AllowedHosts, UserInfo: item.UserInfo})
		if err != nil {
			return fmt.Errorf("oidc provider %s: %w", item.ID, err)
		}
		providers = append(providers, provider)
	}
	for _, item := range cfg.OAuth2 {
		oauthConfig := oauth2ProviderConfig(item)
		provider, err := authx.NewOAuth2Provider(store, oauthConfig)
		if err != nil {
			return fmt.Errorf("oauth2 provider %s: %w", item.ID, err)
		}
		providers = append(providers, provider)
	}
	passkeys, err := authx.NewPasskeyManager(authx.PasskeyConfig{Store: store, RPID: cfg.Passkey.RPID, RPName: cfg.Passkey.RPName, Origins: cfg.Passkey.Origins, RequireUserVerification: cfg.Passkey.RequireUserVerification})
	if err != nil {
		return err
	}
	providers = append(providers, passkeys)
	box, err := authx.NewSecretBox(secrets.PepperVersion, map[string][]byte{secrets.PepperVersion: secrets.TOTPKey[:32]})
	if err != nil {
		return err
	}
	totp, err := authx.NewTOTPManager(store, box, secrets.RecoveryPepper, cfg.Passkey.RPName)
	if err != nil {
		return err
	}
	registry, err := authx.NewProviderRegistry(providers...)
	if err != nil {
		return err
	}
	service, err := authx.NewService(store, registry, sessions, tokens, apiKeys, authorizer, audit, authx.ServiceConfig{
		DefaultTenantID: cfg.Auth.DefaultTenantID, JITProvisioning: cfg.Auth.JITProvisioning,
		AutoLinkVerifiedEmail: cfg.Auth.AutoLinkVerifiedEmail, AutoLinkProviders: cfg.Auth.AutoLinkProviders,
		DefaultRoles: cfg.Auth.DefaultRoles, DefaultScopes: cfg.Auth.DefaultScopes, DefaultPermissions: cfg.Auth.DefaultPermissions,
	})
	if err != nil {
		return err
	}

	consumer := authx.InvalidationConsumer{
		Store: store, Interval: time.Second, Batch: 1000,
		Handle: func(event authx.Invalidation) {
			sessions.Invalidate(event)
			tokens.Invalidate(event)
			apiKeys.Invalidate(event)
		},
		OnError: func(err error) { slog.Error("invalidation consumer failed", "error", err) },
	}
	go func() {
		if err := consumer.Run(ctx); err != nil && ctx.Err() == nil {
			slog.Error("invalidation consumer stopped", "error", err)
		}
	}()

	app := fh.New()
	app.Use(recover.New())
	app.Use(requestid.New())
	app.Use(security.New())
	app.Use(bodylimit.New(cfg.Server.BodyLimit))
	app.Use(ratelimiter.New(ratelimiter.Config{Max: cfg.Server.RateLimit, Window: cfg.Server.RateWindow.Duration}))
	app.Use(logger.New())
	app.Use(fhadapter.Authentication(fhadapter.MiddlewareConfig{Service: service, Optional: true}))
	if cfg.TCPGuard.Enabled {
		options := []tcpguard.Option{tcpguard.WithMode(tcpguard.Enforce), tcpguard.WithDefaultEffect(tcpguard.DecisionAllow), tcpguard.WithContextBuilder(fhadapter.TCPGuardContextBuilder(cfg.TCPGuard.TrustedProxyHeaders)), tcpguard.WithFastRuntime(true)}
		if cfg.TCPGuard.PolicyDir != "" {
			bundle, err := tcpguard.LoadTCPGuardBundleDir(ctx, cfg.TCPGuard.PolicyDir)
			if err != nil {
				return err
			}
			options = append(options, tcpguard.WithBundle(bundle))
		}
		guard, err := tcpguard.New(options...)
		if err != nil {
			return err
		}
		app.Use(fhadapter.TCPGuardMiddleware(guard))
	}

	frontend.Register(app)
	app.Get("/healthz", func(c fh.Ctx) error { return c.JSON(map[string]any{"status": "ok"}) })
	if devMailbox != nil {
		app.Get("/v1/dev/mailbox", func(c fh.Ctx) error {
			after, _ := strconv.ParseUint(c.Query("after", "0"), 10, 64)
			c.Set(fh.HeaderCacheControlStr, "no-store")
			return c.JSON(map[string]any{"messages": devMailbox.List(after), "development_only": true})
		})
	}

	app.Get("/readyz", func(c fh.Ctx) error {
		checkCtx, cancel := context.WithTimeout(c.Context(), 2*time.Second)
		defer cancel()
		if err := store.DB().PingContext(checkCtx); err != nil {
			return c.Status(fh.StatusServiceUnavailable).JSON(map[string]any{"status": "not_ready"})
		}
		return c.JSON(map[string]any{"status": "ready"})
	})
	handlers := &fhadapter.Handlers{Service: service, Password: passwordProvider, EmailOTP: emailOTP, Magic: magic, Passkeys: passkeys, TOTP: totp, SecureCookies: cfg.Server.SecureCookies, AllowRegistration: cfg.Auth.AllowRegistration}
	authn := fhadapter.RequireAuthenticated()
	csrf := fhadapter.CSRF(service)
	handlers.RegisterPublic(app)
	handlers.RegisterProtected(app, authn, csrf)
	if config.EnvBool("AUTHX_DEMO_FEATURES", !cfg.Server.SecureCookies) {
		registerDemoRoutes(app, service, funds, authn, csrf)
	}

	slog.Info("auth server ready", "address", cfg.Server.Address, "driver", cfg.Database.Driver, "frontend", cfg.Passkey.Origins[0], "development_mailbox", devMailbox != nil)
	return app.Listen(cfg.Server.Address)
}

func oauth2ProviderConfig(item config.OAuth2) authx.OAuth2Config {
	var out authx.OAuth2Config
	if strings.EqualFold(item.Provider, "github") {
		out = authx.GitHubOAuth2Config(item.ClientID, item.ClientSecret, item.RedirectURIs)
	}
	if item.ID != "" {
		out.ID = item.ID
	}
	if item.AuthorizationURL != "" {
		out.AuthorizationURL = item.AuthorizationURL
	}
	if item.TokenURL != "" {
		out.TokenURL = item.TokenURL
	}
	if item.UserInfoURL != "" {
		out.UserInfoURL = item.UserInfoURL
	}
	out.ClientID = item.ClientID
	out.ClientSecret = item.ClientSecret
	if len(item.Scopes) > 0 {
		out.Scopes = append([]string(nil), item.Scopes...)
	}
	out.RedirectURIs = append([]string(nil), item.RedirectURIs...)
	if len(item.AllowedHosts) > 0 {
		out.AllowedHosts = append([]string(nil), item.AllowedHosts...)
	}
	out.AllowHTTPForLocalhost = item.AllowHTTPForLocalhost
	if len(item.ExtraAuthParams) > 0 {
		out.ExtraAuthParams = cloneStringMap(item.ExtraAuthParams)
	}
	if len(item.UserInfoHeaders) > 0 {
		out.UserInfoHeaders = cloneStringMap(item.UserInfoHeaders)
	}
	if out.Mapper == nil {
		subjectClaim := defaultString(item.SubjectClaim, "id")
		emailClaim := defaultString(item.EmailClaim, "email")
		nameClaim := defaultString(item.DisplayNameClaim, "name")
		verifiedClaim := defaultString(item.EmailVerifiedClaim, "email_verified")
		out.Mapper = func(info map[string]any) (string, string, string, bool, error) {
			subject := strings.TrimSpace(fmt.Sprint(info[subjectClaim]))
			if subject == "" || subject == "<nil>" {
				return "", "", "", false, authx.ErrProviderMismatch
			}
			email, _ := info[emailClaim].(string)
			name, _ := info[nameClaim].(string)
			verified, _ := info[verifiedClaim].(bool)
			return subject, email, name, verified, nil
		}
	}
	return out
}

func cloneStringMap(values map[string]string) map[string]string {
	if len(values) == 0 {
		return nil
	}
	out := make(map[string]string, len(values))
	for key, value := range values {
		out[key] = value
	}
	return out
}

func defaultString(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

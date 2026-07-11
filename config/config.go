package config

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Duration struct{ time.Duration }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		v, err := time.ParseDuration(s)
		d.Duration = v
		return err
	}
	var n int64
	if json.Unmarshal(b, &n) == nil {
		d.Duration = time.Duration(n)
		return nil
	}
	return errors.New("invalid duration")
}

type Config struct {
	Server struct {
		Address       string   `json:"address"`
		SecureCookies bool     `json:"secure_cookies"`
		BodyLimit     int      `json:"body_limit"`
		RateLimit     int      `json:"rate_limit"`
		RateWindow    Duration `json:"rate_window"`
	} `json:"server"`
	Database struct {
		Driver          string   `json:"driver"`
		DSN             string   `json:"dsn"`
		ID              string   `json:"id"`
		MaxOpenConns    int      `json:"max_open_conns"`
		MaxIdleConns    int      `json:"max_idle_conns"`
		ConnMaxLifetime Duration `json:"conn_max_lifetime"`
		ConnMaxIdleTime Duration `json:"conn_max_idle_time"`
		Migrate         bool     `json:"migrate"`
	} `json:"database"`
	Secrets struct {
		SessionPepper  string `json:"session_pepper"`
		CSRFPepper     string `json:"csrf_pepper"`
		DevicePepper   string `json:"device_pepper"`
		TokenAuthKey   string `json:"token_auth_key"`
		APIKeyPepper   string `json:"api_key_pepper"`
		PasswordPepper string `json:"password_pepper"`
		RecoveryPepper string `json:"recovery_pepper"`
		TOTPKey        string `json:"totp_key"`
		PepperVersion  string `json:"pepper_version"`
	} `json:"secrets"`
	Session struct {
		IdleTTL       Duration `json:"idle_ttl"`
		AbsoluteTTL   Duration `json:"absolute_ttl"`
		CacheTTL      Duration `json:"cache_ttl"`
		TouchInterval Duration `json:"touch_interval"`
		BindIPPrefix  bool     `json:"bind_ip_prefix"`
		BindUserAgent bool     `json:"bind_user_agent"`
	} `json:"session"`
	Token struct {
		Issuer          string   `json:"issuer"`
		AccessAudience  string   `json:"access_audience"`
		RefreshAudience string   `json:"refresh_audience"`
		AccessTTL       Duration `json:"access_ttl"`
		RefreshTTL      Duration `json:"refresh_ttl"`
	} `json:"token"`
	Password struct {
		MinBytes int      `json:"min_bytes"`
		MaxBytes int      `json:"max_bytes"`
		Blocked  []string `json:"blocked"`
	} `json:"password"`
	SMTP struct {
		Enabled            bool     `json:"enabled"`
		Address            string   `json:"address"`
		Host               string   `json:"host"`
		Username           string   `json:"username"`
		Password           string   `json:"password"`
		From               string   `json:"from"`
		FromName           string   `json:"from_name"`
		ImplicitTLS        bool     `json:"implicit_tls"`
		RequireSTARTTLS    bool     `json:"require_starttls"`
		InsecureSkipVerify bool     `json:"insecure_skip_verify"`
		Timeout            Duration `json:"timeout"`
	} `json:"smtp"`
	Passkey struct {
		RPID                    string   `json:"rp_id"`
		RPName                  string   `json:"rp_name"`
		Origins                 []string `json:"origins"`
		RequireUserVerification bool     `json:"require_user_verification"`
	} `json:"passkey"`
	OIDC   []OIDC   `json:"oidc"`
	OAuth2 []OAuth2 `json:"oauth2"`
	Auth   struct {
		DefaultTenantID       string   `json:"default_tenant_id"`
		AllowRegistration     bool     `json:"allow_registration"`
		RequireVerifiedEmail  bool     `json:"require_verified_email"`
		JITProvisioning       bool     `json:"jit_provisioning"`
		AutoLinkVerifiedEmail bool     `json:"auto_link_verified_email"`
		AutoLinkProviders     []string `json:"auto_link_providers"`
		DefaultRoles          []string `json:"default_roles"`
		DefaultScopes         []string `json:"default_scopes"`
		DefaultPermissions    []string `json:"default_permissions"`
	} `json:"auth"`
	TCPGuard struct {
		Enabled             bool   `json:"enabled"`
		PolicyDir           string `json:"policy_dir"`
		TrustedProxyHeaders bool   `json:"trusted_proxy_headers"`
	} `json:"tcpguard"`
}
type OIDC struct {
	ID                string   `json:"id"`
	Issuer            string   `json:"issuer"`
	ClientID          string   `json:"client_id"`
	ClientSecret      string   `json:"client_secret"`
	Scopes            []string `json:"scopes"`
	RedirectURIs      []string `json:"redirect_uris"`
	AllowedAlgorithms []string `json:"allowed_algorithms"`
	AllowedHosts      []string `json:"allowed_hosts"`
	UserInfo          bool     `json:"userinfo"`
}

type OAuth2 struct {
	ID                    string            `json:"id"`
	Provider              string            `json:"provider"`
	AuthorizationURL      string            `json:"authorization_url"`
	TokenURL              string            `json:"token_url"`
	UserInfoURL           string            `json:"userinfo_url"`
	ClientID              string            `json:"client_id"`
	ClientSecret          string            `json:"client_secret"`
	Scopes                []string          `json:"scopes"`
	RedirectURIs          []string          `json:"redirect_uris"`
	AllowedHosts          []string          `json:"allowed_hosts"`
	AllowHTTPForLocalhost bool              `json:"allow_http_for_localhost"`
	SubjectClaim          string            `json:"subject_claim"`
	EmailClaim            string            `json:"email_claim"`
	DisplayNameClaim      string            `json:"display_name_claim"`
	EmailVerifiedClaim    string            `json:"email_verified_claim"`
	ExtraAuthParams       map[string]string `json:"extra_auth_params"`
	UserInfoHeaders       map[string]string `json:"userinfo_headers"`
}

type SecretSet struct {
	SessionPepper, CSRFPepper, DevicePepper, TokenAuthKey, APIKeyPepper, PasswordPepper, RecoveryPepper, TOTPKey []byte
	PepperVersion                                                                                                string
}

func Load(path string) (Config, error) {
	var cfg Config
	if path == "" {
		path = "config.json"
	}
	envPath := os.Getenv("AUTHX_ENV_FILE")
	if envPath == "" {
		envPath = filepath.Join(filepath.Dir(path), ".env")
	}
	env, err := PrepareEnvironment(envPath)
	if err != nil {
		return cfg, err
	}
	if err := EnsureDefaultConfig(path); err != nil {
		return cfg, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	expanded := os.Expand(string(b), func(name string) string { return env.Lookup(name) })
	dec := json.NewDecoder(strings.NewReader(expanded))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, err
	}
	applyDefaults(&cfg)
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// EnsureDefaultConfig creates a secure local-development configuration when no
// config file exists. Existing files are never modified.
func EnsureDefaultConfig(path string) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil && filepath.Dir(path) != "." {
		return err
	}
	body := []byte(defaultConfigJSON)
	tmp, err := os.CreateTemp(filepath.Dir(path), ".authx-config-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

const defaultConfigJSON = `{
  "server": {"address": "127.0.0.1:8080", "secure_cookies": false, "body_limit": 1048576, "rate_limit": 300, "rate_window": "1m"},
  "database": {"driver": "sqlite", "dsn": "file:authx.db?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)", "id": "auth-primary", "max_open_conns": 1, "max_idle_conns": 1, "conn_max_lifetime": "1h", "conn_max_idle_time": "10m", "migrate": true},
  "secrets": {"session_pepper": "${AUTHX_SESSION_PEPPER}", "csrf_pepper": "${AUTHX_CSRF_PEPPER}", "device_pepper": "${AUTHX_DEVICE_PEPPER}", "token_auth_key": "${AUTHX_TOKEN_AUTH_KEY}", "api_key_pepper": "${AUTHX_API_KEY_PEPPER}", "password_pepper": "${AUTHX_PASSWORD_PEPPER}", "recovery_pepper": "${AUTHX_RECOVERY_PEPPER}", "totp_key": "${AUTHX_TOTP_KEY}", "pepper_version": "v1"},
  "session": {"idle_ttl": "30m", "absolute_ttl": "24h", "cache_ttl": "30s", "touch_interval": "2m", "bind_ip_prefix": false, "bind_user_agent": true},
  "token": {"issuer": "http://localhost:8080", "access_audience": "example-api", "refresh_audience": "authx", "access_ttl": "10m", "refresh_ttl": "720h"},
  "password": {"min_bytes": 12, "max_bytes": 4096, "blocked": ["password", "password123", "admin123", "company2026"]},
  "smtp": {"enabled": false, "address": "", "host": "", "username": "${AUTHX_SMTP_USERNAME}", "password": "${AUTHX_SMTP_PASSWORD}", "from": "auth@example.com", "from_name": "AuthX", "implicit_tls": false, "require_starttls": true, "insecure_skip_verify": false, "timeout": "10s"},
  "passkey": {"rp_id": "localhost", "rp_name": "AuthX", "origins": ["http://localhost:8080"], "require_user_verification": true},
  "oidc": [],
  "oauth2": [],
  "auth": {"default_tenant_id": "tenant-main", "allow_registration": true, "require_verified_email": false, "jit_provisioning": true, "auto_link_verified_email": false, "auto_link_providers": [], "default_roles": ["member"], "default_scopes": ["profile:read"], "default_permissions": ["profile:view", "api_keys:manage", "payments:create"]},
  "tcpguard": {"enabled": true, "policy_dir": "./policy", "trusted_proxy_headers": false}
}
`

func applyDefaults(c *Config) {
	if c.Server.Address == "" {
		c.Server.Address = ":8080"
	}
	if c.Server.BodyLimit == 0 {
		c.Server.BodyLimit = 1 << 20
	}
	if c.Server.RateLimit == 0 {
		c.Server.RateLimit = 300
	}
	if c.Server.RateWindow.Duration == 0 {
		c.Server.RateWindow.Duration = time.Minute
	}
	if c.Database.ID == "" {
		c.Database.ID = "auth-primary"
	}
	if c.Session.IdleTTL.Duration == 0 {
		c.Session.IdleTTL.Duration = 30 * time.Minute
	}
	if c.Session.AbsoluteTTL.Duration == 0 {
		c.Session.AbsoluteTTL.Duration = 24 * time.Hour
	}
	if c.Session.CacheTTL.Duration == 0 {
		c.Session.CacheTTL.Duration = 30 * time.Second
	}
	if c.Session.TouchInterval.Duration == 0 {
		c.Session.TouchInterval.Duration = 2 * time.Minute
	}
	if c.Token.AccessTTL.Duration == 0 {
		c.Token.AccessTTL.Duration = 10 * time.Minute
	}
	if c.Token.RefreshTTL.Duration == 0 {
		c.Token.RefreshTTL.Duration = 30 * 24 * time.Hour
	}
	if c.Password.MinBytes == 0 {
		c.Password.MinBytes = 12
	}
	if c.Password.MaxBytes == 0 {
		c.Password.MaxBytes = 4096
	}
	if c.Secrets.PepperVersion == "" {
		c.Secrets.PepperVersion = "v1"
	}
	if c.Passkey.RPName == "" {
		c.Passkey.RPName = "Oark Auth"
	}
}
func (c Config) Validate() error {
	if c.Database.Driver == "" || c.Database.DSN == "" {
		return errors.New("database driver and dsn are required")
	}
	if c.Token.Issuer == "" || c.Token.AccessAudience == "" || c.Token.RefreshAudience == "" {
		return errors.New("token issuer and audiences are required")
	}
	if c.Auth.DefaultTenantID == "" {
		return errors.New("default tenant is required")
	}
	if c.Passkey.RPID == "" || len(c.Passkey.Origins) == 0 {
		return errors.New("passkey rp_id and origins are required")
	}
	_, err := c.DecodeSecrets()
	return err
}
func (c Config) DecodeSecrets() (SecretSet, error) {
	decode := func(name, value string) ([]byte, error) {
		if value == "" {
			return nil, fmt.Errorf("secret %s is required", name)
		}
		b, err := base64.StdEncoding.DecodeString(value)
		if err != nil {
			return nil, fmt.Errorf("secret %s must be standard base64: %w", name, err)
		}
		if len(b) < 32 {
			return nil, fmt.Errorf("secret %s must decode to at least 32 bytes", name)
		}
		return b, nil
	}
	var out SecretSet
	var err error
	for _, item := range []struct {
		name, value string
		dst         *[]byte
	}{{"session_pepper", c.Secrets.SessionPepper, &out.SessionPepper}, {"csrf_pepper", c.Secrets.CSRFPepper, &out.CSRFPepper}, {"device_pepper", c.Secrets.DevicePepper, &out.DevicePepper}, {"token_auth_key", c.Secrets.TokenAuthKey, &out.TokenAuthKey}, {"api_key_pepper", c.Secrets.APIKeyPepper, &out.APIKeyPepper}, {"password_pepper", c.Secrets.PasswordPepper, &out.PasswordPepper}, {"recovery_pepper", c.Secrets.RecoveryPepper, &out.RecoveryPepper}, {"totp_key", c.Secrets.TOTPKey, &out.TOTPKey}} {
		*item.dst, err = decode(item.name, item.value)
		if err != nil {
			return SecretSet{}, err
		}
	}
	out.PepperVersion = c.Secrets.PepperVersion
	return out, nil
}
func EnvBool(name string, fallback bool) bool {
	v := lookupActiveEnvironment(name)
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

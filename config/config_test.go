package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLoadSnakeCaseConfiguration(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString(make([]byte, 32))
	body := `{
      "server":{"address":":9090","secure_cookies":true,"body_limit":2048,"rate_limit":42,"rate_window":"30s"},
      "database":{"driver":"sqlite","dsn":"file:test.db","id":"db","max_open_conns":7,"max_idle_conns":3,"conn_max_lifetime":"1h","conn_max_idle_time":"5m","migrate":true},
      "secrets":{"session_pepper":"` + secret + `","csrf_pepper":"` + secret + `","device_pepper":"` + secret + `","token_auth_key":"` + secret + `","api_key_pepper":"` + secret + `","password_pepper":"` + secret + `","recovery_pepper":"` + secret + `","totp_key":"` + secret + `","pepper_version":"v9"},
      "session":{"idle_ttl":"10m","absolute_ttl":"2h","cache_ttl":"10s","touch_interval":"1m","bind_ip_prefix":true,"bind_user_agent":true},
      "token":{"issuer":"https://auth.example.test","access_audience":"api","refresh_audience":"auth","access_ttl":"5m","refresh_ttl":"720h"},
      "password":{"min_bytes":15,"max_bytes":1024,"blocked":["password"]},
      "smtp":{"enabled":false},
      "passkey":{"rp_id":"example.test","rp_name":"Example","origins":["https://example.test"],"require_user_verification":true},
      "oidc":[],
      "oauth2":[{"id":"github","provider":"github","client_id":"client","client_secret":"secret","redirect_uris":["https://example.test/v1/auth/providers/github/callback"],"allowed_hosts":["github.com","api.github.com"],"allow_http_for_localhost":false,"subject_claim":"id","email_claim":"email","display_name_claim":"name","email_verified_claim":"verified","extra_auth_params":{"prompt":"consent"},"userinfo_headers":{"X-Test":"value"}}],
      "auth":{"default_tenant_id":"tenant","allow_registration":true,"require_verified_email":true,"jit_provisioning":true,"auto_link_verified_email":false,"auto_link_providers":[],"default_roles":["member"],"default_scopes":["profile:read"],"default_permissions":["profile:view"]},
      "tcpguard":{"enabled":true,"policy_dir":"policy","trusted_proxy_headers":false}
    }`
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Address != ":9090" || cfg.Database.MaxOpenConns != 7 || cfg.Session.IdleTTL.Duration != 10*time.Minute || cfg.Passkey.RPID != "example.test" || cfg.Auth.DefaultTenantID != "tenant" || len(cfg.OAuth2) != 1 || cfg.OAuth2[0].Provider != "github" || cfg.OAuth2[0].ExtraAuthParams["prompt"] != "consent" {
		t.Fatalf("configuration was not decoded: %+v", cfg)
	}
}

func TestLoadCreatesConfigAndSecrets(t *testing.T) {
	dir := t.TempDir()
	for _, name := range requiredSecretVariables {
		t.Setenv(name, "")
	}
	configPath := filepath.Join(dir, "config.json")
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Database.Driver != "sqlite" || !cfg.Auth.AllowRegistration {
		t.Fatalf("unexpected generated config: %+v", cfg)
	}
	if _, err := cfg.DecodeSecrets(); err != nil {
		t.Fatalf("generated secrets are invalid: %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, ".env"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf(".env mode=%o, want 600", info.Mode().Perm())
	}
}

func TestDotEnvValuesExpandIntoJSON(t *testing.T) {
	dir := t.TempDir()
	for _, name := range requiredSecretVariables {
		t.Setenv(name, "")
	}
	secret := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	var envBody string
	for _, name := range requiredSecretVariables {
		envBody += name + "=" + secret + "\n"
	}
	envBody += "AUTHX_TEST_ISSUER=https://issuer.from.dotenv\n"
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(envBody), 0o600); err != nil {
		t.Fatal(err)
	}
	body := strings.ReplaceAll(defaultConfigJSON, "http://localhost:8080", "${AUTHX_TEST_ISSUER}")
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Token.Issuer != "https://issuer.from.dotenv" {
		t.Fatalf("issuer=%q", cfg.Token.Issuer)
	}
}

func TestPrepareEnvironmentDoesNotWriteWhenSecretsAreInjected(t *testing.T) {
	dir := t.TempDir()
	secret := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	for _, name := range requiredSecretVariables {
		t.Setenv(name, secret)
	}
	path := filepath.Join(dir, ".env")
	values, err := PrepareEnvironment(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(values) != 0 {
		t.Fatalf("unexpected dotenv values: %#v", values)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("dotenv file was unexpectedly created: %v", err)
	}
}

func TestDotEnvReloadIsVisibleWithoutMutatingProcessEnvironment(t *testing.T) {
	dir := t.TempDir()
	for _, name := range requiredSecretVariables {
		t.Setenv(name, "")
	}
	t.Setenv("AUTHX_TEST_ISSUER", "")
	t.Setenv("AUTHX_DEMO_FEATURES", "")
	secret := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	writeEnv := func(issuer string, demo bool) {
		t.Helper()
		var body strings.Builder
		for _, name := range requiredSecretVariables {
			body.WriteString(name + "=" + secret + "\n")
		}
		body.WriteString("AUTHX_TEST_ISSUER=" + issuer + "\n")
		body.WriteString("AUTHX_DEMO_FEATURES=" + strconv.FormatBool(demo) + "\n")
		if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(body.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	configBody := strings.ReplaceAll(defaultConfigJSON, "http://localhost:8080", "${AUTHX_TEST_ISSUER}")
	configPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(configPath, []byte(configBody), 0o600); err != nil {
		t.Fatal(err)
	}

	writeEnv("https://issuer.one", false)
	first, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if first.Token.Issuer != "https://issuer.one" || EnvBool("AUTHX_DEMO_FEATURES", true) {
		t.Fatalf("first load did not use dotenv: issuer=%q demo=%v", first.Token.Issuer, EnvBool("AUTHX_DEMO_FEATURES", true))
	}

	writeEnv("https://issuer.two", true)
	second, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if second.Token.Issuer != "https://issuer.two" || !EnvBool("AUTHX_DEMO_FEATURES", false) {
		t.Fatalf("reload did not observe dotenv edit: issuer=%q demo=%v", second.Token.Issuer, EnvBool("AUTHX_DEMO_FEATURES", false))
	}
	if got := os.Getenv("AUTHX_TEST_ISSUER"); got != "" {
		t.Fatalf("dotenv leaked into process environment: %q", got)
	}
}

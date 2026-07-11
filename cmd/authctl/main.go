package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/oarkflow/authx/authx"
	"github.com/oarkflow/authx/config"
	"github.com/oarkflow/authx/store/sqlstore"
	securepassword "github.com/oarkflow/securetoken/pkg/password"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "init":
		err = initialize(os.Args[2:], false)
	case "doctor":
		err = initialize(os.Args[2:], true)
	case "create-user":
		err = createUser(os.Args[2:])
	case "verify-audit":
		err = verifyAudit(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "authctl:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: authctl <init|doctor|create-user|verify-audit> [options]")
	os.Exit(2)
}

func initialize(args []string, doctor bool) error {
	name := "init"
	if doctor {
		name = "doctor"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	configPath := fs.String("config", "config.json", "configuration file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	if _, err := cfg.DecodeSecrets(); err != nil {
		return err
	}
	store, err := sqlstore.Open(context.Background(), sqlstore.Config{
		Driver: cfg.Database.Driver, DSN: cfg.Database.DSN, ID: cfg.Database.ID + "-init",
		MaxOpenConns: cfg.Database.MaxOpenConns, MaxIdleConns: cfg.Database.MaxIdleConns,
		ConnMaxLifetime: cfg.Database.ConnMaxLifetime.Duration, ConnMaxIdleTime: cfg.Database.ConnMaxIdleTime.Duration,
		Migrate: true,
	})
	if err != nil {
		return err
	}
	defer store.Close()
	if doctor {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := store.DB().PingContext(ctx); err != nil {
			return fmt.Errorf("database health check: %w", err)
		}
	}
	fmt.Printf("authx %s successful config=%s driver=%s address=%s secrets=ready migrations=ready\n", name, *configPath, cfg.Database.Driver, cfg.Server.Address)
	return nil
}

func createUser(args []string) error {
	fs := flag.NewFlagSet("create-user", flag.ContinueOnError)
	configPath := fs.String("config", "config.json", "configuration file")
	email := fs.String("email", "", "user email")
	displayName := fs.String("display-name", "", "display name")
	tenant := fs.String("tenant", "", "tenant ID; defaults to config")
	roles := fs.String("roles", "admin", "comma-separated roles")
	scopes := fs.String("scopes", "profile:read", "comma-separated scopes")
	permissions := fs.String("permissions", "profile:view,api_keys:manage", "comma-separated permissions")
	passwordFile := fs.String("password-file", "", "file containing the initial password")
	passwordEnv := fs.String("password-env", "AUTHX_ADMIN_PASSWORD", "environment variable containing the initial password")
	verified := fs.Bool("email-verified", true, "mark email as verified")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *email == "" {
		return fmt.Errorf("-email is required")
	}
	password, err := readSecret(*passwordFile, *passwordEnv)
	if err != nil {
		return err
	}
	defer zero(password)
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	secrets, err := cfg.DecodeSecrets()
	if err != nil {
		return err
	}
	store, err := sqlstore.Open(context.Background(), sqlstore.Config{Driver: cfg.Database.Driver, DSN: cfg.Database.DSN, ID: cfg.Database.ID + "-ctl", MaxOpenConns: cfg.Database.MaxOpenConns, MaxIdleConns: cfg.Database.MaxIdleConns, ConnMaxLifetime: cfg.Database.ConnMaxLifetime.Duration, ConnMaxIdleTime: cfg.Database.ConnMaxIdleTime.Duration, Migrate: cfg.Database.Migrate})
	if err != nil {
		return err
	}
	defer store.Close()
	policy := securepassword.DefaultHashPolicy()
	policy.Pepper = secrets.PasswordPepper
	policy.MinPasswordBytes = cfg.Password.MinBytes
	policy.MaxPasswordBytes = cfg.Password.MaxBytes
	policy.Blocklist = securepassword.NewMemoryBlocklist(cfg.Password.Blocked...)
	provider, err := authx.NewPasswordProvider("password", store, policy, secrets.PepperVersion)
	if err != nil {
		return err
	}
	id, err := authx.RandomToken(18)
	if err != nil {
		return err
	}
	tenantID := *tenant
	if tenantID == "" {
		tenantID = cfg.Auth.DefaultTenantID
	}
	membership := authx.Membership{Roles: csv(*roles), Scopes: csv(*scopes), Permissions: csv(*permissions)}
	if err := provider.Register(context.Background(), authx.User{ID: id, Email: *email, DisplayName: *displayName, EmailVerified: *verified}, tenantID, password, membership); err != nil {
		return err
	}
	fmt.Printf("created user=%s tenant=%s email=%s roles=%s\n", id, tenantID, *email, strings.Join(membership.Roles, ","))
	return nil
}

func verifyAudit(args []string) error {
	fs := flag.NewFlagSet("verify-audit", flag.ContinueOnError)
	configPath := fs.String("config", "config.json", "configuration file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	store, err := sqlstore.Open(context.Background(), sqlstore.Config{Driver: cfg.Database.Driver, DSN: cfg.Database.DSN, ID: cfg.Database.ID + "-audit", MaxOpenConns: 1, MaxIdleConns: 1})
	if err != nil {
		return err
	}
	defer store.Close()
	var after uint64
	var records []authx.AuditEvent
	for {
		batch, err := store.ListAudit(context.Background(), after, 10_000)
		if err != nil {
			return err
		}
		if len(batch) == 0 {
			break
		}
		records = append(records, batch...)
		after = batch[len(batch)-1].Sequence
	}
	if err := authx.VerifyAuditChain(records); err != nil {
		return err
	}
	fmt.Printf("verified audit records=%d at=%s\n", len(records), time.Now().UTC().Format(time.RFC3339))
	return nil
}

func readSecret(path, env string) ([]byte, error) {
	var b []byte
	var err error
	if path != "" {
		b, err = os.ReadFile(path)
		if err != nil {
			return nil, err
		}
	} else {
		b = []byte(os.Getenv(env))
	}
	b = []byte(strings.TrimRight(string(b), "\r\n"))
	if len(b) == 0 {
		return nil, fmt.Errorf("password is empty; use -password-file or %s", env)
	}
	return b, nil
}
func csv(v string) []string {
	parts := strings.Split(v, ",")
	out := parts[:0]
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

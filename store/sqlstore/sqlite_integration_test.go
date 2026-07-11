package sqlstore

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/oarkflow/authx/authx"
)

func TestSQLiteLifecycleIntegration(t *testing.T) {
	if os.Getenv("AUTHX_INTEGRATION_SQLITE") != "1" {
		t.Skip("set AUTHX_INTEGRATION_SQLITE=1 to run the official squealx SQLite integration test")
	}
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "authx.db")
	store, err := Open(ctx, Config{Driver: "sqlite", DSN: path, ID: "integration", Migrate: true, MaxOpenConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Now().UTC()
	user := authx.User{ID: "integration-user", Email: "integration@example.com", EmailCanonical: "integration@example.com", EmailVerified: true, Status: authx.UserActive, CredentialVersion: 1, CreatedAt: now, UpdatedAt: now}
	if err := store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetUser(ctx, user.ID); err != nil {
		t.Fatal(err)
	}
	session := authx.Session{ID: "integration-session", SecretHash: []byte("integration-secret-hash"), UserID: user.ID, TenantID: "tenant", AuthMethod: authx.MethodPassword, Assurance: authx.AAL1, AuthenticatedAt: now, CredentialVersion: 1, EntitlementVersion: 1, PolicyVersion: 1, CreatedAt: now, LastSeenAt: now, IdleExpiresAt: now.Add(time.Hour), AbsoluteExpiresAt: now.Add(24 * time.Hour)}
	if err := store.CreateSession(ctx, session); err != nil {
		t.Fatal(err)
	}
	if err := store.RevokeSession(ctx, session.ID, now, "integration"); err != nil {
		t.Fatal(err)
	}
	revoked, err := store.IsRevoked(ctx, "session", session.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	if !revoked {
		t.Fatal("expected durable session token revocation")
	}
}

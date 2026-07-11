package authx

import (
	"context"
	"errors"
	"testing"
	"time"
)

func testStoreWithUser(t testing.TB) (*MemoryStore, User, Membership) {
	t.Helper()
	store := NewMemoryStore()
	now := time.Now().UTC()
	user := User{ID: "user-1", Email: "person@example.com", EmailCanonical: "person@example.com", EmailVerified: true, Status: UserActive, CredentialVersion: 1, CreatedAt: now, UpdatedAt: now}
	membership := Membership{UserID: user.ID, TenantID: "tenant-1", Status: UserActive, Roles: []string{"member"}, Scopes: []string{"profile:read"}, Permissions: []string{"profile:view"}, EntitlementVersion: 1, TenantPolicyVersion: 1, CreatedAt: now, UpdatedAt: now}
	if err := store.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertMembership(context.Background(), membership); err != nil {
		t.Fatal(err)
	}
	return store, user, membership
}

func TestSessionLifecycle(t *testing.T) {
	store, user, membership := testStoreWithUser(t)
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	manager, err := NewSessionManager(store, SessionConfig{SecretPepper: key, CSRFPepper: append([]byte(nil), key...), DevicePepper: append([]byte(nil), key...), IdleTTL: time.Hour, AbsoluteTTL: 24 * time.Hour, CacheTTL: time.Minute, BindIPPrefix: true, BindUserAgent: true})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	principal := Principal{SubjectID: user.ID, TenantID: membership.TenantID, Roles: membership.Roles, Scopes: membership.Scopes, Permissions: membership.Permissions, AuthMethod: MethodPassword, Assurance: AAL1, AuthenticatedAt: time.Now().UTC(), CredentialVersion: 1, EntitlementVersion: 1, TenantPolicyVersion: 1}
	token, csrf, created, err := manager.Create(context.Background(), principal, "192.0.2.10", "test-agent", "device-1")
	if err != nil {
		t.Fatal(err)
	}
	got, err := manager.Authenticate(context.Background(), token, "192.0.2.99", "test-agent")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != created.ID {
		t.Fatalf("session id=%q want=%q", got.ID, created.ID)
	}
	if err := manager.ValidateCSRF(got, csrf, csrf); err != nil {
		t.Fatal(err)
	}
	if err := manager.ValidateCSRF(got, csrf, "wrong"); !errors.Is(err, ErrCSRF) {
		t.Fatalf("csrf error=%v", err)
	}
	if _, err := manager.Authenticate(context.Background(), token, "198.51.100.1", "test-agent"); !errors.Is(err, ErrSessionBinding) {
		t.Fatalf("binding error=%v", err)
	}
	if err := manager.Revoke(context.Background(), created.ID, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Authenticate(context.Background(), token, "192.0.2.99", "test-agent"); err == nil {
		t.Fatal("revoked session authenticated")
	}
}

func TestSessionStepUpAndDurableTokenRevocation(t *testing.T) {
	store, user, membership := testStoreWithUser(t)
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(255 - i)
	}
	manager, err := NewSessionManager(store, SessionConfig{
		SecretPepper: key, CSRFPepper: append([]byte(nil), key...), DevicePepper: append([]byte(nil), key...),
		IdleTTL: time.Hour, AbsoluteTTL: 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	principal := Principal{
		SubjectID: user.ID, TenantID: membership.TenantID, AuthMethod: MethodPassword,
		Assurance: AAL1, AuthenticatedAt: time.Now().UTC(), CredentialVersion: 1,
		EntitlementVersion: 1, TenantPolicyVersion: 1,
	}
	_, _, session, err := manager.Create(context.Background(), principal, "192.0.2.10", "agent", "device")
	if err != nil {
		t.Fatal(err)
	}
	upgraded, err := manager.StepUp(context.Background(), session.ID, MethodTOTP, AAL2)
	if err != nil {
		t.Fatal(err)
	}
	if upgraded.Assurance != AAL2 || !upgraded.AuthMethod.Has(MethodTOTP) {
		t.Fatalf("session was not upgraded: %+v", upgraded)
	}
	if err := manager.Revoke(context.Background(), session.ID, "security_test"); err != nil {
		t.Fatal(err)
	}
	revoked, err := store.IsRevoked(context.Background(), "session", session.ID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if !revoked {
		t.Fatal("session revocation was not persisted for access-token validation")
	}
}

package authx

import (
	"context"
	"testing"
	"time"
)

func TestAccessTokenPreservesAuthorizationAndAssurance(t *testing.T) {
	store, user, membership := testStoreWithUser(t)
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	manager, err := NewTokenManager(store, TokenConfig{Issuer: "issuer", AccessAudience: "api", RefreshAudience: "auth", AuthKey: key, AccessTTL: time.Minute, RefreshTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	principal := Principal{SubjectID: user.ID, TenantID: membership.TenantID, SessionID: "session-1", Roles: []string{"admin"}, Scopes: []string{"read"}, Permissions: []string{"payments:create"}, AuthMethod: MethodPasskey, Assurance: AAL2, AuthenticatedAt: now, CredentialVersion: 4, EntitlementVersion: 5, TenantPolicyVersion: 6, PhishingResistant: true}
	pair, err := manager.Issue(context.Background(), principal)
	if err != nil {
		t.Fatal(err)
	}
	got, err := manager.VerifyAccess(context.Background(), pair.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if got.Assurance != AAL2 || !got.PhishingResistant || !ContainsString(got.Permissions, "payments:create") || got.CredentialVersion != 4 || got.EntitlementVersion != 5 || got.TenantPolicyVersion != 6 || got.AuthenticatedAt.Unix() != now.Unix() {
		t.Fatalf("principal not preserved: %+v", got)
	}
}

func TestRefreshRotationPreservesFamily(t *testing.T) {
	store, user, membership := testStoreWithUser(t)
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	manager, err := NewTokenManager(store, TokenConfig{Issuer: "issuer", AccessAudience: "api", RefreshAudience: "auth", AuthKey: key})
	if err != nil {
		t.Fatal(err)
	}
	principal := Principal{SubjectID: user.ID, TenantID: membership.TenantID, SessionID: "session-1", AuthMethod: MethodPassword, Assurance: AAL1, AuthenticatedAt: time.Now(), CredentialVersion: 1, EntitlementVersion: 1, TenantPolicyVersion: 1}
	if _, err := manager.issue(context.Background(), principal, "family-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.issue(context.Background(), principal, "family-1"); err != nil {
		t.Fatal(err)
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	if len(store.refresh) != 2 {
		t.Fatalf("grants=%d", len(store.refresh))
	}
	for _, grant := range store.refresh {
		if grant.FamilyID != "family-1" {
			t.Fatalf("family=%q", grant.FamilyID)
		}
	}
}

func TestAccessTokenRevocationInvalidatesNegativeCache(t *testing.T) {
	store, user, membership := testStoreWithUser(t)
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 11)
	}
	manager, err := NewTokenManager(store, TokenConfig{Issuer: "issuer", AccessAudience: "api", RefreshAudience: "auth", AuthKey: key, RevocationTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	principal := Principal{SubjectID: user.ID, TenantID: membership.TenantID, SessionID: "session-revoke", AuthMethod: MethodPassword, Assurance: AAL1, AuthenticatedAt: now, CredentialVersion: 1, EntitlementVersion: 1, TenantPolicyVersion: 1}
	if err := store.CreateSession(context.Background(), Session{ID: principal.SessionID, SecretHash: []byte("secret"), UserID: user.ID, TenantID: membership.TenantID, AuthMethod: MethodPassword, Assurance: AAL1, AuthenticatedAt: now, CredentialVersion: 1, EntitlementVersion: 1, PolicyVersion: 1, CreatedAt: now, LastSeenAt: now, IdleExpiresAt: now.Add(time.Hour), AbsoluteExpiresAt: now.Add(24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	pair, err := manager.Issue(context.Background(), principal)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.VerifyAccess(context.Background(), pair.AccessToken); err != nil {
		t.Fatal(err)
	}
	if err := store.RevokeSession(context.Background(), principal.SessionID, now, "test"); err != nil {
		t.Fatal(err)
	}
	manager.Invalidate(Invalidation{Kind: "revocation", Key: "session:" + principal.SessionID})
	if _, err := manager.VerifyAccess(context.Background(), pair.AccessToken); err == nil {
		t.Fatal("revoked access token was accepted after invalidation")
	}
}

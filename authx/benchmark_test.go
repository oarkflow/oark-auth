package authx

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func BenchmarkCompiledPolicyAllow(b *testing.B) {
	a := NewAuthorizer()
	_ = a.Publish([]PolicySpec{{ID: "p", RequiredRoles: []string{"member"}, RequiredScopes: []string{"read"}, AllowedCIDRs: []string{"192.0.2.0/24"}}})
	p, _ := a.Policy("p")
	req := &RequestContext{Principal: Principal{SubjectID: "u", Roles: []string{"member"}, Scopes: []string{"read"}, Assurance: AAL1, AuthenticatedAt: time.Now()}, IP: netip.MustParseAddr("192.0.2.1"), Now: time.Now()}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if d := p.Evaluate(ctx, req); d.Code != DecisionAllow {
			b.Fatal(d)
		}
	}
}
func BenchmarkSessionCacheHit(b *testing.B) {
	store, user, membership := testStoreWithUser(b)
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	m, _ := NewSessionManager(store, SessionConfig{SecretPepper: key, CSRFPepper: append([]byte(nil), key...), DevicePepper: append([]byte(nil), key...), IdleTTL: time.Hour, AbsoluteTTL: time.Hour, CacheTTL: time.Hour})
	defer m.Close()
	token, _, _, _ := m.Create(context.Background(), Principal{SubjectID: user.ID, TenantID: membership.TenantID, CredentialVersion: 1, EntitlementVersion: 1, TenantPolicyVersion: 1, AuthenticatedAt: time.Now()}, "192.0.2.1", "agent", "d")
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := m.Authenticate(ctx, token, "192.0.2.1", "agent"); err != nil {
			b.Fatal(err)
		}
	}
}

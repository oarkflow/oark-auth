package authx

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

type testFunds struct {
	balance  FundBalance
	reserved FundsReservation
}

func (f *testFunds) Balance(context.Context, string, string, string) (FundBalance, error) {
	return f.balance, nil
}
func (f *testFunds) Reserve(_ context.Context, r FundsReservation) (FundsReservationResult, error) {
	f.reserved = r
	return FundsReservationResult{ReservationID: "r-1", Available: f.balance.Available - r.Amount, ExpiresAt: r.ExpiresAt}, nil
}
func (*testFunds) Release(context.Context, string, string) error { return nil }
func (*testFunds) Commit(context.Context, string, string) error  { return nil }

func TestCompiledPolicyWithFundsObligation(t *testing.T) {
	funds := &testFunds{balance: FundBalance{Available: 10000, Currency: "USD", Version: 7}}
	authorizer := NewAuthorizer(FundsCheck{Provider: funds})
	if err := authorizer.Publish([]PolicySpec{{ID: "pay", Actions: []string{"payment:create"}, RequiredRoles: []string{"payer"}, RequiredScopes: []string{"payments:write"}, AllowedCIDRs: []string{"192.0.2.0/24"}, MinAssurance: AAL2, MaxAuthenticationAge: 5 * time.Minute, CheckNames: []string{"funds"}, DenyByDefault: true}}); err != nil {
		t.Fatal(err)
	}
	req := &RequestContext{Principal: Principal{SubjectID: "u", TenantID: "t", Roles: []string{"payer"}, Scopes: []string{"payments:write"}, Assurance: AAL2, AuthenticatedAt: time.Now().UTC()}, Action: "payment:create", Resource: "payment", IP: netip.MustParseAddr("192.0.2.8"), Amount: 2500, Currency: "USD", Now: time.Now().UTC()}
	decision := authorizer.Authorize(context.Background(), "pay", req)
	if decision.Code != DecisionAllow {
		t.Fatalf("decision=%+v", decision)
	}
	result, found, err := ExecuteFundsObligation(context.Background(), funds, req, decision, "idem-1")
	if err != nil || !found || result.ReservationID == "" {
		t.Fatalf("reservation result=%+v found=%v err=%v", result, found, err)
	}
	if funds.reserved.Amount != 2500 {
		t.Fatalf("reserved=%d", funds.reserved.Amount)
	}
}
func TestPolicyStepUp(t *testing.T) {
	a := NewAuthorizer()
	_ = a.Publish([]PolicySpec{{ID: "sensitive", MinAssurance: AAL2}})
	d := a.Authorize(context.Background(), "sensitive", &RequestContext{Principal: Principal{SubjectID: "u", Assurance: AAL1, AuthenticatedAt: time.Now()}})
	if d.Code != DecisionStepUp {
		t.Fatalf("code=%v", d.Code)
	}
}

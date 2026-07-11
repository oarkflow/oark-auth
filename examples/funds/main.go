package main

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/oarkflow/authx/authx"
)

type account struct {
	available int64
	currency  string
	version   uint64
}
type reservation struct {
	id        string
	key       string
	accountID string
	amount    int64
	expires   time.Time
	committed bool
}
type memoryFunds struct {
	mu           sync.Mutex
	accounts     map[string]account
	reservations map[string]reservation
	byKey        map[string]string
}

func newFunds() *memoryFunds {
	return &memoryFunds{accounts: map[string]account{"account-1": {available: 250_00, currency: "USD", version: 1}}, reservations: map[string]reservation{}, byKey: map[string]string{}}
}
func (m *memoryFunds) Balance(_ context.Context, _, accountID, currency string) (authx.FundBalance, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.accounts[accountID]
	if !ok || a.currency != currency {
		return authx.FundBalance{}, authx.ErrAuthorization
	}
	return authx.FundBalance{Available: a.available, Currency: a.currency, Version: a.version}, nil
}
func (m *memoryFunds) Reserve(_ context.Context, req authx.FundsReservation) (authx.FundsReservationResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if id, ok := m.byKey[req.IdempotencyKey]; ok {
		r := m.reservations[id]
		return authx.FundsReservationResult{ReservationID: r.id, Available: m.accounts[r.accountID].available, ExpiresAt: r.expires}, nil
	}
	a, ok := m.accounts[req.AccountID]
	if !ok || a.currency != req.Currency || a.available < req.Amount {
		return authx.FundsReservationResult{}, errors.New("insufficient funds")
	}
	a.available -= req.Amount
	a.version++
	m.accounts[req.AccountID] = a
	id := fmt.Sprintf("reserve-%d", len(m.reservations)+1)
	r := reservation{id: id, key: req.IdempotencyKey, accountID: req.AccountID, amount: req.Amount, expires: req.ExpiresAt}
	m.reservations[id] = r
	m.byKey[req.IdempotencyKey] = id
	return authx.FundsReservationResult{ReservationID: id, Available: a.available, ExpiresAt: r.expires}, nil
}
func (m *memoryFunds) Release(_ context.Context, id, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.reservations[id]
	if !ok || r.committed {
		return authx.ErrConflict
	}
	a := m.accounts[r.accountID]
	a.available += r.amount
	a.version++
	m.accounts[r.accountID] = a
	delete(m.byKey, r.key)
	delete(m.reservations, id)
	return nil
}
func (m *memoryFunds) Commit(_ context.Context, id, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.reservations[id]
	if !ok {
		return authx.ErrInvalidInput
	}
	r.committed = true
	m.reservations[id] = r
	return nil
}
func main() {
	funds := newFunds()
	authorizer := authx.NewAuthorizer(authx.FundsCheck{Provider: funds, AccountAttribute: "account_id"})
	if err := authorizer.Publish([]authx.PolicySpec{{ID: "payments.create", RequiredPermissions: []string{"payments:create"}, MinAssurance: authx.AAL2, CheckNames: []string{"funds"}, DenyByDefault: true}}); err != nil {
		panic(err)
	}
	req := &authx.RequestContext{Principal: authx.Principal{SubjectID: "user-1", TenantID: "tenant-1", Permissions: []string{"payments:create"}, Assurance: authx.AAL2, AuthenticatedAt: time.Now()}, Action: "create", Resource: "payment", Amount: 100_00, Currency: "USD", Attributes: map[string]any{"account_id": "account-1"}, Now: time.Now()}
	decision := authorizer.Authorize(context.Background(), "payments.create", req)
	result, required, err := authx.ExecuteFundsObligation(context.Background(), funds, req, decision, "payment-request-42")
	if err != nil || !required {
		panic(fmt.Sprintf("reservation failed: required=%v err=%v", required, err))
	}
	if err := funds.Commit(context.Background(), result.ReservationID, "payment-request-42"); err != nil {
		panic(err)
	}
	fmt.Printf("payment authorized reservation=%s remaining=%d\n", result.ReservationID, result.Available)
}

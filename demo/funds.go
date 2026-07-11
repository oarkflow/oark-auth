// Package demo contains local-only adapters used by the embedded browser
// console. They exercise production interfaces without becoming production
// persistence implementations.
package demo

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/oarkflow/authx/authx"
)

type account struct {
	Available int64
	Currency  string
	Version   uint64
}

type reservation struct {
	ID             string
	TenantID       string
	AccountID      string
	Amount         int64
	Currency       string
	IdempotencyKey string
	ExpiresAt      time.Time
	Committed      bool
}

// MemoryFunds is a concurrency-safe demonstration of the FundsProvider
// contract. It performs authoritative checks and atomic reservations under one
// lock. Production deployments should replace it with their transactional
// wallet/ledger implementation.
type MemoryFunds struct {
	mu           sync.Mutex
	accounts     map[string]account
	reservations map[string]reservation
	byKey        map[string]string
	now          func() time.Time
}

func NewMemoryFunds() *MemoryFunds {
	return &MemoryFunds{
		accounts:     make(map[string]account),
		reservations: make(map[string]reservation),
		byKey:        make(map[string]string),
		now:          time.Now,
	}
}

func (m *MemoryFunds) Seed(tenantID, accountID, currency string, available int64) {
	m.mu.Lock()
	m.accounts[fundsKey(tenantID, accountID)] = account{Available: available, Currency: currency, Version: 1}
	m.mu.Unlock()
}

func (m *MemoryFunds) Balance(_ context.Context, tenantID, accountID, currency string) (authx.FundBalance, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.releaseExpiredLocked(m.now().UTC())
	entry, ok := m.accounts[fundsKey(tenantID, accountID)]
	if !ok || entry.Currency != currency {
		return authx.FundBalance{}, authx.ErrAuthorization
	}
	return authx.FundBalance{Available: entry.Available, Currency: entry.Currency, Version: entry.Version}, nil
}

func (m *MemoryFunds) Reserve(_ context.Context, req authx.FundsReservation) (authx.FundsReservationResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now().UTC()
	m.releaseExpiredLocked(now)
	if req.IdempotencyKey == "" || req.TenantID == "" || req.AccountID == "" || req.Amount <= 0 || req.Currency == "" {
		return authx.FundsReservationResult{}, authx.ErrInvalidInput
	}
	idempotencyKey := req.TenantID + "\x00" + req.IdempotencyKey
	if id, ok := m.byKey[idempotencyKey]; ok {
		current := m.reservations[id]
		entry := m.accounts[fundsKey(current.TenantID, current.AccountID)]
		return authx.FundsReservationResult{ReservationID: current.ID, Available: entry.Available, ExpiresAt: current.ExpiresAt}, nil
	}
	key := fundsKey(req.TenantID, req.AccountID)
	entry, ok := m.accounts[key]
	if !ok || entry.Currency != req.Currency || entry.Available < req.Amount {
		return authx.FundsReservationResult{}, authx.ErrAuthorization
	}
	id, err := authx.RandomToken(18)
	if err != nil {
		return authx.FundsReservationResult{}, err
	}
	expiresAt := req.ExpiresAt
	if !expiresAt.After(now) {
		expiresAt = now.Add(2 * time.Minute)
	}
	entry.Available -= req.Amount
	entry.Version++
	m.accounts[key] = entry
	current := reservation{ID: id, TenantID: req.TenantID, AccountID: req.AccountID, Amount: req.Amount, Currency: req.Currency, IdempotencyKey: idempotencyKey, ExpiresAt: expiresAt}
	m.reservations[id] = current
	m.byKey[idempotencyKey] = id
	return authx.FundsReservationResult{ReservationID: id, Available: entry.Available, ExpiresAt: expiresAt}, nil
}

func (m *MemoryFunds) Release(_ context.Context, reservationID, idempotencyKey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	current, ok := m.reservations[reservationID]
	if !ok || current.Committed {
		return authx.ErrConflict
	}
	if idempotencyKey != "" && current.IdempotencyKey != current.TenantID+"\x00"+idempotencyKey {
		return authx.ErrAuthorization
	}
	m.releaseLocked(current)
	return nil
}

func (m *MemoryFunds) Commit(_ context.Context, reservationID, idempotencyKey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	current, ok := m.reservations[reservationID]
	if !ok {
		return authx.ErrInvalidInput
	}
	if idempotencyKey != "" && current.IdempotencyKey != current.TenantID+"\x00"+idempotencyKey {
		return authx.ErrAuthorization
	}
	current.Committed = true
	m.reservations[reservationID] = current
	return nil
}

func (m *MemoryFunds) releaseExpiredLocked(now time.Time) {
	for _, current := range m.reservations {
		if !current.Committed && !now.Before(current.ExpiresAt) {
			m.releaseLocked(current)
		}
	}
}

func (m *MemoryFunds) releaseLocked(current reservation) {
	key := fundsKey(current.TenantID, current.AccountID)
	entry := m.accounts[key]
	entry.Available += current.Amount
	entry.Version++
	m.accounts[key] = entry
	delete(m.byKey, current.IdempotencyKey)
	delete(m.reservations, current.ID)
}

func fundsKey(tenantID, accountID string) string {
	return fmt.Sprintf("%s\x00%s", tenantID, accountID)
}

package demo

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/oarkflow/authx/authx"
)

func TestMemoryFundsAtomicReservationAndIdempotency(t *testing.T) {
	funds := NewMemoryFunds()
	funds.Seed("tenant", "account", "USD", 1000)
	req := authx.FundsReservation{TenantID: "tenant", AccountID: "account", Currency: "USD", Amount: 700, IdempotencyKey: "request-1", ExpiresAt: time.Now().Add(time.Minute)}

	var wg sync.WaitGroup
	results := make(chan authx.FundsReservationResult, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, err := funds.Reserve(context.Background(), req)
			if err != nil {
				t.Errorf("reserve: %v", err)
				return
			}
			results <- result
		}()
	}
	wg.Wait()
	close(results)
	var first string
	for result := range results {
		if first == "" {
			first = result.ReservationID
		} else if result.ReservationID != first {
			t.Fatalf("idempotent reservations differ: %q != %q", result.ReservationID, first)
		}
	}
	balance, err := funds.Balance(context.Background(), "tenant", "account", "USD")
	if err != nil {
		t.Fatal(err)
	}
	if balance.Available != 300 {
		t.Fatalf("available=%d want 300", balance.Available)
	}
}

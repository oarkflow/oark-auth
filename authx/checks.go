package authx

import (
	"context"
	"errors"
	"time"
)

type FundBalance struct {
	Available int64
	Currency  string
	Version   uint64
}

type FundsProvider interface {
	Balance(context.Context, string, string, string) (FundBalance, error)
	Reserve(context.Context, FundsReservation) (FundsReservationResult, error)
	Release(context.Context, string, string) error
	Commit(context.Context, string, string) error
}

type FundsReservation struct {
	IdempotencyKey string
	TenantID       string
	SubjectID      string
	AccountID      string
	Amount         int64
	Currency       string
	ExpiresAt      time.Time
}

type FundsReservationResult struct {
	ReservationID string
	Available     int64
	ExpiresAt     time.Time
}

type FundsCheck struct {
	Provider         FundsProvider
	AccountAttribute string
	ReserveTTL       time.Duration
}

func (c FundsCheck) Name() string { return "funds" }
func (c FundsCheck) Cost() uint16 { return 1000 }
func (c FundsCheck) Evaluate(ctx context.Context, req *RequestContext) (CheckResult, error) {
	if c.Provider == nil || req == nil || req.Amount <= 0 || req.Currency == "" {
		return CheckResult{Code: DecisionDeny, Reason: "invalid_funds_request"}, nil
	}
	accountID := req.Principal.SubjectID
	if c.AccountAttribute != "" && req.Attributes != nil {
		if v, ok := req.Attributes[c.AccountAttribute].(string); ok && v != "" {
			accountID = v
		}
	}
	balance, err := c.Provider.Balance(ctx, req.Principal.TenantID, accountID, req.Currency)
	if err != nil {
		return CheckResult{}, err
	}
	if balance.Currency != req.Currency || balance.Available < req.Amount {
		return CheckResult{Code: DecisionDeny, Reason: "insufficient_funds", Attributes: map[string]any{"available": balance.Available, "balance_version": balance.Version}}, nil
	}
	ttl := c.ReserveTTL
	if ttl <= 0 {
		ttl = 2 * time.Minute
	}
	return CheckResult{
		Code:        DecisionAllow,
		Attributes:  map[string]any{"available": balance.Available, "balance_version": balance.Version},
		Obligations: []Obligation{{Kind: ObligationReserveFunds, Parameters: map[string]any{"account_id": accountID, "amount": req.Amount, "currency": req.Currency, "expires_in_seconds": int64(ttl / time.Second)}}},
	}, nil
}

func ExecuteFundsObligation(ctx context.Context, provider FundsProvider, req *RequestContext, decision Decision, idempotencyKey string) (FundsReservationResult, bool, error) {
	if decision.Code != DecisionAllow || provider == nil || req == nil {
		return FundsReservationResult{}, false, nil
	}
	for _, o := range decision.Obligations {
		if o.Kind != ObligationReserveFunds {
			continue
		}
		accountID, _ := o.Parameters["account_id"].(string)
		amount, ok := asInt64(o.Parameters["amount"])
		currency, _ := o.Parameters["currency"].(string)
		seconds, _ := asInt64(o.Parameters["expires_in_seconds"])
		if !ok || idempotencyKey == "" {
			return FundsReservationResult{}, true, ErrInvalidInput
		}
		result, err := provider.Reserve(ctx, FundsReservation{
			IdempotencyKey: idempotencyKey, TenantID: req.Principal.TenantID, SubjectID: req.Principal.SubjectID,
			AccountID: accountID, Amount: amount, Currency: currency, ExpiresAt: time.Now().UTC().Add(time.Duration(seconds) * time.Second),
		})
		return result, true, err
	}
	return FundsReservationResult{}, false, nil
}

type TenantStateProvider interface {
	TenantActive(context.Context, string) (bool, error)
}

type TenantActiveCheck struct{ Provider TenantStateProvider }

func (c TenantActiveCheck) Name() string { return "tenant_active" }
func (c TenantActiveCheck) Cost() uint16 { return 100 }
func (c TenantActiveCheck) Evaluate(ctx context.Context, req *RequestContext) (CheckResult, error) {
	if c.Provider == nil || req == nil {
		return CheckResult{}, ErrUnavailable
	}
	active, err := c.Provider.TenantActive(ctx, req.Principal.TenantID)
	if err != nil {
		return CheckResult{}, err
	}
	if !active {
		return CheckResult{Code: DecisionDeny, Reason: "tenant_disabled"}, nil
	}
	return CheckResult{Code: DecisionAllow}, nil
}

type RiskResult struct {
	Score  int
	StepUp bool
	Deny   bool
	Reason string
}
type RiskProvider interface {
	EvaluateRisk(context.Context, *RequestContext) (RiskResult, error)
}
type RiskCheck struct {
	Provider    RiskProvider
	StepUpScore int
	DenyScore   int
}

func (c RiskCheck) Name() string { return "risk" }
func (c RiskCheck) Cost() uint16 { return 800 }
func (c RiskCheck) Evaluate(ctx context.Context, req *RequestContext) (CheckResult, error) {
	if c.Provider == nil {
		return CheckResult{}, ErrUnavailable
	}
	r, err := c.Provider.EvaluateRisk(ctx, req)
	if err != nil {
		return CheckResult{}, err
	}
	attrs := map[string]any{"risk_score": r.Score}
	if r.Deny || (c.DenyScore > 0 && r.Score >= c.DenyScore) {
		return CheckResult{Code: DecisionDeny, Reason: nonempty(r.Reason, "risk_denied"), Attributes: attrs}, nil
	}
	if r.StepUp || (c.StepUpScore > 0 && r.Score >= c.StepUpScore) {
		return CheckResult{Code: DecisionStepUp, Reason: nonempty(r.Reason, "risk_step_up"), Attributes: attrs}, nil
	}
	return CheckResult{Code: DecisionAllow, Attributes: attrs}, nil
}

func asInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case int:
		return int64(x), true
	case uint64:
		if x <= uint64(^uint64(0)>>1) {
			return int64(x), true
		}
	case float64:
		return int64(x), float64(int64(x)) == x
	}
	return 0, false
}
func nonempty(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

var _ = errors.Is

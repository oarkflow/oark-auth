package main

import (
	"net/netip"
	"strings"
	"time"

	"github.com/oarkflow/authx/authx"
	authdemo "github.com/oarkflow/authx/demo"
	"github.com/oarkflow/authx/fhadapter"
	"github.com/oarkflow/fh"
)

func registerDemoRoutes(app *fh.App, service *authx.Service, funds *authdemo.MemoryFunds, authn, csrf fh.HandlerFunc) {
	app.Get("/v1/demo/funds/:account", authn, func(c fh.Ctx) error {
		principal, ok := fhadapter.Principal(c)
		if !ok {
			return c.Status(fh.StatusUnauthorized).JSON(map[string]any{"error": "AUTH_REQUIRED", "message": "authentication is required"})
		}
		currency := strings.ToUpper(strings.TrimSpace(c.Query("currency", "USD")))
		balance, err := funds.Balance(c.Context(), principal.TenantID, c.Param("account"), currency)
		if err != nil {
			return c.Status(fh.StatusNotFound).JSON(map[string]any{"error": "ACCOUNT_NOT_FOUND", "message": "demo account was not found"})
		}
		c.Set(fh.HeaderCacheControlStr, "no-store")
		return c.JSON(map[string]any{"account_id": c.Param("account"), "balance": balance, "development_only": true})
	})

	app.Post("/v1/demo/payments", authn, csrf, func(c fh.Ctx) error {
		principal, ok := fhadapter.Principal(c)
		if !ok {
			return c.Status(fh.StatusUnauthorized).JSON(map[string]any{"error": "AUTH_REQUIRED", "message": "authentication is required"})
		}
		var input struct {
			AccountID string `json:"account_id"`
			Amount    int64  `json:"amount"`
			Currency  string `json:"currency"`
		}
		if c.BodyParser(&input) != nil || strings.TrimSpace(input.AccountID) == "" || input.Amount <= 0 {
			return c.Status(fh.StatusBadRequest).JSON(map[string]any{"error": "INVALID_REQUEST", "message": "account_id and a positive minor-unit amount are required"})
		}
		input.Currency = strings.ToUpper(strings.TrimSpace(input.Currency))
		if input.Currency == "" {
			input.Currency = "USD"
		}
		clientIP, _ := netip.ParseAddr(strings.TrimSpace(c.IP()))
		request := &authx.RequestContext{
			Context:    c.Context(),
			Principal:  principal,
			Action:     "create",
			Resource:   "payment",
			Method:     c.Method(),
			Path:       c.Path(),
			IP:         clientIP,
			Origin:     c.Get(fh.HeaderOriginStr),
			UserAgent:  c.Get(fh.HeaderUserAgentStr),
			Amount:     input.Amount,
			Currency:   input.Currency,
			Attributes: map[string]any{"account_id": input.AccountID},
			Now:        time.Now().UTC(),
		}
		decision := service.Authorize(c.Context(), "payments.create", request)
		switch decision.Code {
		case authx.DecisionStepUp, authx.DecisionChallenge:
			return c.Status(fh.StatusUnauthorized).JSON(map[string]any{"error": "STEP_UP_REQUIRED", "message": "AAL2 and recent authentication are required", "decision": decision})
		case authx.DecisionUnavailable:
			return c.Status(fh.StatusServiceUnavailable).JSON(map[string]any{"error": "AUTHORIZATION_UNAVAILABLE", "message": "authorization data is unavailable", "decision": decision})
		case authx.DecisionAllow:
		default:
			return c.Status(fh.StatusForbidden).JSON(map[string]any{"error": "AUTHORIZATION_DENIED", "message": "payment was denied", "decision": decision})
		}
		idempotencyKey := strings.TrimSpace(c.Get("Idempotency-Key"))
		if idempotencyKey == "" {
			idempotencyKey, _ = authx.RandomToken(18)
		}
		reservation, required, err := authx.ExecuteFundsObligation(c.Context(), funds, request, decision, idempotencyKey)
		if err != nil || !required {
			return c.Status(fh.StatusForbidden).JSON(map[string]any{"error": "FUNDS_RESERVATION_DENIED", "message": "funds could not be reserved", "decision": decision})
		}
		if err := funds.Commit(c.Context(), reservation.ReservationID, idempotencyKey); err != nil {
			_ = funds.Release(c.Context(), reservation.ReservationID, idempotencyKey)
			return c.Status(fh.StatusInternalServerError).JSON(map[string]any{"error": "COMMIT_FAILED", "message": "payment reservation could not be committed"})
		}
		c.Set(fh.HeaderCacheControlStr, "no-store")
		return c.Status(fh.StatusCreated).JSON(map[string]any{
			"status":           "committed",
			"reservation":      reservation,
			"idempotency_key":  idempotencyKey,
			"decision":         decision,
			"development_only": true,
		})
	})
}

package fhadapter

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/oarkflow/fh"
	"github.com/oarkflow/tcpguard"
	tcpguardfh "github.com/oarkflow/tcpguard/adapters/fh"
)

func TCPGuardContextBuilder(trustedProxyHeaders bool) tcpguard.HTTPContextBuilder {
	return tcpguard.HTTPContextBuilder{
		TrustedProxyHeaders: trustedProxyHeaders,
		IdentityExtractor: func(r *http.Request, sec *tcpguard.Context) {
			sec.Identity.ID = r.Header.Get("X-Auth-Subject")
			sec.Identity.Tenant = r.Header.Get("X-Auth-Tenant")
			sec.Identity.Roles = splitCSV(r.Header.Get("X-Auth-Roles"))
			sec.Identity.Permissions = splitCSV(r.Header.Get("X-Auth-Permissions"))
			sec.Identity.AuthMethod = r.Header.Get("X-Auth-Method")
			sec.Session.ID = r.Header.Get("X-Auth-Session")
			sec.Tenant.ID = sec.Identity.Tenant
			if aal, err := strconv.Atoi(r.Header.Get("X-Auth-AAL")); err == nil {
				sec.Identity.Attrs = map[string]any{"aal": aal}
			}
		},
		BusinessExtractor: func(r *http.Request, sec *tcpguard.Context) {
			sec.Business.Action = r.Header.Get("X-Business-Action")
			sec.Business.Entity = r.Header.Get("X-Business-Resource")
			if amount, err := strconv.ParseFloat(r.Header.Get("X-Business-Amount"), 64); err == nil {
				sec.Business.Amount = amount
			}
		},
	}
}

func TCPGuardMiddleware(guard *tcpguard.Guard) fh.HandlerFunc {
	return tcpguardfh.MiddlewareWithConfig(tcpguardfh.Config{
		Guard:          guard,
		Skip:           func(c fh.Ctx) bool { return c.Path() == "/healthz" || c.Path() == "/readyz" },
		HeaderPrefix:   "X-Security",
		ResponsePolicy: tcpguard.ResponseMessagePolicy{IncludeRiskScore: false},
	})
}

func splitCSV(v string) []string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := parts[:0]
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

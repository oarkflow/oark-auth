package authx

import (
	"context"
	"sort"
	"time"
)

type Provider interface {
	ID() string
	Kind() ProviderKind
	Capabilities() Capability
}

type BeginRequest struct {
	TenantID    string
	RedirectURI string
	LoginHint   string
	ReturnTo    string
	IP          string
	UserAgent   string
	Now         time.Time
}

type CallbackRequest struct {
	TenantID    string
	Code        string
	State       string
	RedirectURI string
	IP          string
	UserAgent   string
	Now         time.Time
}

type CredentialRequest struct {
	TenantID   string
	Identifier string
	Secret     []byte
	IP         string
	UserAgent  string
	Now        time.Time
}

type RefreshRequest struct {
	TenantID string
	Token    string
	Now      time.Time
}

type RevokeRequest struct {
	TenantID string
	Subject  string
	Token    string
	Reason   string
	Now      time.Time
}

type ChallengeResponse struct {
	ID          string
	RedirectURL string
	Payload     map[string]any
	ExpiresAt   time.Time
}

type InteractiveProvider interface {
	Provider
	Begin(context.Context, BeginRequest) (ChallengeResponse, error)
	Complete(context.Context, CallbackRequest) (ExternalIdentity, error)
}

type CredentialProvider interface {
	Provider
	VerifyCredential(context.Context, CredentialRequest) (ExternalIdentity, error)
}

type RefreshProvider interface {
	Provider
	Refresh(context.Context, RefreshRequest) (ExternalIdentity, error)
}

type RevocationProvider interface {
	Provider
	Revoke(context.Context, RevokeRequest) error
}

type ProviderRegistry struct {
	providers map[string]Provider
}

func NewProviderRegistry(providers ...Provider) (*ProviderRegistry, error) {
	r := &ProviderRegistry{providers: make(map[string]Provider, len(providers))}
	for _, p := range providers {
		if p == nil || p.ID() == "" {
			return nil, ErrInvalidInput
		}
		if _, exists := r.providers[p.ID()]; exists {
			return nil, ErrConflict
		}
		r.providers[p.ID()] = p
	}
	return r, nil
}

func (r *ProviderRegistry) Register(p Provider) error {
	if r == nil || p == nil || p.ID() == "" {
		return ErrInvalidInput
	}
	if r.providers == nil {
		r.providers = make(map[string]Provider)
	}
	if _, exists := r.providers[p.ID()]; exists {
		return ErrConflict
	}
	r.providers[p.ID()] = p
	return nil
}

func (r *ProviderRegistry) Get(id string) (Provider, bool) {
	if r == nil {
		return nil, false
	}
	p, ok := r.providers[id]
	return p, ok
}

func (r *ProviderRegistry) List() []Provider {
	if r == nil {
		return nil
	}
	out := make([]Provider, 0, len(r.providers))
	for _, provider := range r.providers {
		out = append(out, provider)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID() < out[j].ID() })
	return out
}

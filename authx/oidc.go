package authx

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

type OIDCConfig struct {
	ID                    string
	Issuer                string
	ClientID              string
	ClientSecret          string
	Scopes                []string
	RedirectURIs          []string
	AllowedAlgorithms     []string
	AllowedHosts          []string
	HTTPClient            *http.Client
	ChallengeTTL          time.Duration
	JWKSCacheTTL          time.Duration
	ClockSkew             time.Duration
	AllowHTTPForLocalhost bool
	UserInfo              bool
}

type oidcDiscovery struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	UserInfoEndpoint      string   `json:"userinfo_endpoint"`
	JWKSURI               string   `json:"jwks_uri"`
	EndSessionEndpoint    string   `json:"end_session_endpoint"`
	CodeChallengeMethods  []string `json:"code_challenge_methods_supported"`
	IDTokenAlgorithms     []string `json:"id_token_signing_alg_values_supported"`
}

type oidcState struct {
	Verifier    string `json:"verifier"`
	Nonce       string `json:"nonce"`
	RedirectURI string `json:"redirect_uri"`
	ReturnTo    string `json:"return_to"`
	TenantID    string `json:"tenant_id"`
}

type oidcTokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
	IDToken      string `json:"id_token"`
	Scope        string `json:"scope"`
	Error        string `json:"error"`
	Description  string `json:"error_description"`
}

type OIDCProvider struct {
	cfg       OIDCConfig
	store     Store
	client    *http.Client
	mu        sync.RWMutex
	discovery oidcDiscovery
	discAt    time.Time
	jwks      *JWKSet
	now       func() time.Time
}

func NewOIDCProvider(ctx context.Context, store Store, cfg OIDCConfig) (*OIDCProvider, error) {
	cfg.Issuer = strings.TrimRight(strings.TrimSpace(cfg.Issuer), "/")
	if store == nil || cfg.ID == "" || cfg.Issuer == "" || cfg.ClientID == "" || len(cfg.RedirectURIs) == 0 {
		return nil, ErrInvalidInput
	}
	if cfg.ChallengeTTL <= 0 {
		cfg.ChallengeTTL = 10 * time.Minute
	}
	if cfg.JWKSCacheTTL <= 0 {
		cfg.JWKSCacheTTL = time.Hour
	}
	if cfg.ClockSkew <= 0 {
		cfg.ClockSkew = 60 * time.Second
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid", "profile", "email"}
	}
	if !ContainsString(cfg.Scopes, "openid") {
		cfg.Scopes = append([]string{"openid"}, cfg.Scopes...)
	}
	client := cfg.HTTPClient
	if client == nil {
		client = hardenedHTTPClient(cfg.AllowedHosts, cfg.AllowHTTPForLocalhost)
	}
	p := &OIDCProvider{cfg: cfg, store: store, client: client, now: time.Now}
	if _, err := p.getDiscovery(ctx, true); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *OIDCProvider) ID() string         { return p.cfg.ID }
func (p *OIDCProvider) Kind() ProviderKind { return ProviderOIDC }
func (p *OIDCProvider) Capabilities() Capability {
	return CanStartInteractive | CanCompleteInteractive | CanRefresh | CanLinkIdentity | CanLogoutUpstream
}

func (p *OIDCProvider) Begin(ctx context.Context, req BeginRequest) (ChallengeResponse, error) {
	if req.TenantID == "" || !p.validRedirect(req.RedirectURI) {
		return ChallengeResponse{}, ErrInvalidInput
	}
	discovery, err := p.getDiscovery(ctx, false)
	if err != nil {
		return ChallengeResponse{}, err
	}
	state, err := RandomToken(32)
	if err != nil {
		return ChallengeResponse{}, err
	}
	verifier, err := RandomToken(48)
	if err != nil {
		return ChallengeResponse{}, err
	}
	nonce, err := RandomToken(32)
	if err != nil {
		return ChallengeResponse{}, err
	}
	payload, err := json.Marshal(oidcState{Verifier: verifier, Nonce: nonce, RedirectURI: req.RedirectURI, ReturnTo: req.ReturnTo, TenantID: req.TenantID})
	if err != nil {
		return ChallengeResponse{}, err
	}
	now := req.Now
	if now.IsZero() {
		now = p.now()
	}
	now = now.UTC()
	if err := p.store.CreateChallenge(ctx, Challenge{ID: state, Type: "oidc_state", ProviderID: p.cfg.ID, TenantID: req.TenantID, Payload: payload, MaxAttempts: 3, CreatedAt: now, ExpiresAt: now.Add(p.cfg.ChallengeTTL)}); err != nil {
		return ChallengeResponse{}, err
	}
	digest := sha256.Sum256([]byte(verifier))
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", p.cfg.ClientID)
	q.Set("redirect_uri", req.RedirectURI)
	q.Set("scope", strings.Join(p.cfg.Scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(digest[:]))
	q.Set("code_challenge_method", "S256")
	if req.LoginHint != "" {
		q.Set("login_hint", req.LoginHint)
	}
	return ChallengeResponse{ID: state, RedirectURL: discovery.AuthorizationEndpoint + "?" + q.Encode(), ExpiresAt: now.Add(p.cfg.ChallengeTTL)}, nil
}

func (p *OIDCProvider) Complete(ctx context.Context, req CallbackRequest) (ExternalIdentity, error) {
	if req.Code == "" || req.State == "" {
		return ExternalIdentity{}, ErrProviderMismatch
	}
	challenge, err := p.store.GetChallenge(ctx, req.State)
	if err != nil || challenge.ProviderID != p.cfg.ID || challenge.Type != "oidc_state" {
		return ExternalIdentity{}, ErrProviderMismatch
	}
	now := req.Now
	if now.IsZero() {
		now = p.now()
	}
	now = now.UTC()
	if !challenge.ConsumedAt.IsZero() {
		return ExternalIdentity{}, ErrChallengeConsumed
	}
	if !now.Before(challenge.ExpiresAt) {
		return ExternalIdentity{}, ErrChallengeExpired
	}
	var state oidcState
	if json.Unmarshal(challenge.Payload, &state) != nil || !p.validRedirect(state.RedirectURI) || state.TenantID == "" || challenge.TenantID != state.TenantID {
		return ExternalIdentity{}, ErrProviderMismatch
	}
	if req.RedirectURI != "" && req.RedirectURI != state.RedirectURI {
		return ExternalIdentity{}, ErrProviderMismatch
	}
	if req.TenantID != "" && req.TenantID != state.TenantID {
		return ExternalIdentity{}, ErrProviderMismatch
	}
	// Consume before the network exchange. A failed upstream exchange cannot be
	// replayed; the browser must start a fresh authorization transaction.
	if _, err := p.store.ConsumeChallenge(ctx, req.State, nil, now); err != nil {
		return ExternalIdentity{}, err
	}
	discovery, err := p.getDiscovery(ctx, false)
	if err != nil {
		return ExternalIdentity{}, err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {req.Code}, "redirect_uri": {state.RedirectURI}, "client_id": {p.cfg.ClientID}, "code_verifier": {state.Verifier}}
	if p.cfg.ClientSecret != "" {
		form.Set("client_secret", p.cfg.ClientSecret)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, discovery.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return ExternalIdentity{}, err
	}
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	httpReq.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(httpReq)
	if err != nil {
		return ExternalIdentity{}, err
	}
	defer resp.Body.Close()
	body, err := readBounded(resp.Body, 1<<20)
	if err != nil {
		return ExternalIdentity{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ExternalIdentity{}, fmt.Errorf("authx oidc token endpoint: status %d", resp.StatusCode)
	}
	var tokens oidcTokenResponse
	if json.Unmarshal(body, &tokens) != nil || tokens.Error != "" || tokens.IDToken == "" {
		return ExternalIdentity{}, ErrProviderMismatch
	}
	jwks, err := p.getJWKS(ctx, false)
	if err != nil {
		return ExternalIdentity{}, err
	}
	claims, err := VerifyOIDCIDToken(tokens.IDToken, jwks, OIDCVerifyOptions{Issuer: discovery.Issuer, ClientID: p.cfg.ClientID, Nonce: state.Nonce, AccessToken: tokens.AccessToken, AllowedAlgorithms: p.allowedAlgorithms(discovery), Now: now, ClockSkew: p.cfg.ClockSkew})
	if err != nil {
		// One forced refresh handles normal key rotation without accepting arbitrary keys.
		jwks, refreshErr := p.getJWKS(ctx, true)
		if refreshErr != nil {
			return ExternalIdentity{}, err
		}
		claims, err = VerifyOIDCIDToken(tokens.IDToken, jwks, OIDCVerifyOptions{Issuer: discovery.Issuer, ClientID: p.cfg.ClientID, Nonce: state.Nonce, AccessToken: tokens.AccessToken, AllowedAlgorithms: p.allowedAlgorithms(discovery), Now: now, ClockSkew: p.cfg.ClockSkew})
		if err != nil {
			return ExternalIdentity{}, err
		}
	}
	sub, _ := claims["sub"].(string)
	if sub == "" {
		return ExternalIdentity{}, ErrProviderMismatch
	}
	email, _ := claims["email"].(string)
	emailVerified, _ := claims["email_verified"].(bool)
	name, _ := claims["name"].(string)
	if p.cfg.UserInfo && tokens.AccessToken != "" && discovery.UserInfoEndpoint != "" {
		info, infoErr := p.fetchUserInfo(ctx, discovery.UserInfoEndpoint, tokens.AccessToken)
		if infoErr == nil {
			if infoSub, _ := info["sub"].(string); infoSub == sub {
				for k, v := range info {
					claims[k] = v
				}
				email, _ = claims["email"].(string)
				emailVerified, _ = claims["email_verified"].(bool)
				name, _ = claims["name"].(string)
			}
		}
	}
	claimsJSON, _ := json.Marshal(claims)
	return ExternalIdentity{ProviderID: p.cfg.ID, Issuer: discovery.Issuer, ProviderSubject: sub, Email: email, EmailVerified: emailVerified, DisplayName: name, ClaimsJSON: claimsJSON, AuthenticatedAt: now, Methods: MethodOIDC, Assurance: assuranceFromACR(claims), PhishingResistant: phishingResistantAMR(claims), LoginTenantID: state.TenantID}, nil
}

func (p *OIDCProvider) getDiscovery(ctx context.Context, force bool) (oidcDiscovery, error) {
	p.mu.RLock()
	cached, at := p.discovery, p.discAt
	p.mu.RUnlock()
	if !force && cached.Issuer != "" && p.now().Sub(at) < p.cfg.JWKSCacheTTL {
		return cached, nil
	}
	endpoint := p.cfg.Issuer + "/.well-known/openid-configuration"
	var doc oidcDiscovery
	if err := p.fetchJSON(ctx, endpoint, &doc, 1<<20); err != nil {
		return oidcDiscovery{}, err
	}
	if strings.TrimRight(doc.Issuer, "/") != p.cfg.Issuer || doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" || doc.JWKSURI == "" {
		return oidcDiscovery{}, ErrProviderMismatch
	}
	for _, endpoint := range []string{doc.AuthorizationEndpoint, doc.TokenEndpoint, doc.JWKSURI} {
		if err := validateRemoteURL(endpoint, p.cfg.AllowedHosts, p.cfg.AllowHTTPForLocalhost); err != nil {
			return oidcDiscovery{}, err
		}
	}
	if !ContainsString(doc.CodeChallengeMethods, "S256") {
		return oidcDiscovery{}, errors.New("authx: oidc provider does not advertise PKCE S256")
	}
	p.mu.Lock()
	p.discovery, p.discAt = doc, p.now()
	p.mu.Unlock()
	return doc, nil
}

func (p *OIDCProvider) getJWKS(ctx context.Context, force bool) (*JWKSet, error) {
	p.mu.RLock()
	cached, at := p.jwks, p.discAt
	p.mu.RUnlock()
	if !force && cached != nil && p.now().Sub(at) < p.cfg.JWKSCacheTTL {
		return cached, nil
	}
	discovery, err := p.getDiscovery(ctx, false)
	if err != nil {
		return nil, err
	}
	var set JWKSet
	if err := p.fetchJSON(ctx, discovery.JWKSURI, &set, 2<<20); err != nil {
		return nil, err
	}
	if len(set.Keys) == 0 || len(set.Keys) > 100 {
		return nil, ErrProviderMismatch
	}
	p.mu.Lock()
	p.jwks = &set
	p.discAt = p.now()
	p.mu.Unlock()
	return &set, nil
}

func (p *OIDCProvider) fetchJSON(ctx context.Context, endpoint string, dst any, max int64) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("authx oidc: unexpected status %d", resp.StatusCode)
	}
	body, err := readBounded(resp.Body, max)
	if err != nil {
		return err
	}
	return json.Unmarshal(body, dst)
}

func (p *OIDCProvider) fetchUserInfo(ctx context.Context, endpoint, token string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, ErrProviderMismatch
	}
	body, err := readBounded(resp.Body, 1<<20)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if json.Unmarshal(body, &out) != nil {
		return nil, ErrProviderMismatch
	}
	return out, nil
}

func (p *OIDCProvider) validRedirect(value string) bool {
	for _, v := range p.cfg.RedirectURIs {
		if value == v {
			return true
		}
	}
	return false
}
func (p *OIDCProvider) allowedAlgorithms(d oidcDiscovery) []string {
	if len(p.cfg.AllowedAlgorithms) > 0 {
		return append([]string(nil), p.cfg.AllowedAlgorithms...)
	}
	allowed := []string{"RS256", "PS256", "ES256", "EdDSA"}
	out := allowed[:0]
	for _, a := range allowed {
		if len(d.IDTokenAlgorithms) == 0 || ContainsString(d.IDTokenAlgorithms, a) {
			out = append(out, a)
		}
	}
	return out
}

func readBounded(r io.Reader, max int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, ErrInvalidInput
	}
	return b, nil
}

func hardenedHTTPClient(allowedHosts []string, allowLocalHTTP bool) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{Proxy: http.ProxyFromEnvironment, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if !hostAllowed(host, allowedHosts) {
			return nil, errors.New("authx: remote host not allowlisted")
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		for _, ip := range ips {
			if isPrivateOrSpecial(ip) && !(allowLocalHTTP && ip.IsLoopback()) {
				return nil, errors.New("authx: private or special remote address rejected")
			}
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(host, port))
	}, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 8 * time.Second, IdleConnTimeout: 90 * time.Second, MaxIdleConns: 100, MaxIdleConnsPerHost: 10, ForceAttemptHTTP2: true}
	return &http.Client{Transport: transport, Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func validateRemoteURL(raw string, allowedHosts []string, allowLocalHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Hostname() == "" {
		return ErrInvalidInput
	}
	if u.Scheme != "https" && !(allowLocalHTTP && u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")) {
		return ErrInvalidInput
	}
	if !hostAllowed(u.Hostname(), allowedHosts) {
		return ErrInvalidInput
	}
	return nil
}
func hostAllowed(host string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, v := range allowed {
		v = strings.ToLower(strings.TrimSuffix(v, "."))
		if host == v {
			return true
		}
	}
	return false
}
func isPrivateOrSpecial(ip netip.Addr) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast()
}
func assuranceFromACR(claims map[string]any) AssuranceLevel {
	acr, _ := claims["acr"].(string)
	switch {
	case strings.Contains(acr, "aal3"):
		return AAL3
	case strings.Contains(acr, "aal2"):
		return AAL2
	default:
		return AAL1
	}
}
func phishingResistantAMR(claims map[string]any) bool {
	values, ok := claims["amr"].([]any)
	if !ok {
		return false
	}
	for _, v := range values {
		s, _ := v.(string)
		if s == "hwk" || s == "fido" || s == "webauthn" {
			return true
		}
	}
	return false
}

var _ = bytes.Equal
var _ = rand.Reader

package authx

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type OAuth2UserInfoMapper func(map[string]any) (subject, email, displayName string, emailVerified bool, err error)

type OAuth2Config struct {
	ID                    string
	AuthorizationURL      string
	TokenURL              string
	UserInfoURL           string
	ClientID              string
	ClientSecret          string
	Scopes                []string
	RedirectURIs          []string
	AllowedHosts          []string
	HTTPClient            *http.Client
	ChallengeTTL          time.Duration
	AllowHTTPForLocalhost bool
	Mapper                OAuth2UserInfoMapper
	EnrichUserInfo        func(context.Context, *http.Client, string, map[string]any) error
	ExtraAuthParams       map[string]string
	UserInfoHeaders       map[string]string
}

type OAuth2Provider struct {
	cfg    OAuth2Config
	store  Store
	client *http.Client
	now    func() time.Time
}

type oauthState struct {
	Verifier    string `json:"verifier"`
	RedirectURI string `json:"redirect_uri"`
	ReturnTo    string `json:"return_to"`
	TenantID    string `json:"tenant_id"`
}

type oauthTokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	Scope        string `json:"scope"`
	ExpiresIn    int64  `json:"expires_in"`
	Error        string `json:"error"`
	Description  string `json:"error_description"`
}

func NewOAuth2Provider(store Store, cfg OAuth2Config) (*OAuth2Provider, error) {
	if store == nil || cfg.ID == "" || cfg.ClientID == "" || cfg.AuthorizationURL == "" || cfg.TokenURL == "" || cfg.UserInfoURL == "" || len(cfg.RedirectURIs) == 0 || cfg.Mapper == nil {
		return nil, ErrInvalidInput
	}
	for _, endpoint := range []string{cfg.AuthorizationURL, cfg.TokenURL, cfg.UserInfoURL} {
		if err := validateRemoteURL(endpoint, cfg.AllowedHosts, cfg.AllowHTTPForLocalhost); err != nil {
			return nil, err
		}
	}
	if cfg.ChallengeTTL <= 0 {
		cfg.ChallengeTTL = 10 * time.Minute
	}
	client := cfg.HTTPClient
	if client == nil {
		client = hardenedHTTPClient(cfg.AllowedHosts, cfg.AllowHTTPForLocalhost)
	}
	return &OAuth2Provider{cfg: cfg, store: store, client: client, now: time.Now}, nil
}

func (p *OAuth2Provider) ID() string         { return p.cfg.ID }
func (p *OAuth2Provider) Kind() ProviderKind { return ProviderOAuth2 }
func (p *OAuth2Provider) Capabilities() Capability {
	return CanStartInteractive | CanCompleteInteractive | CanLinkIdentity
}

func (p *OAuth2Provider) Begin(ctx context.Context, req BeginRequest) (ChallengeResponse, error) {
	if req.TenantID == "" || !stringIn(req.RedirectURI, p.cfg.RedirectURIs) {
		return ChallengeResponse{}, ErrInvalidInput
	}
	state, err := RandomToken(32)
	if err != nil {
		return ChallengeResponse{}, err
	}
	verifier, err := RandomToken(48)
	if err != nil {
		return ChallengeResponse{}, err
	}
	now := req.Now
	if now.IsZero() {
		now = p.now()
	}
	payload, _ := json.Marshal(oauthState{Verifier: verifier, RedirectURI: req.RedirectURI, ReturnTo: req.ReturnTo, TenantID: req.TenantID})
	if err := p.store.CreateChallenge(ctx, Challenge{ID: state, Type: "oauth2_state", ProviderID: p.cfg.ID, TenantID: req.TenantID, Payload: payload, MaxAttempts: 3, CreatedAt: now.UTC(), ExpiresAt: now.UTC().Add(p.cfg.ChallengeTTL)}); err != nil {
		return ChallengeResponse{}, err
	}
	digest := sha256.Sum256([]byte(verifier))
	q := url.Values{"response_type": {"code"}, "client_id": {p.cfg.ClientID}, "redirect_uri": {req.RedirectURI}, "scope": {strings.Join(p.cfg.Scopes, " ")}, "state": {state}, "code_challenge": {base64.RawURLEncoding.EncodeToString(digest[:])}, "code_challenge_method": {"S256"}}
	for k, v := range p.cfg.ExtraAuthParams {
		if k != "redirect_uri" && k != "state" && k != "code_challenge" && k != "client_id" && k != "response_type" {
			q.Set(k, v)
		}
	}
	return ChallengeResponse{ID: state, RedirectURL: p.cfg.AuthorizationURL + "?" + q.Encode(), ExpiresAt: now.Add(p.cfg.ChallengeTTL)}, nil
}

func (p *OAuth2Provider) Complete(ctx context.Context, req CallbackRequest) (ExternalIdentity, error) {
	if req.Code == "" || req.State == "" {
		return ExternalIdentity{}, ErrProviderMismatch
	}
	now := req.Now
	if now.IsZero() {
		now = p.now()
	}
	record, err := p.store.GetChallenge(ctx, req.State)
	if err != nil || record.Type != "oauth2_state" || record.ProviderID != p.cfg.ID {
		return ExternalIdentity{}, ErrProviderMismatch
	}
	var state oauthState
	if json.Unmarshal(record.Payload, &state) != nil || !stringIn(state.RedirectURI, p.cfg.RedirectURIs) || state.TenantID == "" || record.TenantID != state.TenantID {
		return ExternalIdentity{}, ErrProviderMismatch
	}
	if req.RedirectURI != "" && req.RedirectURI != state.RedirectURI {
		return ExternalIdentity{}, ErrProviderMismatch
	}
	if req.TenantID != "" && req.TenantID != state.TenantID {
		return ExternalIdentity{}, ErrProviderMismatch
	}
	if _, err := p.store.ConsumeChallenge(ctx, req.State, nil, now.UTC()); err != nil {
		return ExternalIdentity{}, err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {req.Code}, "redirect_uri": {state.RedirectURI}, "client_id": {p.cfg.ClientID}, "code_verifier": {state.Verifier}}
	if p.cfg.ClientSecret != "" {
		form.Set("client_secret", p.cfg.ClientSecret)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.cfg.TokenURL, strings.NewReader(form.Encode()))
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
	if err != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ExternalIdentity{}, ErrProviderMismatch
	}
	var token oauthTokenResponse
	if json.Unmarshal(body, &token) != nil || token.Error != "" || token.AccessToken == "" {
		return ExternalIdentity{}, ErrProviderMismatch
	}
	infoReq, err := http.NewRequestWithContext(ctx, http.MethodGet, p.cfg.UserInfoURL, nil)
	if err != nil {
		return ExternalIdentity{}, err
	}
	infoReq.Header.Set("Authorization", "Bearer "+token.AccessToken)
	infoReq.Header.Set("Accept", "application/json")
	for k, v := range p.cfg.UserInfoHeaders {
		infoReq.Header.Set(k, v)
	}
	infoResp, err := p.client.Do(infoReq)
	if err != nil {
		return ExternalIdentity{}, err
	}
	defer infoResp.Body.Close()
	infoBody, err := readBounded(infoResp.Body, 1<<20)
	if err != nil || infoResp.StatusCode < 200 || infoResp.StatusCode >= 300 {
		return ExternalIdentity{}, ErrProviderMismatch
	}
	var info map[string]any
	if json.Unmarshal(infoBody, &info) != nil {
		return ExternalIdentity{}, ErrProviderMismatch
	}
	if p.cfg.EnrichUserInfo != nil {
		if err := p.cfg.EnrichUserInfo(ctx, p.client, token.AccessToken, info); err != nil {
			return ExternalIdentity{}, ErrProviderMismatch
		}
	}
	subject, email, displayName, emailVerified, err := p.cfg.Mapper(info)
	if err != nil || subject == "" {
		return ExternalIdentity{}, ErrProviderMismatch
	}
	claimsJSON, _ := json.Marshal(info)
	return ExternalIdentity{ProviderID: p.cfg.ID, Issuer: p.cfg.AuthorizationURL, ProviderSubject: subject, Email: email, EmailVerified: emailVerified, DisplayName: displayName, ClaimsJSON: claimsJSON, AuthenticatedAt: now.UTC(), Methods: MethodOAuth2, Assurance: AAL1, LoginTenantID: state.TenantID}, nil
}

func GitHubOAuth2Config(clientID, clientSecret string, redirects []string) OAuth2Config {
	return OAuth2Config{
		ID: "github", AuthorizationURL: "https://github.com/login/oauth/authorize", TokenURL: "https://github.com/login/oauth/access_token", UserInfoURL: "https://api.github.com/user",
		ClientID: clientID, ClientSecret: clientSecret, RedirectURIs: redirects, Scopes: []string{"read:user", "user:email"}, AllowedHosts: []string{"github.com", "api.github.com"},
		UserInfoHeaders: map[string]string{"X-GitHub-Api-Version": "2022-11-28"},
		EnrichUserInfo: func(ctx context.Context, client *http.Client, accessToken string, info map[string]any) error {
			// GitHub's /user email field may be absent and is not sufficient proof for
			// account linking. Always select a primary verified address from the
			// authenticated /user/emails endpoint.
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/user/emails", nil)
			if err != nil {
				return err
			}
			req.Header.Set("Authorization", "Bearer "+accessToken)
			req.Header.Set("Accept", "application/vnd.github+json")
			req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
			resp, err := client.Do(req)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			body, err := readBounded(resp.Body, 1<<20)
			if err != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
				return ErrProviderMismatch
			}
			var emails []struct {
				Email    string `json:"email"`
				Primary  bool   `json:"primary"`
				Verified bool   `json:"verified"`
			}
			if json.Unmarshal(body, &emails) != nil {
				return ErrProviderMismatch
			}
			for _, candidate := range emails {
				if candidate.Primary && candidate.Verified && candidate.Email != "" {
					info["email"] = candidate.Email
					info["email_verified"] = true
					return nil
				}
			}
			return ErrProviderMismatch
		},
		Mapper: func(info map[string]any) (string, string, string, bool, error) {
			id := fmt.Sprint(info["id"])
			if id == "" || id == "<nil>" {
				return "", "", "", false, ErrProviderMismatch
			}
			email, _ := info["email"].(string)
			name, _ := info["name"].(string)
			if name == "" {
				name, _ = info["login"].(string)
			}
			verified, _ := info["email_verified"].(bool)
			return id, email, name, verified, nil
		},
	}
}

func stringIn(want string, values []string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

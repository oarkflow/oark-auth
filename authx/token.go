package authx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/oarkflow/securetoken"
)

type TokenConfig struct {
	Issuer          string
	AccessAudience  string
	RefreshAudience string
	AuthKey         []byte
	AccessTTL       time.Duration
	RefreshTTL      time.Duration
	Leeway          time.Duration
	MaxAccessTTL    time.Duration
	MaxRefreshTTL   time.Duration
	RevocationTTL   time.Duration
}

type accessClaims struct {
	securetoken.Claims
	Version             uint8                `json:"ver"`
	Permissions         []string             `json:"permissions,omitempty"`
	AuthMethod          AuthenticationMethod `json:"am"`
	Assurance           AssuranceLevel       `json:"aal"`
	AuthenticatedAt     int64                `json:"auth_time"`
	CredentialVersion   uint64               `json:"cv"`
	EntitlementVersion  uint64               `json:"ev"`
	TenantPolicyVersion uint64               `json:"pv"`
	PhishingResistant   bool                 `json:"phr,omitempty"`
}

type TokenPair struct {
	AccessToken           string    `json:"access_token"`
	RefreshToken          string    `json:"refresh_token"`
	TokenType             string    `json:"token_type"`
	AccessTokenExpiresAt  time.Time `json:"access_token_expires_at"`
	RefreshTokenExpiresAt time.Time `json:"refresh_token_expires_at"`
	SessionID             string    `json:"session_id"`
}

type TokenManager struct {
	store      Store
	codec      *securetoken.AuthCodec
	cfg        TokenConfig
	revocation *SecureTokenStore
	now        func() time.Time
}

func NewTokenManager(store Store, cfg TokenConfig) (*TokenManager, error) {
	if store == nil || len(cfg.AuthKey) < 32 || cfg.Issuer == "" || cfg.AccessAudience == "" || cfg.RefreshAudience == "" {
		return nil, ErrInvalidInput
	}
	if cfg.AccessTTL <= 0 {
		cfg.AccessTTL = 10 * time.Minute
	}
	if cfg.RefreshTTL <= 0 {
		cfg.RefreshTTL = 30 * 24 * time.Hour
	}
	if cfg.MaxAccessTTL <= 0 {
		cfg.MaxAccessTTL = 15 * time.Minute
	}
	if cfg.MaxRefreshTTL <= 0 {
		cfg.MaxRefreshTTL = 45 * 24 * time.Hour
	}
	if cfg.Leeway <= 0 {
		cfg.Leeway = 30 * time.Second
	}
	if cfg.RevocationTTL <= 0 {
		cfg.RevocationTTL = 10 * time.Second
	}
	codec, err := securetoken.NewAuthCodec(cfg.AuthKey)
	if err != nil {
		return nil, err
	}
	return &TokenManager{store: store, codec: codec, cfg: cfg, revocation: NewSecureTokenStore(store, cfg.RevocationTTL), now: time.Now}, nil
}

func (m *TokenManager) Issue(ctx context.Context, principal Principal) (TokenPair, error) {
	return m.issue(ctx, principal, "")
}

func (m *TokenManager) issue(ctx context.Context, principal Principal, familyID string) (TokenPair, error) {
	if !principal.Authenticated() || principal.SubjectID == "" || principal.SessionID == "" {
		return TokenPair{}, ErrInvalidInput
	}
	now := m.now().UTC()
	accessJTI, err := RandomToken(18)
	if err != nil {
		return TokenPair{}, err
	}
	refreshJTI, err := RandomToken(18)
	if err != nil {
		return TokenPair{}, err
	}
	if familyID == "" {
		familyID, err = RandomToken(18)
		if err != nil {
			return TokenPair{}, err
		}
	}
	baseAccess := securetoken.NewAccessClaims(principal.SubjectID, m.cfg.AccessTTL)
	baseAccess.Issuer = m.cfg.Issuer
	baseAccess.Audience = []string{m.cfg.AccessAudience}
	baseAccess.ID = accessJTI
	baseAccess.SessionID = principal.SessionID
	baseAccess.TenantID = principal.TenantID
	baseAccess.Roles = append([]string(nil), principal.Roles...)
	baseAccess.Scope = append([]string(nil), principal.Scopes...)
	baseAccess.IssuedAt = now.Unix()
	baseAccess.ExpiresAt = now.Add(m.cfg.AccessTTL).Unix()
	access := accessClaims{Claims: baseAccess, Version: 1, Permissions: append([]string(nil), principal.Permissions...), AuthMethod: principal.AuthMethod, Assurance: principal.Assurance, AuthenticatedAt: principal.AuthenticatedAt.Unix(), CredentialVersion: principal.CredentialVersion, EntitlementVersion: principal.EntitlementVersion, TenantPolicyVersion: principal.TenantPolicyVersion, PhishingResistant: principal.PhishingResistant}

	refresh := securetoken.NewRefreshClaims(principal.SubjectID, principal.SessionID, familyID, m.cfg.RefreshTTL)
	refresh.Issuer = m.cfg.Issuer
	refresh.Audience = []string{m.cfg.RefreshAudience}
	refresh.ID = refreshJTI
	refresh.TenantID = principal.TenantID
	refresh.IssuedAt = now.Unix()
	refresh.ExpiresAt = now.Add(m.cfg.RefreshTTL).Unix()

	if err := m.store.CreateRefreshGrant(ctx, RefreshGrant{JTI: refreshJTI, SessionID: principal.SessionID, FamilyID: familyID, UserID: principal.SubjectID, ExpiresAt: time.Unix(refresh.ExpiresAt, 0)}); err != nil {
		return TokenPair{}, err
	}
	accessPayload, err := json.Marshal(access)
	if err != nil {
		return TokenPair{}, err
	}
	accessBytes, err := m.codec.SignBytesAppendScratch(nil, nil, accessPayload, securetoken.TokenOptions{})
	if err != nil {
		return TokenPair{}, err
	}
	accessToken := string(accessBytes)
	refreshToken, err := m.codec.SignClaims(&refresh, securetoken.TokenOptions{})
	if err != nil {
		return TokenPair{}, err
	}
	return TokenPair{
		AccessToken: accessToken, RefreshToken: refreshToken, TokenType: "Bearer",
		AccessTokenExpiresAt: time.Unix(access.Claims.ExpiresAt, 0), RefreshTokenExpiresAt: time.Unix(refresh.ExpiresAt, 0), SessionID: principal.SessionID,
	}, nil
}

func (m *TokenManager) VerifyAccess(ctx context.Context, token string) (Principal, error) {
	if len(token) == 0 || len(token) > securetoken.DefaultMaxTokenSize {
		return Principal{}, ErrInvalidCredential
	}
	policy := securetoken.ValidationPolicy{
		Issuer: m.cfg.Issuer, Audience: m.cfg.AccessAudience, Leeway: m.cfg.Leeway, MaxTTL: m.cfg.MaxAccessTTL,
		RequireExp: true, RequireSub: true, RequireIAT: true, RequireJTI: true, RequireType: securetoken.TokenTypeAccess,
		RejectUnknownClaims: false, Revocation: m.revocation,
	}
	scratch := make([]byte, 0, len(token)+256)
	payload, footer, err := m.codec.VerifyBytesScratch([]byte(token), scratch, policy)
	if err != nil || len(footer) != 0 {
		return Principal{}, ErrInvalidCredential
	}
	var claims accessClaims
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&claims); err != nil {
		return Principal{}, ErrInvalidCredential
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return Principal{}, ErrInvalidCredential
	}
	if err := securetoken.ValidateClaims(ctx, claims.Claims, policy); err != nil || claims.Version != 1 || claims.AuthenticatedAt <= 0 || claims.Assurance < AAL1 || claims.Assurance > AAL3 {
		return Principal{}, ErrInvalidCredential
	}
	return Principal{
		SubjectID: claims.Subject, TenantID: claims.TenantID, SessionID: claims.SessionID,
		Roles: append([]string(nil), claims.Roles...), Scopes: append([]string(nil), claims.Scope...), Permissions: append([]string(nil), claims.Permissions...),
		AuthMethod: claims.AuthMethod | MethodAccessToken, Assurance: claims.Assurance, AuthenticatedAt: time.Unix(claims.AuthenticatedAt, 0),
		CredentialVersion: claims.CredentialVersion, EntitlementVersion: claims.EntitlementVersion, TenantPolicyVersion: claims.TenantPolicyVersion, PhishingResistant: claims.PhishingResistant,
	}, nil
}

func (m *TokenManager) Refresh(ctx context.Context, token string) (TokenPair, error) {
	var claims securetoken.Claims
	policy := securetoken.ValidationPolicy{
		Issuer: m.cfg.Issuer, Audience: m.cfg.RefreshAudience, Leeway: m.cfg.Leeway, MaxTTL: m.cfg.MaxRefreshTTL,
		RequireExp: true, RequireSub: true, RequireIAT: true, RequireJTI: true, RequireType: securetoken.TokenTypeRefresh,
		RejectUnknownClaims: true, Revocation: m.revocation, Replay: m.revocation, RevokeFamilyOnReplay: true,
	}
	if err := m.codec.VerifyClaims(ctx, token, &claims, policy); err != nil {
		if errors.Is(err, securetoken.ErrReplayDetected) {
			_ = m.store.RevokeRefreshFamily(ctx, claims.FamilyID, m.now().UTC())
		}
		return TokenPair{}, ErrInvalidCredential
	}
	session, err := m.store.GetSession(ctx, claims.SessionID)
	if err != nil || session.Active(m.now().UTC()) != nil || session.UserID != claims.Subject {
		return TokenPair{}, ErrInvalidCredential
	}
	user, err := m.store.GetUser(ctx, session.UserID)
	if err != nil || user.Status != UserActive || user.CredentialVersion != session.CredentialVersion {
		return TokenPair{}, ErrInvalidCredential
	}
	membership, err := m.store.GetMembership(ctx, session.UserID, session.TenantID)
	if err != nil || membership.Status != UserActive || membership.EntitlementVersion != session.EntitlementVersion || membership.TenantPolicyVersion != session.PolicyVersion {
		return TokenPair{}, ErrInvalidCredential
	}
	principal := Principal{
		SubjectID: user.ID, TenantID: session.TenantID, SessionID: session.ID,
		Roles: membership.Roles, Scopes: membership.Scopes, Permissions: membership.Permissions,
		AuthMethod: session.AuthMethod, Assurance: session.Assurance, AuthenticatedAt: session.AuthenticatedAt,
		CredentialVersion: user.CredentialVersion, EntitlementVersion: membership.EntitlementVersion, TenantPolicyVersion: membership.TenantPolicyVersion,
	}
	return m.issue(ctx, principal, claims.FamilyID)
}

func (m *TokenManager) RevokeAccess(ctx context.Context, jti string, expiresAt time.Time) error {
	return m.revocation.RevokeJTI(ctx, jti, expiresAt)
}

func (m *TokenManager) RevokeSession(ctx context.Context, sessionID string, expiresAt time.Time) error {
	return m.revocation.RevokeSession(ctx, sessionID, expiresAt)
}

// Invalidate evicts cached revocation decisions after a durable invalidation.
func (m *TokenManager) Invalidate(event Invalidation) {
	if m == nil || m.revocation == nil {
		return
	}
	switch event.Kind {
	case "revocation":
		m.revocation.cache.Delete(event.Key)
	case "session":
		m.revocation.cache.Delete("session:" + event.Key)
	case "user_sessions":
		m.revocation.cache.Clear()
	}
}

type SecureTokenStore struct {
	store Store
	cache *ShardedCache[bool]
	ttl   time.Duration
	now   func() time.Time
}

func NewSecureTokenStore(store Store, ttl time.Duration) *SecureTokenStore {
	return &SecureTokenStore{store: store, cache: NewShardedCache[bool](64, 131072), ttl: ttl, now: time.Now}
}

func (s *SecureTokenStore) IsRevoked(ctx context.Context, claims securetoken.Claims) (bool, error) {
	now := s.now().UTC()
	checks := [][2]string{{"jti", claims.ID}, {"session", claims.SessionID}, {"family", claims.FamilyID}, {"subject", claims.Subject}}
	for _, check := range checks {
		if check[1] == "" {
			continue
		}
		key := check[0] + ":" + check[1]
		if revoked, ok := s.cache.Get(key, now); ok {
			if revoked {
				return true, nil
			}
			continue
		}
		revoked, err := s.store.IsRevoked(ctx, check[0], check[1], now)
		if err != nil {
			return false, err
		}
		s.cache.Set(key, revoked, s.ttl, now)
		if revoked {
			return true, nil
		}
	}
	return false, nil
}

func (s *SecureTokenStore) Seen(ctx context.Context, jti string, expiresAt time.Time) (bool, error) {
	return s.store.ConsumeRefreshGrant(ctx, jti, s.now().UTC())
}

func (s *SecureTokenStore) RevokeJTI(ctx context.Context, jti string, expiresAt time.Time) error {
	return s.revoke(ctx, "jti", jti, expiresAt)
}
func (s *SecureTokenStore) RevokeSession(ctx context.Context, id string, expiresAt time.Time) error {
	return s.revoke(ctx, "session", id, expiresAt)
}
func (s *SecureTokenStore) RevokeFamily(ctx context.Context, id string, expiresAt time.Time) error {
	if err := s.store.RevokeRefreshFamily(ctx, id, s.now().UTC()); err != nil {
		return err
	}
	return s.revoke(ctx, "family", id, expiresAt)
}
func (s *SecureTokenStore) RevokeSubject(ctx context.Context, id string, expiresAt time.Time) error {
	return s.revoke(ctx, "subject", id, expiresAt)
}
func (s *SecureTokenStore) revoke(ctx context.Context, kind, value string, expiresAt time.Time) error {
	if value == "" {
		return nil
	}
	now := s.now().UTC()
	if err := s.store.PutRevocation(ctx, Revocation{Kind: kind, Value: value, ExpiresAt: expiresAt, CreatedAt: now}); err != nil {
		return err
	}
	s.cache.Set(kind+":"+value, true, time.Until(expiresAt), now)
	_, _ = s.store.PublishInvalidation(ctx, Invalidation{Kind: "revocation", Key: kind + ":" + value, CreatedAt: now})
	return nil
}

var _ securetoken.RevocationStore = (*SecureTokenStore)(nil)
var _ securetoken.ReplayChecker = (*SecureTokenStore)(nil)

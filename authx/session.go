package authx

import (
	"context"
	"crypto/hmac"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"
)

type SessionConfig struct {
	CookieName     string
	CSRFHeader     string
	CSRFCookieName string
	SecretPepper   []byte
	CSRFPepper     []byte
	DevicePepper   []byte
	IdleTTL        time.Duration
	AbsoluteTTL    time.Duration
	CacheTTL       time.Duration
	TouchInterval  time.Duration
	BindIPPrefix   bool
	BindUserAgent  bool
	CacheEntries   int
	TouchQueue     int
}

type sessionTouch struct {
	ID      string
	At      time.Time
	Expires time.Time
}

type SessionManager struct {
	store            Store
	cfg              SessionConfig
	cache            *ShardedCache[Session]
	touches          chan sessionTouch
	stop             chan struct{}
	wg               sync.WaitGroup
	now              func() time.Time
	onSessionRevoked func(string)
}

func NewSessionManager(store Store, cfg SessionConfig) (*SessionManager, error) {
	if store == nil || len(cfg.SecretPepper) < 32 || len(cfg.CSRFPepper) < 32 || len(cfg.DevicePepper) < 32 {
		return nil, ErrInvalidInput
	}
	if cfg.CookieName == "" {
		cfg.CookieName = "__Host-authx_session"
	}
	if cfg.CSRFCookieName == "" {
		cfg.CSRFCookieName = "__Host-authx_csrf"
	}
	if cfg.CSRFHeader == "" {
		cfg.CSRFHeader = "X-CSRF-Token"
	}
	if cfg.IdleTTL <= 0 {
		cfg.IdleTTL = 30 * time.Minute
	}
	if cfg.AbsoluteTTL <= 0 {
		cfg.AbsoluteTTL = 24 * time.Hour
	}
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = 30 * time.Second
	}
	if cfg.TouchInterval <= 0 {
		cfg.TouchInterval = 2 * time.Minute
	}
	if cfg.CacheEntries <= 0 {
		cfg.CacheEntries = 65536
	}
	if cfg.TouchQueue <= 0 {
		cfg.TouchQueue = 8192
	}
	m := &SessionManager{store: store, cfg: cfg, cache: NewShardedCache[Session](128, cfg.CacheEntries), touches: make(chan sessionTouch, cfg.TouchQueue), stop: make(chan struct{}), now: time.Now}
	m.wg.Add(1)
	go m.touchWorker()
	return m, nil
}

func (m *SessionManager) Close() error {
	if m == nil {
		return nil
	}
	select {
	case <-m.stop:
		return nil
	default:
		close(m.stop)
	}
	m.wg.Wait()
	return nil
}

func (m *SessionManager) Config() SessionConfig { return m.cfg }

// SetRevocationCallback installs a process-local cache hook. Configure it once
// during startup before serving requests.
func (m *SessionManager) SetRevocationCallback(callback func(string)) {
	if m != nil {
		m.onSessionRevoked = callback
	}
}

func (m *SessionManager) Create(ctx context.Context, principal Principal, ip, userAgent, deviceID string) (sessionToken, csrfToken string, session Session, err error) {
	if !principal.Authenticated() || principal.SubjectID == "" {
		return "", "", Session{}, ErrInvalidInput
	}
	secret, err := RandomToken(32)
	if err != nil {
		return "", "", Session{}, err
	}
	csrf, err := RandomToken(32)
	if err != nil {
		return "", "", Session{}, err
	}
	id, err := RandomToken(20)
	if err != nil {
		return "", "", Session{}, err
	}
	now := m.now().UTC()
	secretHash := KeyedHash(m.cfg.SecretPepper, "authx.session.v1", []byte(secret))
	csrfHash := KeyedHash(m.cfg.CSRFPepper, "authx.csrf.v1", []byte(id), []byte(csrf))
	session = Session{
		ID:                 id,
		SecretHash:         secretHash,
		UserID:             principal.SubjectID,
		TenantID:           principal.TenantID,
		AuthMethod:         principal.AuthMethod,
		Assurance:          principal.Assurance,
		AuthenticatedAt:    principal.AuthenticatedAt,
		CredentialVersion:  principal.CredentialVersion,
		EntitlementVersion: principal.EntitlementVersion,
		PolicyVersion:      principal.TenantPolicyVersion,
		DeviceID:           deviceID,
		DeviceHash:         KeyedHash(m.cfg.DevicePepper, "authx.device.v1", []byte(deviceID)),
		UserAgentHash:      KeyedHash(m.cfg.DevicePepper, "authx.ua.v1", []byte(userAgent)),
		IPPrefix:           IPPrefix(ip),
		CSRFHash:           csrfHash,
		CreatedAt:          now,
		LastSeenAt:         now,
		IdleExpiresAt:      now.Add(m.cfg.IdleTTL),
		AbsoluteExpiresAt:  now.Add(m.cfg.AbsoluteTTL),
	}
	if err := m.store.CreateSession(ctx, session); err != nil {
		return "", "", Session{}, err
	}
	cacheKey := hex.EncodeToString(secretHash)
	m.cache.Set(cacheKey, session, m.cacheTTL(session, now), now)
	return id + "." + secret, csrf, session, nil
}

func (m *SessionManager) Authenticate(ctx context.Context, token, ip, userAgent string) (Session, error) {
	if m == nil || len(token) < 20 || len(token) > 256 || strings.Count(token, ".") != 1 {
		return Session{}, ErrInvalidCredential
	}
	parts := strings.SplitN(token, ".", 2)
	if parts[0] == "" || parts[1] == "" {
		return Session{}, ErrInvalidCredential
	}
	hash := KeyedHash(m.cfg.SecretPepper, "authx.session.v1", []byte(parts[1]))
	cacheKey := hex.EncodeToString(hash)
	now := m.now().UTC()
	session, ok := m.cache.Get(cacheKey, now)
	if !ok {
		var err error
		session, err = m.store.GetSessionByHash(ctx, hash)
		if err != nil {
			return Session{}, ErrInvalidCredential
		}
		if !hmac.Equal(session.SecretHash, hash) || session.ID != parts[0] {
			return Session{}, ErrInvalidCredential
		}
		m.cache.Set(cacheKey, session, m.cacheTTL(session, now), now)
	}
	if err := session.Active(now); err != nil {
		m.cache.Delete(cacheKey)
		return Session{}, err
	}
	if m.cfg.BindIPPrefix && session.IPPrefix != "" && session.IPPrefix != IPPrefix(ip) {
		return Session{}, ErrSessionBinding
	}
	if m.cfg.BindUserAgent {
		uaHash := KeyedHash(m.cfg.DevicePepper, "authx.ua.v1", []byte(userAgent))
		if !hmac.Equal(uaHash, session.UserAgentHash) {
			return Session{}, ErrSessionBinding
		}
	}
	if now.Sub(session.LastSeenAt) >= m.cfg.TouchInterval {
		expires := now.Add(m.cfg.IdleTTL)
		if expires.After(session.AbsoluteExpiresAt) {
			expires = session.AbsoluteExpiresAt
		}
		session.LastSeenAt, session.IdleExpiresAt = now, expires
		m.cache.Set(cacheKey, session, m.cacheTTL(session, now), now)
		select {
		case m.touches <- sessionTouch{ID: session.ID, At: now, Expires: expires}:
		default:
			// Authentication remains available under write-back pressure. A future
			// request retries the touch because the DB timestamp remains old.
		}
	}
	return session, nil
}

func (m *SessionManager) ValidateCSRF(session Session, cookieToken, headerToken string) error {
	if cookieToken == "" || headerToken == "" || len(cookieToken) > 256 || len(headerToken) > 256 {
		return ErrCSRF
	}
	if !hmac.Equal([]byte(cookieToken), []byte(headerToken)) {
		return ErrCSRF
	}
	want := KeyedHash(m.cfg.CSRFPepper, "authx.csrf.v1", []byte(session.ID), []byte(cookieToken))
	if !hmac.Equal(want, session.CSRFHash) {
		return ErrCSRF
	}
	return nil
}

func (m *SessionManager) Revoke(ctx context.Context, sessionID, reason string) error {
	if sessionID == "" {
		return ErrInvalidInput
	}
	now := m.now().UTC()
	if err := m.store.RevokeSession(ctx, sessionID, now, reason); err != nil && !errors.Is(err, ErrSessionNotFound) {
		return err
	}
	m.cache.Clear()
	if m.onSessionRevoked != nil {
		m.onSessionRevoked(sessionID)
	}
	_, _ = m.store.PublishInvalidation(ctx, Invalidation{Kind: "session", Key: sessionID, CreatedAt: now})
	return nil
}

func (m *SessionManager) RevokeAll(ctx context.Context, userID, reason string) error {
	now := m.now().UTC()
	sessions, err := m.store.ListSessions(ctx, userID)
	if err != nil {
		return err
	}
	if err := m.store.RevokeUserSessions(ctx, userID, now, reason); err != nil {
		return err
	}
	m.cache.Clear()
	if m.onSessionRevoked != nil {
		for _, session := range sessions {
			if session.ID != "" && session.RevokedAt.IsZero() {
				m.onSessionRevoked(session.ID)
			}
		}
	}
	_, _ = m.store.PublishInvalidation(ctx, Invalidation{Kind: "user_sessions", Key: userID, CreatedAt: now})
	return nil
}

func (m *SessionManager) Principal(ctx context.Context, s Session) (Principal, error) {
	user, err := m.store.GetUser(ctx, s.UserID)
	if err != nil {
		return Principal{}, err
	}
	if user.Status != UserActive || user.CredentialVersion != s.CredentialVersion {
		return Principal{}, ErrSessionRevoked
	}
	membership, err := m.store.GetMembership(ctx, s.UserID, s.TenantID)
	if err != nil {
		return Principal{}, err
	}
	if membership.Status != UserActive || membership.EntitlementVersion != s.EntitlementVersion || membership.TenantPolicyVersion != s.PolicyVersion {
		return Principal{}, ErrSessionRevoked
	}
	return Principal{
		SubjectID:           user.ID,
		TenantID:            membership.TenantID,
		SessionID:           s.ID,
		Roles:               append([]string(nil), membership.Roles...),
		Scopes:              append([]string(nil), membership.Scopes...),
		Permissions:         append([]string(nil), membership.Permissions...),
		AuthMethod:          s.AuthMethod | MethodSession,
		Assurance:           s.Assurance,
		AuthenticatedAt:     s.AuthenticatedAt,
		CredentialVersion:   user.CredentialVersion,
		EntitlementVersion:  membership.EntitlementVersion,
		TenantPolicyVersion: membership.TenantPolicyVersion,
		PhishingResistant:   s.AuthMethod.Has(MethodPasskey) || s.AuthMethod.Has(MethodMTLS),
	}, nil
}

// StepUp raises the assurance of an active session after a second-factor or
// phishing-resistant ceremony. Assurance never decreases.
func (m *SessionManager) StepUp(ctx context.Context, sessionID string, methods AuthenticationMethod, assurance AssuranceLevel) (Session, error) {
	if sessionID == "" || methods == 0 || assurance < AAL1 || assurance > AAL3 {
		return Session{}, ErrInvalidInput
	}
	now := m.now().UTC()
	session, err := m.store.GetSession(ctx, sessionID)
	if err != nil {
		return Session{}, err
	}
	if err := session.Active(now); err != nil {
		return Session{}, err
	}
	if err := m.store.UpdateSessionAuthentication(ctx, sessionID, methods, assurance, now); err != nil {
		return Session{}, err
	}
	session.AuthMethod |= methods
	if assurance > session.Assurance {
		session.Assurance = assurance
	}
	session.AuthenticatedAt = now
	m.cache.Clear()
	_, _ = m.store.PublishInvalidation(ctx, Invalidation{Kind: "session", Key: sessionID, CreatedAt: now})
	return session, nil
}

// Invalidate evicts local session state after a cross-node invalidation event.
func (m *SessionManager) Invalidate(event Invalidation) {
	if m == nil {
		return
	}
	switch event.Kind {
	case "session", "user_sessions":
		m.cache.Clear()
	}
}

func (m *SessionManager) cacheTTL(s Session, now time.Time) time.Duration {
	ttl := m.cfg.CacheTTL
	if d := s.IdleExpiresAt.Sub(now); d < ttl {
		ttl = d
	}
	if d := s.AbsoluteExpiresAt.Sub(now); d < ttl {
		ttl = d
	}
	if ttl <= 0 {
		return time.Nanosecond
	}
	return ttl
}

func (m *SessionManager) touchWorker() {
	defer m.wg.Done()
	for {
		select {
		case t := <-m.touches:
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = m.store.TouchSession(ctx, t.ID, t.At, t.Expires)
			cancel()
		case <-m.stop:
			return
		}
	}
}

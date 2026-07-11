package authx

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/hex"
	"sort"
	"sync"
	"time"
)

type MemoryStore struct {
	mu sync.RWMutex

	users       map[string]User
	usersByMail map[string]string
	memberships map[string]Membership
	passwords   map[string]PasswordCredential
	external    map[string]ExternalIdentity
	externalIDs map[string][]string
	sessions    map[string]Session
	sessionHash map[string]string
	apiKeys     map[string]APIKey
	apiByPrefix map[string]string
	challenges  map[string]Challenge
	refresh     map[string]RefreshGrant
	revocations map[string]Revocation
	passkeys    map[string]PasskeyCredential
	userPasskey map[string][]string
	totp        map[string]TOTPFactor
	recovery    map[string][]RecoveryCode
	audits      []AuditEvent
	invalid     []Invalidation
	auditSeq    uint64
	invalidSeq  uint64
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		users:       map[string]User{},
		usersByMail: map[string]string{},
		memberships: map[string]Membership{},
		passwords:   map[string]PasswordCredential{},
		external:    map[string]ExternalIdentity{},
		externalIDs: map[string][]string{},
		sessions:    map[string]Session{},
		sessionHash: map[string]string{},
		apiKeys:     map[string]APIKey{},
		apiByPrefix: map[string]string{},
		challenges:  map[string]Challenge{},
		refresh:     map[string]RefreshGrant{},
		revocations: map[string]Revocation{},
		passkeys:    map[string]PasskeyCredential{},
		userPasskey: map[string][]string{},
		totp:        map[string]TOTPFactor{},
		recovery:    map[string][]RecoveryCode{},
	}
}

func membershipKey(userID, tenantID string) string { return userID + "\x00" + tenantID }
func externalKey(provider, issuer, subject string) string {
	return provider + "\x00" + issuer + "\x00" + subject
}
func revocationKey(kind, value string) string { return kind + "\x00" + value }

func (s *MemoryStore) CreateUser(_ context.Context, u User) error {
	if u.ID == "" || u.EmailCanonical == "" {
		return ErrInvalidInput
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[u.ID]; ok {
		return ErrConflict
	}
	if _, ok := s.usersByMail[u.EmailCanonical]; ok {
		return ErrConflict
	}
	s.users[u.ID] = u
	s.usersByMail[u.EmailCanonical] = u.ID
	return nil
}

func (s *MemoryStore) GetUser(_ context.Context, id string) (User, error) {
	s.mu.RLock()
	u, ok := s.users[id]
	s.mu.RUnlock()
	if !ok {
		return User{}, ErrUserNotFound
	}
	return u, nil
}

func (s *MemoryStore) GetUserByEmail(_ context.Context, email string) (User, error) {
	s.mu.RLock()
	id, ok := s.usersByMail[email]
	u := s.users[id]
	s.mu.RUnlock()
	if !ok {
		return User{}, ErrUserNotFound
	}
	return u, nil
}

func (s *MemoryStore) UpdateUser(_ context.Context, u User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.users[u.ID]
	if !ok {
		return ErrUserNotFound
	}
	if u.EmailCanonical != old.EmailCanonical {
		if other, exists := s.usersByMail[u.EmailCanonical]; exists && other != u.ID {
			return ErrConflict
		}
		delete(s.usersByMail, old.EmailCanonical)
		s.usersByMail[u.EmailCanonical] = u.ID
	}
	s.users[u.ID] = u
	return nil
}

func (s *MemoryStore) GetMembership(_ context.Context, userID, tenantID string) (Membership, error) {
	s.mu.RLock()
	m, ok := s.memberships[membershipKey(userID, tenantID)]
	s.mu.RUnlock()
	if !ok {
		return Membership{}, ErrCredentialNotFound
	}
	return m, nil
}

func (s *MemoryStore) UpsertMembership(_ context.Context, m Membership) error {
	if m.UserID == "" || m.TenantID == "" {
		return ErrInvalidInput
	}
	s.mu.Lock()
	s.memberships[membershipKey(m.UserID, m.TenantID)] = m
	s.mu.Unlock()
	return nil
}

func (s *MemoryStore) PutPassword(_ context.Context, p PasswordCredential) error {
	if p.UserID == "" || p.EncodedHash == "" {
		return ErrInvalidInput
	}
	s.mu.Lock()
	s.passwords[p.UserID] = p
	s.mu.Unlock()
	return nil
}

func (s *MemoryStore) GetPassword(_ context.Context, userID string) (PasswordCredential, error) {
	s.mu.RLock()
	p, ok := s.passwords[userID]
	s.mu.RUnlock()
	if !ok {
		return PasswordCredential{}, ErrCredentialNotFound
	}
	return p, nil
}

func (s *MemoryStore) LinkExternalIdentity(_ context.Context, e ExternalIdentity) error {
	if e.ID == "" || e.UserID == "" || e.ProviderID == "" || e.ProviderSubject == "" {
		return ErrInvalidInput
	}
	key := externalKey(e.ProviderID, e.Issuer, e.ProviderSubject)
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.external[key]; ok && old.UserID != e.UserID {
		return ErrConflict
	}
	if _, exists := s.external[key]; !exists {
		s.externalIDs[e.UserID] = append(s.externalIDs[e.UserID], key)
	}
	s.external[key] = e
	return nil
}

func (s *MemoryStore) GetExternalIdentity(_ context.Context, provider, issuer, subject string) (ExternalIdentity, error) {
	s.mu.RLock()
	e, ok := s.external[externalKey(provider, issuer, subject)]
	s.mu.RUnlock()
	if !ok {
		return ExternalIdentity{}, ErrCredentialNotFound
	}
	return e, nil
}

func (s *MemoryStore) ListExternalIdentities(_ context.Context, userID string) ([]ExternalIdentity, error) {
	s.mu.RLock()
	keys := append([]string(nil), s.externalIDs[userID]...)
	out := make([]ExternalIdentity, 0, len(keys))
	for _, k := range keys {
		out = append(out, s.external[k])
	}
	s.mu.RUnlock()
	return out, nil
}

func (s *MemoryStore) CreateSession(_ context.Context, session Session) error {
	if session.ID == "" || len(session.SecretHash) == 0 || session.UserID == "" {
		return ErrInvalidInput
	}
	key := hex.EncodeToString(session.SecretHash)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sessions[session.ID]; ok {
		return ErrConflict
	}
	if _, ok := s.sessionHash[key]; ok {
		return ErrConflict
	}
	s.sessions[session.ID] = cloneSession(session)
	s.sessionHash[key] = session.ID
	return nil
}

func (s *MemoryStore) GetSessionByHash(_ context.Context, hash []byte) (Session, error) {
	s.mu.RLock()
	id, ok := s.sessionHash[hex.EncodeToString(hash)]
	session := s.sessions[id]
	s.mu.RUnlock()
	if !ok {
		return Session{}, ErrSessionNotFound
	}
	if !hmac.Equal(hash, session.SecretHash) {
		return Session{}, ErrSessionNotFound
	}
	return cloneSession(session), nil
}

func (s *MemoryStore) GetSession(_ context.Context, id string) (Session, error) {
	s.mu.RLock()
	v, ok := s.sessions[id]
	s.mu.RUnlock()
	if !ok {
		return Session{}, ErrSessionNotFound
	}
	return cloneSession(v), nil
}

func (s *MemoryStore) TouchSession(_ context.Context, id string, at, idleExpiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.sessions[id]
	if !ok {
		return ErrSessionNotFound
	}
	if !v.RevokedAt.IsZero() {
		return ErrSessionRevoked
	}
	v.LastSeenAt = at
	if idleExpiresAt.Before(v.AbsoluteExpiresAt) {
		v.IdleExpiresAt = idleExpiresAt
	} else {
		v.IdleExpiresAt = v.AbsoluteExpiresAt
	}
	s.sessions[id] = v
	return nil
}

func (s *MemoryStore) UpdateSessionAuthentication(_ context.Context, id string, methods AuthenticationMethod, assurance AssuranceLevel, authenticatedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.sessions[id]
	if !ok {
		return ErrSessionNotFound
	}
	if !v.RevokedAt.IsZero() {
		return ErrSessionRevoked
	}
	v.AuthMethod |= methods
	if assurance > v.Assurance {
		v.Assurance = assurance
	}
	v.AuthenticatedAt = authenticatedAt
	s.sessions[id] = v
	return nil
}

func (s *MemoryStore) RevokeSession(_ context.Context, id string, at time.Time, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.sessions[id]
	if !ok {
		return ErrSessionNotFound
	}
	if v.RevokedAt.IsZero() {
		v.RevokedAt, v.RevokeReason = at, reason
		s.sessions[id] = v
	}
	s.persistSessionRevocationLocked(v, at)
	return nil
}

func (s *MemoryStore) RevokeUserSessions(_ context.Context, userID string, at time.Time, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, v := range s.sessions {
		if v.UserID != userID {
			continue
		}
		if v.RevokedAt.IsZero() {
			v.RevokedAt, v.RevokeReason = at, reason
			s.sessions[id] = v
		}
		s.persistSessionRevocationLocked(v, at)
	}
	return nil
}

func (s *MemoryStore) persistSessionRevocationLocked(session Session, at time.Time) {
	if session.ID == "" {
		return
	}
	expiresAt := session.AbsoluteExpiresAt
	if expiresAt.IsZero() || !expiresAt.After(at) {
		expiresAt = at.Add(24 * time.Hour)
	}
	s.revocations[revocationKey("session", session.ID)] = Revocation{Kind: "session", Value: session.ID, ExpiresAt: expiresAt, CreatedAt: at}
	s.invalidSeq++
	s.invalid = append(s.invalid, Invalidation{Sequence: s.invalidSeq, Kind: "revocation", Key: "session:" + session.ID, CreatedAt: at})
}

func (s *MemoryStore) ListSessions(_ context.Context, userID string) ([]Session, error) {
	s.mu.RLock()
	out := make([]Session, 0)
	for _, v := range s.sessions {
		if v.UserID == userID {
			out = append(out, cloneSession(v))
		}
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *MemoryStore) CreateAPIKey(_ context.Context, key APIKey) error {
	if key.ID == "" || key.LookupPrefix == "" || key.Hash == "" {
		return ErrInvalidInput
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.apiKeys[key.ID]; ok {
		return ErrConflict
	}
	if _, ok := s.apiByPrefix[key.LookupPrefix]; ok {
		return ErrConflict
	}
	s.apiKeys[key.ID] = cloneAPIKey(key)
	s.apiByPrefix[key.LookupPrefix] = key.ID
	return nil
}

func (s *MemoryStore) GetAPIKeyByPrefix(_ context.Context, prefix string) (APIKey, error) {
	s.mu.RLock()
	id, ok := s.apiByPrefix[prefix]
	v := s.apiKeys[id]
	s.mu.RUnlock()
	if !ok {
		return APIKey{}, ErrCredentialNotFound
	}
	return cloneAPIKey(v), nil
}

func (s *MemoryStore) MarkAPIKeyUsed(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.apiKeys[id]
	if !ok {
		return ErrCredentialNotFound
	}
	v.LastUsedAt = at
	s.apiKeys[id] = v
	return nil
}

func (s *MemoryStore) RevokeAPIKey(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.apiKeys[id]
	if !ok {
		return ErrCredentialNotFound
	}
	v.RevokedAt = at
	s.apiKeys[id] = v
	return nil
}

func (s *MemoryStore) ListAPIKeys(_ context.Context, ownerID, tenantID string) ([]APIKey, error) {
	s.mu.RLock()
	out := make([]APIKey, 0)
	for _, key := range s.apiKeys {
		if key.OwnerID == ownerID && (tenantID == "" || key.TenantID == tenantID) {
			copyKey := cloneAPIKey(key)
			copyKey.Hash = ""
			out = append(out, copyKey)
		}
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *MemoryStore) CreateChallenge(_ context.Context, c Challenge) error {
	if c.ID == "" || c.Type == "" {
		return ErrInvalidInput
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.challenges[c.ID]; ok {
		return ErrConflict
	}
	s.challenges[c.ID] = cloneChallenge(c)
	return nil
}

func (s *MemoryStore) GetChallenge(_ context.Context, id string) (Challenge, error) {
	s.mu.RLock()
	v, ok := s.challenges[id]
	s.mu.RUnlock()
	if !ok {
		return Challenge{}, ErrCredentialNotFound
	}
	return cloneChallenge(v), nil
}

func (s *MemoryStore) ConsumeChallenge(_ context.Context, id string, secretHash []byte, now time.Time) (Challenge, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.challenges[id]
	if !ok {
		return Challenge{}, ErrCredentialNotFound
	}
	if !v.ConsumedAt.IsZero() {
		return Challenge{}, ErrChallengeConsumed
	}
	if !now.Before(v.ExpiresAt) {
		return Challenge{}, ErrChallengeExpired
	}
	if v.MaxAttempts > 0 && v.Attempts >= v.MaxAttempts {
		return Challenge{}, ErrRateLimited
	}
	if len(v.SecretHash) > 0 && !hmac.Equal(v.SecretHash, secretHash) {
		v.Attempts++
		s.challenges[id] = v
		return Challenge{}, ErrInvalidCredential
	}
	v.ConsumedAt = now
	s.challenges[id] = v
	return cloneChallenge(v), nil
}

func (s *MemoryStore) IncrementChallengeAttempts(_ context.Context, id string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.challenges[id]
	if !ok {
		return ErrCredentialNotFound
	}
	if !now.Before(v.ExpiresAt) {
		return ErrChallengeExpired
	}
	v.Attempts++
	s.challenges[id] = v
	return nil
}

func (s *MemoryStore) CreateRefreshGrant(_ context.Context, g RefreshGrant) error {
	if g.JTI == "" || g.SessionID == "" || g.FamilyID == "" {
		return ErrInvalidInput
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.refresh[g.JTI]; ok {
		return ErrConflict
	}
	s.refresh[g.JTI] = g
	return nil
}

func (s *MemoryStore) ConsumeRefreshGrant(_ context.Context, jti string, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.refresh[jti]
	if !ok || !now.Before(v.ExpiresAt) || !v.RevokedAt.IsZero() {
		return true, nil
	}
	if !v.UsedAt.IsZero() {
		return true, nil
	}
	v.UsedAt = now
	s.refresh[jti] = v
	return false, nil
}

func (s *MemoryStore) RevokeRefreshFamily(_ context.Context, family string, now time.Time) error {
	s.mu.Lock()
	for id, v := range s.refresh {
		if v.FamilyID == family && v.RevokedAt.IsZero() {
			v.RevokedAt = now
			s.refresh[id] = v
		}
	}
	s.mu.Unlock()
	return nil
}

func (s *MemoryStore) PutRevocation(_ context.Context, r Revocation) error {
	if r.Kind == "" || r.Value == "" {
		return ErrInvalidInput
	}
	s.mu.Lock()
	s.revocations[revocationKey(r.Kind, r.Value)] = r
	s.mu.Unlock()
	return nil
}

func (s *MemoryStore) IsRevoked(_ context.Context, kind, value string, now time.Time) (bool, error) {
	key := revocationKey(kind, value)
	s.mu.RLock()
	v, ok := s.revocations[key]
	s.mu.RUnlock()
	if !ok {
		return false, nil
	}
	if !v.ExpiresAt.IsZero() && !now.Before(v.ExpiresAt) {
		s.mu.Lock()
		delete(s.revocations, key)
		s.mu.Unlock()
		return false, nil
	}
	return true, nil
}

func (s *MemoryStore) CreatePasskey(_ context.Context, p PasskeyCredential) error {
	if len(p.ID) == 0 || p.UserID == "" || len(p.PublicKeyCOSE) == 0 {
		return ErrInvalidInput
	}
	key := hex.EncodeToString(p.ID)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.passkeys[key]; ok {
		return ErrConflict
	}
	s.passkeys[key] = clonePasskey(p)
	s.userPasskey[p.UserID] = append(s.userPasskey[p.UserID], key)
	return nil
}

func (s *MemoryStore) GetPasskey(_ context.Context, id []byte) (PasskeyCredential, error) {
	s.mu.RLock()
	p, ok := s.passkeys[hex.EncodeToString(id)]
	s.mu.RUnlock()
	if !ok {
		return PasskeyCredential{}, ErrCredentialNotFound
	}
	return clonePasskey(p), nil
}

func (s *MemoryStore) ListPasskeys(_ context.Context, userID string) ([]PasskeyCredential, error) {
	s.mu.RLock()
	keys := append([]string(nil), s.userPasskey[userID]...)
	out := make([]PasskeyCredential, 0, len(keys))
	for _, k := range keys {
		out = append(out, clonePasskey(s.passkeys[k]))
	}
	s.mu.RUnlock()
	return out, nil
}

func (s *MemoryStore) UpdatePasskeyCounter(_ context.Context, id []byte, count uint32, at time.Time) error {
	key := hex.EncodeToString(id)
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.passkeys[key]
	if !ok {
		return ErrCredentialNotFound
	}
	if p.SignCount != 0 && count != 0 && count <= p.SignCount {
		return ErrReplay
	}
	p.SignCount, p.LastUsedAt = count, at
	s.passkeys[key] = p
	return nil
}

func (s *MemoryStore) RevokePasskey(_ context.Context, id []byte, at time.Time) error {
	key := hex.EncodeToString(id)
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.passkeys[key]
	if !ok {
		return ErrCredentialNotFound
	}
	p.RevokedAt = at
	s.passkeys[key] = p
	return nil
}

func (s *MemoryStore) CreateTOTP(_ context.Context, f TOTPFactor) error {
	if f.ID == "" || f.UserID == "" || len(f.EncryptedKey) == 0 {
		return ErrInvalidInput
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.totp[f.UserID]; ok {
		return ErrConflict
	}
	s.totp[f.UserID] = cloneTOTP(f)
	return nil
}

func (s *MemoryStore) GetTOTP(_ context.Context, userID string) (TOTPFactor, error) {
	s.mu.RLock()
	f, ok := s.totp[userID]
	s.mu.RUnlock()
	if !ok {
		return TOTPFactor{}, ErrCredentialNotFound
	}
	return cloneTOTP(f), nil
}

func (s *MemoryStore) UpdateTOTPCounter(_ context.Context, userID string, counter int64, verifiedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.totp[userID]
	if !ok {
		return ErrCredentialNotFound
	}
	if f.LastCounter != 0 && counter != 0 && counter <= f.LastCounter {
		return ErrReplay
	}
	f.LastCounter, f.VerifiedAt = counter, verifiedAt
	s.totp[userID] = f
	return nil
}

func (s *MemoryStore) DeleteTOTP(_ context.Context, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.totp[userID]; !ok {
		return ErrCredentialNotFound
	}
	delete(s.totp, userID)
	delete(s.recovery, userID)
	return nil
}

func (s *MemoryStore) CreateRecoveryCodes(_ context.Context, codes []RecoveryCode) error {
	if len(codes) == 0 || codes[0].UserID == "" {
		return ErrInvalidInput
	}
	userID := codes[0].UserID
	for _, c := range codes {
		if c.UserID != userID || len(c.Hash) == 0 {
			return ErrInvalidInput
		}
	}
	s.mu.Lock()
	s.recovery[userID] = cloneRecovery(codes)
	s.mu.Unlock()
	return nil
}

func (s *MemoryStore) ConsumeRecoveryCode(_ context.Context, userID string, hash []byte, at time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	codes := s.recovery[userID]
	for i := range codes {
		if codes[i].UsedAt.IsZero() && hmac.Equal(codes[i].Hash, hash) {
			codes[i].UsedAt = at
			s.recovery[userID] = codes
			return true, nil
		}
	}
	return false, nil
}

func (s *MemoryStore) AppendAudit(_ context.Context, e AuditEvent) (AuditEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.auditSeq++
	e.Sequence = s.auditSeq
	if len(s.audits) > 0 {
		e.PreviousHash = append([]byte(nil), s.audits[len(s.audits)-1].EventHash...)
	}
	e.EventHash = ComputeAuditHash(e.PreviousHash, e)
	s.audits = append(s.audits, cloneAudit(e))
	return cloneAudit(e), nil
}

func (s *MemoryStore) PublishInvalidation(_ context.Context, e Invalidation) (Invalidation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.invalidSeq++
	e.Sequence = s.invalidSeq
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	s.invalid = append(s.invalid, e)
	return e, nil
}

func (s *MemoryStore) ListInvalidations(_ context.Context, after uint64, limit int) ([]Invalidation, error) {
	if limit <= 0 || limit > 10000 {
		limit = 1000
	}
	s.mu.RLock()
	out := make([]Invalidation, 0, limit)
	for _, v := range s.invalid {
		if v.Sequence > after {
			out = append(out, v)
			if len(out) == limit {
				break
			}
		}
	}
	s.mu.RUnlock()
	return out, nil
}

func cloneSession(v Session) Session {
	v.SecretHash = append([]byte(nil), v.SecretHash...)
	v.DeviceHash = append([]byte(nil), v.DeviceHash...)
	v.UserAgentHash = append([]byte(nil), v.UserAgentHash...)
	v.CSRFHash = append([]byte(nil), v.CSRFHash...)
	return v
}
func cloneAPIKey(v APIKey) APIKey {
	v.Scopes = append([]string(nil), v.Scopes...)
	v.Permissions = append([]string(nil), v.Permissions...)
	v.AllowedCIDRs = append([]string(nil), v.AllowedCIDRs...)
	v.AllowedOrigins = append([]string(nil), v.AllowedOrigins...)
	return v
}
func cloneChallenge(v Challenge) Challenge {
	v.LookupHash = append([]byte(nil), v.LookupHash...)
	v.SecretHash = append([]byte(nil), v.SecretHash...)
	v.Payload = append([]byte(nil), v.Payload...)
	return v
}
func clonePasskey(v PasskeyCredential) PasskeyCredential {
	v.ID = append([]byte(nil), v.ID...)
	v.PublicKeyCOSE = append([]byte(nil), v.PublicKeyCOSE...)
	v.Transports = append([]string(nil), v.Transports...)
	v.AAGUID = append([]byte(nil), v.AAGUID...)
	return v
}
func cloneTOTP(v TOTPFactor) TOTPFactor {
	v.EncryptedKey = append([]byte(nil), v.EncryptedKey...)
	return v
}
func cloneRecovery(v []RecoveryCode) []RecoveryCode {
	out := make([]RecoveryCode, len(v))
	copy(out, v)
	for i := range out {
		out[i].Hash = append([]byte(nil), out[i].Hash...)
	}
	return out
}
func cloneAudit(v AuditEvent) AuditEvent {
	v.DetailsJSON = append([]byte(nil), v.DetailsJSON...)
	v.PreviousHash = append([]byte(nil), v.PreviousHash...)
	v.EventHash = append([]byte(nil), v.EventHash...)
	return v
}

var _ Store = (*MemoryStore)(nil)
var _ = bytes.Equal

func (s *MemoryStore) ListAudit(_ context.Context, after uint64, limit int) ([]AuditEvent, error) {
	if limit <= 0 || limit > 1_000_000 {
		limit = 10_000
	}
	s.mu.RLock()
	out := make([]AuditEvent, 0, limit)
	for _, event := range s.audits {
		if event.Sequence > after {
			out = append(out, cloneAudit(event))
			if len(out) == limit {
				break
			}
		}
	}
	s.mu.RUnlock()
	return out, nil
}

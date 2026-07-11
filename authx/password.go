package authx

import (
	"context"
	"errors"
	"time"

	securepassword "github.com/oarkflow/securetoken/pkg/password"
)

type PasswordProvider struct {
	ProviderID           string
	Store                Store
	Policy               securepassword.HashPolicy
	PepperVersion        string
	DummyHash            string
	RequireVerifiedEmail bool
	// OnMaintenanceError receives non-fatal credential upgrade failures. A valid
	// login is not rejected merely because rehash persistence temporarily failed.
	OnMaintenanceError func(error)
	// OnSessionRevoked clears process-local session/token caches after a password
	// change. Durable session and token revocation is performed by the Store.
	OnSessionRevoked func(string)
	Now              func() time.Time
}

func NewPasswordProvider(id string, store Store, policy securepassword.HashPolicy, pepperVersion string) (*PasswordProvider, error) {
	if id == "" {
		id = "password"
	}
	if store == nil {
		return nil, ErrInvalidInput
	}
	dummy, err := securepassword.HashWithPolicy([]byte("oark-auth-dummy-password-never-used"), policy)
	if err != nil {
		return nil, err
	}
	return &PasswordProvider{ProviderID: id, Store: store, Policy: policy, PepperVersion: pepperVersion, DummyHash: dummy, Now: time.Now}, nil
}

func (p *PasswordProvider) ID() string               { return p.ProviderID }
func (p *PasswordProvider) Kind() ProviderKind       { return ProviderPassword }
func (p *PasswordProvider) Capabilities() Capability { return CanVerifyCredential | CanLinkIdentity }

func (p *PasswordProvider) Register(ctx context.Context, user User, tenantID string, password []byte, membership Membership) error {
	if p == nil || p.Store == nil || user.ID == "" || tenantID == "" {
		return ErrInvalidInput
	}
	canonical, err := CanonicalEmail(user.Email)
	if err != nil {
		return err
	}
	hash, err := securepassword.HashWithPolicy(password, p.Policy)
	if err != nil {
		return err
	}
	now := p.Now().UTC()
	user.EmailCanonical = canonical
	if user.Status == "" {
		user.Status = UserActive
	}
	if user.CreatedAt.IsZero() {
		user.CreatedAt = now
	}
	user.UpdatedAt = now
	if user.CredentialVersion == 0 {
		user.CredentialVersion = 1
	}
	membership.UserID = user.ID
	membership.TenantID = tenantID
	if membership.Status == "" {
		membership.Status = UserActive
	}
	if membership.EntitlementVersion == 0 {
		membership.EntitlementVersion = 1
	}
	membership.CreatedAt, membership.UpdatedAt = now, now

	create := func(s Store) error {
		if err := s.CreateUser(ctx, user); err != nil {
			return err
		}
		if err := s.PutPassword(ctx, PasswordCredential{UserID: user.ID, EncodedHash: hash, PepperVersion: p.PepperVersion, CreatedAt: now, ChangedAt: now}); err != nil {
			return err
		}
		return s.UpsertMembership(ctx, membership)
	}
	if tx, ok := p.Store.(TransactionalStore); ok {
		return tx.WithinTx(ctx, create)
	}
	return create(p.Store)
}

func (p *PasswordProvider) VerifyCredential(ctx context.Context, req CredentialRequest) (ExternalIdentity, error) {
	if p == nil || p.Store == nil || len(req.Secret) == 0 || req.TenantID == "" {
		return ExternalIdentity{}, ErrInvalidCredential
	}
	canonical, err := CanonicalEmail(req.Identifier)
	if err != nil {
		_ = securepassword.VerifyWithPolicy(p.DummyHash, req.Secret, p.Policy)
		return ExternalIdentity{}, ErrInvalidCredential
	}
	user, userErr := p.Store.GetUserByEmail(ctx, canonical)
	if userErr != nil {
		_ = securepassword.VerifyWithPolicy(p.DummyHash, req.Secret, p.Policy)
		return ExternalIdentity{}, ErrInvalidCredential
	}
	cred, credErr := p.Store.GetPassword(ctx, user.ID)
	if credErr != nil {
		_ = securepassword.VerifyWithPolicy(p.DummyHash, req.Secret, p.Policy)
		return ExternalIdentity{}, ErrInvalidCredential
	}
	if err := securepassword.VerifyWithPolicy(cred.EncodedHash, req.Secret, p.Policy); err != nil {
		if errors.Is(err, securepassword.ErrMismatch) {
			return ExternalIdentity{}, ErrInvalidCredential
		}
		return ExternalIdentity{}, err
	}
	if p.passwordNeedsUpgrade(cred) {
		if upgraded, err := securepassword.HashWithPolicy(req.Secret, p.Policy); err != nil {
			p.maintenanceError(err)
		} else {
			cred.EncodedHash = upgraded
			cred.PepperVersion = p.PepperVersion
			cred.ChangedAt = p.Now().UTC()
			if err := p.Store.PutPassword(ctx, cred); err != nil {
				p.maintenanceError(err)
			}
		}
	}
	if user.Status != UserActive {
		return ExternalIdentity{}, ErrUserDisabled
	}
	if p.RequireVerifiedEmail && !user.EmailVerified {
		return ExternalIdentity{}, ErrAuthorization
	}
	membership, err := p.Store.GetMembership(ctx, user.ID, req.TenantID)
	if err != nil || membership.Status != UserActive {
		return ExternalIdentity{}, ErrUserDisabled
	}
	now := req.Now
	if now.IsZero() {
		now = p.Now()
	}
	return ExternalIdentity{
		ID:                p.ProviderID + ":" + user.ID,
		UserID:            user.ID,
		ProviderID:        p.ProviderID,
		Issuer:            "local",
		ProviderSubject:   user.ID,
		Email:             user.Email,
		EmailVerified:     user.EmailVerified,
		DisplayName:       user.DisplayName,
		AuthenticatedAt:   now.UTC(),
		Methods:           MethodPassword,
		Assurance:         AAL1,
		PhishingResistant: false,
	}, nil
}

func (p *PasswordProvider) ResetPassword(ctx context.Context, userID string, newPassword []byte) error {
	if userID == "" || len(newPassword) == 0 {
		return ErrInvalidInput
	}
	cred, err := p.Store.GetPassword(ctx, userID)
	if err != nil {
		return err
	}
	activeSessions, err := p.Store.ListSessions(ctx, userID)
	if err != nil {
		return err
	}
	hash, err := securepassword.HashWithPolicy(newPassword, p.Policy)
	if err != nil {
		return err
	}
	now := p.Now().UTC()
	user, err := p.Store.GetUser(ctx, userID)
	if err != nil {
		return err
	}
	user.CredentialVersion++
	user.UpdatedAt = now
	update := func(s Store) error {
		if err := s.PutPassword(ctx, PasswordCredential{UserID: userID, EncodedHash: hash, PepperVersion: p.PepperVersion, CreatedAt: cred.CreatedAt, ChangedAt: now}); err != nil {
			return err
		}
		if err := s.UpdateUser(ctx, user); err != nil {
			return err
		}
		return s.RevokeUserSessions(ctx, userID, now, "password_reset")
	}
	var updateErr error
	if tx, ok := p.Store.(TransactionalStore); ok {
		updateErr = tx.WithinTx(ctx, update)
	} else {
		updateErr = update(p.Store)
	}
	if updateErr != nil {
		return updateErr
	}
	p.notifyRevokedSessions(activeSessions)
	return nil
}

func (p *PasswordProvider) ChangePassword(ctx context.Context, userID string, oldPassword, newPassword []byte) error {
	if userID == "" || len(newPassword) == 0 {
		return ErrInvalidInput
	}
	cred, err := p.Store.GetPassword(ctx, userID)
	if err != nil {
		return err
	}
	activeSessions, err := p.Store.ListSessions(ctx, userID)
	if err != nil {
		return err
	}
	if err := securepassword.VerifyWithPolicy(cred.EncodedHash, oldPassword, p.Policy); err != nil {
		return ErrInvalidCredential
	}
	hash, err := securepassword.HashWithPolicy(newPassword, p.Policy)
	if err != nil {
		return err
	}
	now := p.Now().UTC()
	user, err := p.Store.GetUser(ctx, userID)
	if err != nil {
		return err
	}
	user.CredentialVersion++
	user.UpdatedAt = now
	update := func(s Store) error {
		if err := s.PutPassword(ctx, PasswordCredential{UserID: userID, EncodedHash: hash, PepperVersion: p.PepperVersion, CreatedAt: cred.CreatedAt, ChangedAt: now}); err != nil {
			return err
		}
		if err := s.UpdateUser(ctx, user); err != nil {
			return err
		}
		return s.RevokeUserSessions(ctx, userID, now, "password_changed")
	}
	var updateErr error
	if tx, ok := p.Store.(TransactionalStore); ok {
		updateErr = tx.WithinTx(ctx, update)
	} else {
		updateErr = update(p.Store)
	}
	if updateErr != nil {
		return updateErr
	}
	p.notifyRevokedSessions(activeSessions)
	return nil
}

func (p *PasswordProvider) passwordNeedsUpgrade(cred PasswordCredential) bool {
	if cred.PepperVersion != p.PepperVersion {
		return true
	}
	switch p.Policy.Algorithm {
	case securepassword.AlgorithmPBKDF2:
		return securepassword.NeedsRehash(cred.EncodedHash, p.Policy.PBKDF2)
	case securepassword.AlgorithmArgon2id, "":
		return securepassword.NeedsArgon2idRehash(cred.EncodedHash, p.Policy.Argon2id)
	default:
		return true
	}
}

func (p *PasswordProvider) maintenanceError(err error) {
	if err != nil && p.OnMaintenanceError != nil {
		p.OnMaintenanceError(err)
	}
}

func (p *PasswordProvider) notifyRevokedSessions(sessions []Session) {
	if p.OnSessionRevoked == nil {
		return
	}
	for _, session := range sessions {
		if session.ID != "" && session.RevokedAt.IsZero() {
			p.OnSessionRevoked(session.ID)
		}
	}
}

package sqlstore

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/oarkflow/authx/authx"
)

type userRow struct {
	ID                string       `db:"id"`
	Email             string       `db:"email"`
	EmailCanonical    string       `db:"email_canonical"`
	EmailVerified     bool         `db:"email_verified"`
	DisplayName       string       `db:"display_name"`
	Status            string       `db:"status"`
	CredentialVersion uint64       `db:"credential_version"`
	CreatedAt         time.Time    `db:"created_at"`
	UpdatedAt         time.Time    `db:"updated_at"`
	DeletedAt         sql.NullTime `db:"deleted_at"`
}

func (r userRow) model() authx.User {
	v := authx.User{ID: r.ID, Email: r.Email, EmailCanonical: r.EmailCanonical, EmailVerified: r.EmailVerified, DisplayName: r.DisplayName, Status: authx.UserStatus(r.Status), CredentialVersion: r.CredentialVersion, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
	if r.DeletedAt.Valid {
		v.DeletedAt = r.DeletedAt.Time
	}
	return v
}

type membershipRow struct {
	UserID              string    `db:"user_id"`
	TenantID            string    `db:"tenant_id"`
	Status              string    `db:"status"`
	Roles               []byte    `db:"roles_json"`
	Scopes              []byte    `db:"scopes_json"`
	Permissions         []byte    `db:"permissions_json"`
	EntitlementVersion  uint64    `db:"entitlement_version"`
	TenantPolicyVersion uint64    `db:"tenant_policy_version"`
	CreatedAt           time.Time `db:"created_at"`
	UpdatedAt           time.Time `db:"updated_at"`
}

func (r membershipRow) model() (authx.Membership, error) {
	v := authx.Membership{UserID: r.UserID, TenantID: r.TenantID, Status: authx.UserStatus(r.Status), EntitlementVersion: r.EntitlementVersion, TenantPolicyVersion: r.TenantPolicyVersion, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
	if err := json.Unmarshal(r.Roles, &v.Roles); err != nil {
		return v, err
	}
	if err := json.Unmarshal(r.Scopes, &v.Scopes); err != nil {
		return v, err
	}
	if err := json.Unmarshal(r.Permissions, &v.Permissions); err != nil {
		return v, err
	}
	return v, nil
}

type externalRow struct {
	ID                string       `db:"id"`
	UserID            string       `db:"user_id"`
	ProviderID        string       `db:"provider_id"`
	Issuer            string       `db:"issuer"`
	ProviderSubject   string       `db:"provider_subject"`
	Email             string       `db:"email"`
	EmailVerified     bool         `db:"email_verified"`
	DisplayName       string       `db:"display_name"`
	ClaimsJSON        []byte       `db:"claims_json"`
	AuthenticatedAt   sql.NullTime `db:"authenticated_at"`
	Methods           uint32       `db:"methods"`
	Assurance         uint8        `db:"assurance"`
	PhishingResistant bool         `db:"phishing_resistant"`
	CreatedAt         time.Time    `db:"created_at"`
	UpdatedAt         time.Time    `db:"updated_at"`
}

func (r externalRow) model() authx.ExternalIdentity {
	v := authx.ExternalIdentity{ID: r.ID, UserID: r.UserID, ProviderID: r.ProviderID, Issuer: r.Issuer, ProviderSubject: r.ProviderSubject, Email: r.Email, EmailVerified: r.EmailVerified, DisplayName: r.DisplayName, ClaimsJSON: append([]byte(nil), r.ClaimsJSON...), Methods: authx.AuthenticationMethod(r.Methods), Assurance: authx.AssuranceLevel(r.Assurance), PhishingResistant: r.PhishingResistant, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
	if r.AuthenticatedAt.Valid {
		v.AuthenticatedAt = r.AuthenticatedAt.Time
	}
	return v
}

type sessionRow struct {
	ID                 string       `db:"id"`
	SecretHash         []byte       `db:"secret_hash"`
	UserID             string       `db:"user_id"`
	TenantID           string       `db:"tenant_id"`
	AuthMethod         uint32       `db:"auth_method"`
	Assurance          uint8        `db:"assurance"`
	AuthenticatedAt    time.Time    `db:"authenticated_at"`
	CredentialVersion  uint64       `db:"credential_version"`
	EntitlementVersion uint64       `db:"entitlement_version"`
	PolicyVersion      uint64       `db:"policy_version"`
	DeviceID           string       `db:"device_id"`
	DeviceHash         []byte       `db:"device_hash"`
	UserAgentHash      []byte       `db:"user_agent_hash"`
	IPPrefix           string       `db:"ip_prefix"`
	CSRFHash           []byte       `db:"csrf_hash"`
	CreatedAt          time.Time    `db:"created_at"`
	LastSeenAt         time.Time    `db:"last_seen_at"`
	IdleExpiresAt      time.Time    `db:"idle_expires_at"`
	AbsoluteExpiresAt  time.Time    `db:"absolute_expires_at"`
	RevokedAt          sql.NullTime `db:"revoked_at"`
	RevokeReason       string       `db:"revoke_reason"`
}

func (r sessionRow) model() authx.Session {
	v := authx.Session{ID: r.ID, SecretHash: r.SecretHash, UserID: r.UserID, TenantID: r.TenantID, AuthMethod: authx.AuthenticationMethod(r.AuthMethod), Assurance: authx.AssuranceLevel(r.Assurance), AuthenticatedAt: r.AuthenticatedAt, CredentialVersion: r.CredentialVersion, EntitlementVersion: r.EntitlementVersion, PolicyVersion: r.PolicyVersion, DeviceID: r.DeviceID, DeviceHash: r.DeviceHash, UserAgentHash: r.UserAgentHash, IPPrefix: r.IPPrefix, CSRFHash: r.CSRFHash, CreatedAt: r.CreatedAt, LastSeenAt: r.LastSeenAt, IdleExpiresAt: r.IdleExpiresAt, AbsoluteExpiresAt: r.AbsoluteExpiresAt, RevokeReason: r.RevokeReason}
	if r.RevokedAt.Valid {
		v.RevokedAt = r.RevokedAt.Time
	}
	return v
}

type apiKeyRow struct {
	ID             string       `db:"id"`
	LookupPrefix   string       `db:"lookup_prefix"`
	Hash           string       `db:"hash"`
	PepperVersion  string       `db:"pepper_version"`
	OwnerID        string       `db:"owner_id"`
	TenantID       string       `db:"tenant_id"`
	Name           string       `db:"name"`
	Environment    string       `db:"environment"`
	Scopes         []byte       `db:"scopes_json"`
	Permissions    []byte       `db:"permissions_json"`
	AllowedCIDRs   []byte       `db:"allowed_cidrs_json"`
	AllowedOrigins []byte       `db:"allowed_origins_json"`
	CreatedAt      time.Time    `db:"created_at"`
	LastUsedAt     sql.NullTime `db:"last_used_at"`
	NotBefore      sql.NullTime `db:"not_before"`
	ExpiresAt      sql.NullTime `db:"expires_at"`
	RevokedAt      sql.NullTime `db:"revoked_at"`
	RotationGroup  string       `db:"rotation_group"`
}

func (r apiKeyRow) model() (authx.APIKey, error) {
	v := authx.APIKey{ID: r.ID, LookupPrefix: r.LookupPrefix, Hash: r.Hash, PepperVersion: r.PepperVersion, OwnerID: r.OwnerID, TenantID: r.TenantID, Name: r.Name, Environment: r.Environment, CreatedAt: r.CreatedAt, RotationGroup: r.RotationGroup}
	for _, pair := range []struct {
		b   []byte
		dst *[]string
	}{{r.Scopes, &v.Scopes}, {r.Permissions, &v.Permissions}, {r.AllowedCIDRs, &v.AllowedCIDRs}, {r.AllowedOrigins, &v.AllowedOrigins}} {
		if err := json.Unmarshal(pair.b, pair.dst); err != nil {
			return v, err
		}
	}
	if r.LastUsedAt.Valid {
		v.LastUsedAt = r.LastUsedAt.Time
	}
	if r.NotBefore.Valid {
		v.NotBefore = r.NotBefore.Time
	}
	if r.ExpiresAt.Valid {
		v.ExpiresAt = r.ExpiresAt.Time
	}
	if r.RevokedAt.Valid {
		v.RevokedAt = r.RevokedAt.Time
	}
	return v, nil
}

type challengeRow struct {
	ID          string       `db:"id"`
	Type        string       `db:"type"`
	ProviderID  string       `db:"provider_id"`
	UserID      string       `db:"user_id"`
	TenantID    string       `db:"tenant_id"`
	LookupHash  []byte       `db:"lookup_hash"`
	SecretHash  []byte       `db:"secret_hash"`
	Payload     []byte       `db:"payload"`
	Attempts    int          `db:"attempts"`
	MaxAttempts int          `db:"max_attempts"`
	CreatedAt   time.Time    `db:"created_at"`
	ExpiresAt   time.Time    `db:"expires_at"`
	ConsumedAt  sql.NullTime `db:"consumed_at"`
}

func (r challengeRow) model() authx.Challenge {
	v := authx.Challenge{ID: r.ID, Type: r.Type, ProviderID: r.ProviderID, UserID: r.UserID, TenantID: r.TenantID, LookupHash: r.LookupHash, SecretHash: r.SecretHash, Payload: r.Payload, Attempts: r.Attempts, MaxAttempts: r.MaxAttempts, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt}
	if r.ConsumedAt.Valid {
		v.ConsumedAt = r.ConsumedAt.Time
	}
	return v
}

type passkeyRow struct {
	CredentialID    []byte       `db:"credential_id"`
	UserID          string       `db:"user_id"`
	RelyingPartyID  string       `db:"relying_party_id"`
	PublicKeyCOSE   []byte       `db:"public_key_cose"`
	Algorithm       int          `db:"algorithm"`
	SignCount       uint64       `db:"sign_count"`
	Transports      []byte       `db:"transports_json"`
	BackupEligible  bool         `db:"backup_eligible"`
	BackupState     bool         `db:"backup_state"`
	AttestationType string       `db:"attestation_type"`
	AAGUID          []byte       `db:"aaguid"`
	Name            string       `db:"name"`
	CreatedAt       time.Time    `db:"created_at"`
	LastUsedAt      sql.NullTime `db:"last_used_at"`
	RevokedAt       sql.NullTime `db:"revoked_at"`
}

func (r passkeyRow) model() (authx.PasskeyCredential, error) {
	v := authx.PasskeyCredential{ID: r.CredentialID, UserID: r.UserID, RelyingPartyID: r.RelyingPartyID, PublicKeyCOSE: r.PublicKeyCOSE, Algorithm: r.Algorithm, SignCount: uint32(r.SignCount), BackupEligible: r.BackupEligible, BackupState: r.BackupState, AttestationType: r.AttestationType, AAGUID: r.AAGUID, Name: r.Name, CreatedAt: r.CreatedAt}
	if err := json.Unmarshal(r.Transports, &v.Transports); err != nil {
		return v, err
	}
	if r.LastUsedAt.Valid {
		v.LastUsedAt = r.LastUsedAt.Time
	}
	if r.RevokedAt.Valid {
		v.RevokedAt = r.RevokedAt.Time
	}
	return v, nil
}

type totpRow struct {
	ID            string       `db:"id"`
	UserID        string       `db:"user_id"`
	EncryptedKey  []byte       `db:"encrypted_key"`
	KeyVersion    string       `db:"key_version"`
	Digits        int          `db:"digits"`
	PeriodSeconds int          `db:"period_seconds"`
	Algorithm     string       `db:"algorithm"`
	LastCounter   int64        `db:"last_counter"`
	CreatedAt     time.Time    `db:"created_at"`
	VerifiedAt    sql.NullTime `db:"verified_at"`
	RevokedAt     sql.NullTime `db:"revoked_at"`
}

func (r totpRow) model() authx.TOTPFactor {
	v := authx.TOTPFactor{ID: r.ID, UserID: r.UserID, EncryptedKey: r.EncryptedKey, KeyVersion: r.KeyVersion, Digits: r.Digits, PeriodSeconds: r.PeriodSeconds, Algorithm: r.Algorithm, LastCounter: r.LastCounter, CreatedAt: r.CreatedAt}
	if r.VerifiedAt.Valid {
		v.VerifiedAt = r.VerifiedAt.Time
	}
	if r.RevokedAt.Valid {
		v.RevokedAt = r.RevokedAt.Time
	}
	return v
}

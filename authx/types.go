package authx

import (
	"context"
	"net/netip"
	"time"
)

type ProviderKind string

const (
	ProviderPassword ProviderKind = "password"
	ProviderPasskey  ProviderKind = "passkey"
	ProviderOIDC     ProviderKind = "oidc"
	ProviderOAuth2   ProviderKind = "oauth2"
	ProviderEmailOTP ProviderKind = "email_otp"
	ProviderMagic    ProviderKind = "magic_link"
	ProviderTOTP     ProviderKind = "totp"
	ProviderAPIKey   ProviderKind = "api_key"
	ProviderMTLS     ProviderKind = "mtls"
)

type Capability uint64

const (
	CanStartInteractive Capability = 1 << iota
	CanCompleteInteractive
	CanVerifyCredential
	CanRefresh
	CanRevoke
	CanLinkIdentity
	CanUnlinkIdentity
	CanLogoutUpstream
	CanProvision
)

type AuthenticationMethod uint32

const (
	MethodPassword AuthenticationMethod = 1 << iota
	MethodPasskey
	MethodOIDC
	MethodOAuth2
	MethodEmailOTP
	MethodMagicLink
	MethodTOTP
	MethodRecoveryCode
	MethodAPIKey
	MethodMTLS
	MethodAccessToken
	MethodSession
)

func (m AuthenticationMethod) Has(v AuthenticationMethod) bool { return m&v == v }

type AssuranceLevel uint8

const (
	AALUnknown AssuranceLevel = iota
	AAL1
	AAL2
	AAL3
)

type UserStatus string

const (
	UserPending  UserStatus = "pending"
	UserActive   UserStatus = "active"
	UserDisabled UserStatus = "disabled"
	UserLocked   UserStatus = "locked"
	UserDeleted  UserStatus = "deleted"
)

type User struct {
	ID                string
	Email             string
	EmailCanonical    string
	EmailVerified     bool
	DisplayName       string
	Status            UserStatus
	CredentialVersion uint64
	CreatedAt         time.Time
	UpdatedAt         time.Time
	DeletedAt         time.Time
}

type Membership struct {
	UserID              string
	TenantID            string
	Status              UserStatus
	Roles               []string
	Scopes              []string
	Permissions         []string
	EntitlementVersion  uint64
	TenantPolicyVersion uint64
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

type PasswordCredential struct {
	UserID        string
	EncodedHash   string
	PepperVersion string
	ChangedAt     time.Time
	CreatedAt     time.Time
}

type ExternalIdentity struct {
	ID                string
	UserID            string
	ProviderID        string
	Issuer            string
	ProviderSubject   string
	Email             string
	EmailVerified     bool
	DisplayName       string
	ClaimsJSON        []byte
	AuthenticatedAt   time.Time
	Methods           AuthenticationMethod
	Assurance         AssuranceLevel
	PhishingResistant bool
	// LoginTenantID carries the tenant bound into a short-lived interactive
	// authorization state. It is request context and is not persisted as part of
	// the external identity link.
	LoginTenantID string
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

type Session struct {
	ID                 string
	SecretHash         []byte
	UserID             string
	TenantID           string
	AuthMethod         AuthenticationMethod
	Assurance          AssuranceLevel
	AuthenticatedAt    time.Time
	CredentialVersion  uint64
	EntitlementVersion uint64
	PolicyVersion      uint64
	DeviceID           string
	DeviceHash         []byte
	UserAgentHash      []byte
	IPPrefix           string
	CSRFHash           []byte
	CreatedAt          time.Time
	LastSeenAt         time.Time
	IdleExpiresAt      time.Time
	AbsoluteExpiresAt  time.Time
	RevokedAt          time.Time
	RevokeReason       string
}

func (s Session) Active(now time.Time) error {
	if !s.RevokedAt.IsZero() {
		return ErrSessionRevoked
	}
	if (!s.IdleExpiresAt.IsZero() && !now.Before(s.IdleExpiresAt)) || (!s.AbsoluteExpiresAt.IsZero() && !now.Before(s.AbsoluteExpiresAt)) {
		return ErrSessionExpired
	}
	return nil
}

type APIKey struct {
	ID             string
	LookupPrefix   string
	Hash           string
	PepperVersion  string
	OwnerID        string
	TenantID       string
	Name           string
	Environment    string
	Scopes         []string
	Permissions    []string
	AllowedCIDRs   []string
	AllowedOrigins []string
	CreatedAt      time.Time
	LastUsedAt     time.Time
	NotBefore      time.Time
	ExpiresAt      time.Time
	RevokedAt      time.Time
	RotationGroup  string
}

func (k APIKey) Active(now time.Time) bool {
	return k.RevokedAt.IsZero() && (k.NotBefore.IsZero() || !now.Before(k.NotBefore)) && (k.ExpiresAt.IsZero() || now.Before(k.ExpiresAt))
}

type Challenge struct {
	ID          string
	Type        string
	ProviderID  string
	UserID      string
	TenantID    string
	LookupHash  []byte
	SecretHash  []byte
	Payload     []byte
	Attempts    int
	MaxAttempts int
	CreatedAt   time.Time
	ExpiresAt   time.Time
	ConsumedAt  time.Time
}

type RefreshGrant struct {
	JTI       string
	SessionID string
	FamilyID  string
	UserID    string
	ExpiresAt time.Time
	UsedAt    time.Time
	RevokedAt time.Time
}

type Revocation struct {
	Kind      string
	Value     string
	ExpiresAt time.Time
	CreatedAt time.Time
}

type PasskeyCredential struct {
	ID              []byte
	UserID          string
	RelyingPartyID  string
	PublicKeyCOSE   []byte
	Algorithm       int
	SignCount       uint32
	Transports      []string
	BackupEligible  bool
	BackupState     bool
	AttestationType string
	AAGUID          []byte
	Name            string
	CreatedAt       time.Time
	LastUsedAt      time.Time
	RevokedAt       time.Time
}

type TOTPFactor struct {
	ID            string
	UserID        string
	EncryptedKey  []byte
	KeyVersion    string
	Digits        int
	PeriodSeconds int
	Algorithm     string
	LastCounter   int64
	CreatedAt     time.Time
	VerifiedAt    time.Time
	RevokedAt     time.Time
}

type RecoveryCode struct {
	ID        string
	UserID    string
	Hash      []byte
	CreatedAt time.Time
	UsedAt    time.Time
}

type AuditEvent struct {
	ID           string
	Sequence     uint64
	At           time.Time
	TenantID     string
	ActorID      string
	SubjectID    string
	SessionID    string
	RequestID    string
	Type         string
	Action       string
	Resource     string
	Decision     string
	Reason       string
	IP           string
	UserAgent    string
	Policy       string
	DetailsJSON  []byte
	PreviousHash []byte
	EventHash    []byte
}

type Invalidation struct {
	Sequence  uint64
	Kind      string
	Key       string
	CreatedAt time.Time
}

type Principal struct {
	SubjectID           string
	TenantID            string
	SessionID           string
	ClientID            string
	APIKeyID            string
	Roles               []string
	Scopes              []string
	Permissions         []string
	AuthMethod          AuthenticationMethod
	Assurance           AssuranceLevel
	AuthenticatedAt     time.Time
	CredentialVersion   uint64
	EntitlementVersion  uint64
	TenantPolicyVersion uint64
	PhishingResistant   bool
	ExternalProviderID  string
	Claims              map[string]any
}

func (p Principal) Authenticated() bool {
	return p.SubjectID != "" || p.ClientID != "" || p.APIKeyID != ""
}

type RequestContext struct {
	Context    context.Context
	Principal  Principal
	Action     string
	Resource   string
	ResourceID string
	Method     string
	Path       string
	IP         netip.Addr
	Origin     string
	UserAgent  string
	Amount     int64
	Currency   string
	Attributes map[string]any
	Resolved   map[string]any
	Now        time.Time
}

type DecisionCode uint8

const (
	DecisionDeny DecisionCode = iota
	DecisionAllow
	DecisionStepUp
	DecisionChallenge
	DecisionUnavailable
)

type ObligationKind string

const (
	ObligationReserveFunds ObligationKind = "reserve_funds"
	ObligationAudit        ObligationKind = "enhanced_audit"
	ObligationMaskFields   ObligationKind = "mask_fields"
	ObligationRateLimit    ObligationKind = "rate_limit"
	ObligationRequireMFA   ObligationKind = "require_mfa"
)

type Obligation struct {
	Kind       ObligationKind
	Parameters map[string]any
}

type Decision struct {
	Code        DecisionCode
	Reason      string
	PolicyID    string
	Obligations []Obligation
}

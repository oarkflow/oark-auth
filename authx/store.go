package authx

import (
	"context"
	"time"
)

type Store interface {
	CreateUser(context.Context, User) error
	GetUser(context.Context, string) (User, error)
	GetUserByEmail(context.Context, string) (User, error)
	UpdateUser(context.Context, User) error
	GetMembership(context.Context, string, string) (Membership, error)
	UpsertMembership(context.Context, Membership) error

	PutPassword(context.Context, PasswordCredential) error
	GetPassword(context.Context, string) (PasswordCredential, error)

	LinkExternalIdentity(context.Context, ExternalIdentity) error
	GetExternalIdentity(context.Context, string, string, string) (ExternalIdentity, error)
	ListExternalIdentities(context.Context, string) ([]ExternalIdentity, error)

	CreateSession(context.Context, Session) error
	GetSessionByHash(context.Context, []byte) (Session, error)
	GetSession(context.Context, string) (Session, error)
	TouchSession(context.Context, string, time.Time, time.Time) error
	UpdateSessionAuthentication(context.Context, string, AuthenticationMethod, AssuranceLevel, time.Time) error
	RevokeSession(context.Context, string, time.Time, string) error
	RevokeUserSessions(context.Context, string, time.Time, string) error
	ListSessions(context.Context, string) ([]Session, error)

	CreateAPIKey(context.Context, APIKey) error
	GetAPIKeyByPrefix(context.Context, string) (APIKey, error)
	MarkAPIKeyUsed(context.Context, string, time.Time) error
	RevokeAPIKey(context.Context, string, time.Time) error
	ListAPIKeys(context.Context, string, string) ([]APIKey, error)

	CreateChallenge(context.Context, Challenge) error
	GetChallenge(context.Context, string) (Challenge, error)
	ConsumeChallenge(context.Context, string, []byte, time.Time) (Challenge, error)
	IncrementChallengeAttempts(context.Context, string, time.Time) error

	CreateRefreshGrant(context.Context, RefreshGrant) error
	ConsumeRefreshGrant(context.Context, string, time.Time) (bool, error)
	RevokeRefreshFamily(context.Context, string, time.Time) error
	PutRevocation(context.Context, Revocation) error
	IsRevoked(context.Context, string, string, time.Time) (bool, error)

	CreatePasskey(context.Context, PasskeyCredential) error
	GetPasskey(context.Context, []byte) (PasskeyCredential, error)
	ListPasskeys(context.Context, string) ([]PasskeyCredential, error)
	UpdatePasskeyCounter(context.Context, []byte, uint32, time.Time) error
	RevokePasskey(context.Context, []byte, time.Time) error

	CreateTOTP(context.Context, TOTPFactor) error
	GetTOTP(context.Context, string) (TOTPFactor, error)
	UpdateTOTPCounter(context.Context, string, int64, time.Time) error
	DeleteTOTP(context.Context, string) error
	CreateRecoveryCodes(context.Context, []RecoveryCode) error
	ConsumeRecoveryCode(context.Context, string, []byte, time.Time) (bool, error)

	AppendAudit(context.Context, AuditEvent) (AuditEvent, error)
	PublishInvalidation(context.Context, Invalidation) (Invalidation, error)
	ListInvalidations(context.Context, uint64, int) ([]Invalidation, error)
}

type TransactionalStore interface {
	Store
	WithinTx(context.Context, func(Store) error) error
}

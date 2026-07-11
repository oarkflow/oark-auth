package authx

import "errors"

var (
	ErrInvalidCredential  = errors.New("authx: invalid credential")
	ErrCredentialNotFound = errors.New("authx: credential not found")
	ErrUserNotFound       = errors.New("authx: user not found")
	ErrUserDisabled       = errors.New("authx: user disabled")
	ErrTenantDisabled     = errors.New("authx: tenant disabled")
	ErrSessionNotFound    = errors.New("authx: session not found")
	ErrSessionExpired     = errors.New("authx: session expired")
	ErrSessionRevoked     = errors.New("authx: session revoked")
	ErrSessionBinding     = errors.New("authx: session binding mismatch")
	ErrCSRF               = errors.New("authx: csrf validation failed")
	ErrRateLimited        = errors.New("authx: rate limited")
	ErrConflict           = errors.New("authx: conflict")
	ErrReplay             = errors.New("authx: replay detected")
	ErrChallengeExpired   = errors.New("authx: challenge expired")
	ErrChallengeConsumed  = errors.New("authx: challenge already consumed")
	ErrProviderDisabled   = errors.New("authx: provider disabled")
	ErrProviderMismatch   = errors.New("authx: provider response mismatch")
	ErrAuthorization      = errors.New("authx: authorization denied")
	ErrStepUpRequired     = errors.New("authx: step-up authentication required")
	ErrUnavailable        = errors.New("authx: required authorization data unavailable")
	ErrInvalidInput       = errors.New("authx: invalid input")
	ErrNotSupported       = errors.New("authx: not supported")
	ErrAuditChain         = errors.New("authx: invalid audit chain")
)

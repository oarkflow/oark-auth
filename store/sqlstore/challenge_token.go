package sqlstore

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"time"

	"github.com/oarkflow/authx/authx"
)

const challengeColumns = `id,type,provider_id,user_id,tenant_id,lookup_hash,secret_hash,payload,attempts,max_attempts,created_at,expires_at,consumed_at`

func (s *SQLStore) CreateChallenge(ctx context.Context, v authx.Challenge) error {
	_, err := s.q.ExecContext(ctx, s.bind(`INSERT INTO auth_challenges (`+challengeColumns+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`), v.ID, v.Type, v.ProviderID, v.UserID, v.TenantID, v.LookupHash, v.SecretHash, v.Payload, v.Attempts, v.MaxAttempts, v.CreatedAt, v.ExpiresAt, nullTime(v.ConsumedAt))
	return normalizeConflict(err)
}
func (s *SQLStore) GetChallenge(ctx context.Context, id string) (authx.Challenge, error) {
	var r challengeRow
	err := s.q.GetContext(ctx, &r, s.bind(`SELECT `+challengeColumns+` FROM auth_challenges WHERE id=?`), id)
	if err != nil {
		return authx.Challenge{}, translateNotFound(err, authx.ErrCredentialNotFound)
	}
	return r.model(), nil
}
func (s *SQLStore) ConsumeChallenge(ctx context.Context, id string, secretHash []byte, now time.Time) (authx.Challenge, error) {
	record, err := s.GetChallenge(ctx, id)
	if err != nil {
		return authx.Challenge{}, err
	}
	if !record.ConsumedAt.IsZero() {
		return authx.Challenge{}, authx.ErrChallengeConsumed
	}
	if !now.Before(record.ExpiresAt) {
		return authx.Challenge{}, authx.ErrChallengeExpired
	}
	if record.MaxAttempts > 0 && record.Attempts >= record.MaxAttempts {
		return authx.Challenge{}, authx.ErrRateLimited
	}
	if len(record.SecretHash) > 0 && !hmac.Equal(record.SecretHash, secretHash) {
		_, _ = s.q.ExecContext(ctx, s.bind(`UPDATE auth_challenges SET attempts=attempts+1 WHERE id=? AND consumed_at IS NULL AND expires_at>? AND (max_attempts=0 OR attempts<max_attempts)`), id, now)
		return authx.Challenge{}, authx.ErrInvalidCredential
	}
	result, err := s.q.ExecContext(ctx, s.bind(`UPDATE auth_challenges SET consumed_at=? WHERE id=? AND consumed_at IS NULL AND expires_at>? AND (max_attempts=0 OR attempts<max_attempts)`), now, id, now)
	if err != nil {
		return authx.Challenge{}, err
	}
	affected, _ := result.RowsAffected()
	if affected != 1 {
		return authx.Challenge{}, authx.ErrChallengeConsumed
	}
	record.ConsumedAt = now
	return record, nil
}
func (s *SQLStore) IncrementChallengeAttempts(ctx context.Context, id string, now time.Time) error {
	result, err := s.q.ExecContext(ctx, s.bind(`UPDATE auth_challenges SET attempts=attempts+1 WHERE id=? AND consumed_at IS NULL AND expires_at>? AND (max_attempts=0 OR attempts<max_attempts)`), id, now)
	if err != nil {
		return err
	}
	return requireAffected(result, authx.ErrRateLimited)
}

func (s *SQLStore) CreateRefreshGrant(ctx context.Context, v authx.RefreshGrant) error {
	_, err := s.q.ExecContext(ctx, s.bind(`INSERT INTO auth_refresh_grants (jti,session_id,family_id,user_id,expires_at,used_at,revoked_at) VALUES (?,?,?,?,?,?,?)`), v.JTI, v.SessionID, v.FamilyID, v.UserID, v.ExpiresAt, nullTime(v.UsedAt), nullTime(v.RevokedAt))
	return normalizeConflict(err)
}
func (s *SQLStore) ConsumeRefreshGrant(ctx context.Context, jti string, now time.Time) (bool, error) {
	result, err := s.q.ExecContext(ctx, s.bind(`UPDATE auth_refresh_grants SET used_at=? WHERE jti=? AND used_at IS NULL AND revoked_at IS NULL AND expires_at>?`), now, jti, now)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return n != 1, nil
}
func (s *SQLStore) RevokeRefreshFamily(ctx context.Context, family string, now time.Time) error {
	_, err := s.q.ExecContext(ctx, s.bind(`UPDATE auth_refresh_grants SET revoked_at=? WHERE family_id=? AND revoked_at IS NULL`), now, family)
	return err
}
func (s *SQLStore) PutRevocation(ctx context.Context, v authx.Revocation) error {
	query := `INSERT INTO auth_revocations (kind,value,expires_at,created_at) VALUES (?,?,?,?)`
	if s.driver == "mysql" {
		query += ` ON DUPLICATE KEY UPDATE expires_at=VALUES(expires_at),created_at=VALUES(created_at)`
	} else {
		query += ` ON CONFLICT(kind,value) DO UPDATE SET expires_at=excluded.expires_at,created_at=excluded.created_at`
	}
	_, err := s.q.ExecContext(ctx, s.bind(query), v.Kind, v.Value, v.ExpiresAt, v.CreatedAt)
	return err
}
func (s *SQLStore) IsRevoked(ctx context.Context, kind, value string, now time.Time) (bool, error) {
	var one int
	err := s.q.GetContext(ctx, &one, s.bind(`SELECT 1 FROM auth_revocations WHERE kind=? AND value=? AND expires_at>?`), kind, value, now)
	if err == nil {
		return true, nil
	}
	if err == sql.ErrNoRows {
		return false, nil
	}
	return false, err
}

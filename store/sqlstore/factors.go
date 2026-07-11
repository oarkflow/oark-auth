package sqlstore

import (
	"context"
	"encoding/json"
	"time"

	"github.com/oarkflow/authx/authx"
)

const passkeyColumns = `credential_id,user_id,relying_party_id,public_key_cose,algorithm,sign_count,transports_json,backup_eligible,backup_state,attestation_type,aaguid,name,created_at,last_used_at,revoked_at`

func (s *SQLStore) CreatePasskey(ctx context.Context, v authx.PasskeyCredential) error {
	transports, err := json.Marshal(v.Transports)
	if err != nil {
		return err
	}
	_, err = s.q.ExecContext(ctx, s.bind(`INSERT INTO auth_passkeys (`+passkeyColumns+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`), v.ID, v.UserID, v.RelyingPartyID, v.PublicKeyCOSE, v.Algorithm, v.SignCount, string(transports), v.BackupEligible, v.BackupState, v.AttestationType, v.AAGUID, v.Name, v.CreatedAt, nullTime(v.LastUsedAt), nullTime(v.RevokedAt))
	return normalizeConflict(err)
}
func (s *SQLStore) GetPasskey(ctx context.Context, id []byte) (authx.PasskeyCredential, error) {
	var r passkeyRow
	err := s.q.GetContext(ctx, &r, s.bind(`SELECT `+passkeyColumns+` FROM auth_passkeys WHERE credential_id=?`), id)
	if err != nil {
		return authx.PasskeyCredential{}, translateNotFound(err, authx.ErrCredentialNotFound)
	}
	return r.model()
}
func (s *SQLStore) ListPasskeys(ctx context.Context, userID string) ([]authx.PasskeyCredential, error) {
	var rows []passkeyRow
	if err := s.q.SelectContext(ctx, &rows, s.bind(`SELECT `+passkeyColumns+` FROM auth_passkeys WHERE user_id=? ORDER BY created_at`), userID); err != nil {
		return nil, err
	}
	out := make([]authx.PasskeyCredential, 0, len(rows))
	for _, r := range rows {
		v, err := r.model()
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}
func (s *SQLStore) UpdatePasskeyCounter(ctx context.Context, id []byte, count uint32, at time.Time) error {
	result, err := s.q.ExecContext(ctx, s.bind(`UPDATE auth_passkeys SET sign_count=?,last_used_at=? WHERE credential_id=? AND revoked_at IS NULL AND (sign_count=0 OR sign_count<?)`), count, at, id, count)
	if err != nil {
		return err
	}
	return requireAffected(result, authx.ErrReplay)
}
func (s *SQLStore) RevokePasskey(ctx context.Context, id []byte, at time.Time) error {
	result, err := s.q.ExecContext(ctx, s.bind(`UPDATE auth_passkeys SET revoked_at=? WHERE credential_id=? AND revoked_at IS NULL`), at, id)
	if err != nil {
		return err
	}
	return requireAffected(result, authx.ErrCredentialNotFound)
}

func (s *SQLStore) CreateTOTP(ctx context.Context, v authx.TOTPFactor) error {
	_, err := s.q.ExecContext(ctx, s.bind(`INSERT INTO auth_totp_factors (id,user_id,encrypted_key,key_version,digits,period_seconds,algorithm,last_counter,created_at,verified_at,revoked_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)`), v.ID, v.UserID, v.EncryptedKey, v.KeyVersion, v.Digits, v.PeriodSeconds, v.Algorithm, v.LastCounter, v.CreatedAt, nullTime(v.VerifiedAt), nullTime(v.RevokedAt))
	return normalizeConflict(err)
}
func (s *SQLStore) GetTOTP(ctx context.Context, userID string) (authx.TOTPFactor, error) {
	var r totpRow
	err := s.q.GetContext(ctx, &r, s.bind(`SELECT id,user_id,encrypted_key,key_version,digits,period_seconds,algorithm,last_counter,created_at,verified_at,revoked_at FROM auth_totp_factors WHERE user_id=?`), userID)
	if err != nil {
		return authx.TOTPFactor{}, translateNotFound(err, authx.ErrCredentialNotFound)
	}
	return r.model(), nil
}
func (s *SQLStore) UpdateTOTPCounter(ctx context.Context, userID string, counter int64, verifiedAt time.Time) error {
	result, err := s.q.ExecContext(ctx, s.bind(`UPDATE auth_totp_factors SET last_counter=?,verified_at=? WHERE user_id=? AND revoked_at IS NULL AND last_counter<?`), counter, verifiedAt, userID, counter)
	if err != nil {
		return err
	}
	return requireAffected(result, authx.ErrReplay)
}
func (s *SQLStore) DeleteTOTP(ctx context.Context, userID string) error {
	return s.WithinTx(ctx, func(store authx.Store) error {
		child := store.(*SQLStore)
		if _, err := child.q.ExecContext(ctx, child.bind(`DELETE FROM auth_recovery_codes WHERE user_id=?`), userID); err != nil {
			return err
		}
		result, err := child.q.ExecContext(ctx, child.bind(`DELETE FROM auth_totp_factors WHERE user_id=?`), userID)
		if err != nil {
			return err
		}
		return requireAffected(result, authx.ErrCredentialNotFound)
	})
}

func (s *SQLStore) CreateRecoveryCodes(ctx context.Context, codes []authx.RecoveryCode) error {
	if len(codes) == 0 {
		return authx.ErrInvalidInput
	}
	return s.WithinTx(ctx, func(store authx.Store) error {
		child := store.(*SQLStore)
		if _, err := child.q.ExecContext(ctx, child.bind(`DELETE FROM auth_recovery_codes WHERE user_id=?`), codes[0].UserID); err != nil {
			return err
		}
		for _, v := range codes {
			if _, err := child.q.ExecContext(ctx, child.bind(`INSERT INTO auth_recovery_codes (id,user_id,hash,created_at,used_at) VALUES (?,?,?,?,?)`), v.ID, v.UserID, v.Hash, v.CreatedAt, nullTime(v.UsedAt)); err != nil {
				return err
			}
		}
		return nil
	})
}
func (s *SQLStore) ConsumeRecoveryCode(ctx context.Context, userID string, hash []byte, at time.Time) (bool, error) {
	result, err := s.q.ExecContext(ctx, s.bind(`UPDATE auth_recovery_codes SET used_at=? WHERE user_id=? AND hash=? AND used_at IS NULL`), at, userID, hash)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

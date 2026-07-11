package sqlstore

import (
	"context"
	"encoding/json"
	"time"

	"github.com/oarkflow/authx/authx"
)

const sessionColumns = `id,secret_hash,user_id,tenant_id,auth_method,assurance,authenticated_at,credential_version,entitlement_version,policy_version,device_id,device_hash,user_agent_hash,ip_prefix,csrf_hash,created_at,last_seen_at,idle_expires_at,absolute_expires_at,revoked_at,revoke_reason`

func (s *SQLStore) CreateSession(ctx context.Context, v authx.Session) error {
	_, err := s.q.ExecContext(ctx, s.bind(`INSERT INTO auth_sessions (`+sessionColumns+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`), v.ID, v.SecretHash, v.UserID, v.TenantID, uint32(v.AuthMethod), uint8(v.Assurance), v.AuthenticatedAt, v.CredentialVersion, v.EntitlementVersion, v.PolicyVersion, v.DeviceID, v.DeviceHash, v.UserAgentHash, v.IPPrefix, v.CSRFHash, v.CreatedAt, v.LastSeenAt, v.IdleExpiresAt, v.AbsoluteExpiresAt, nullTime(v.RevokedAt), v.RevokeReason)
	return normalizeConflict(err)
}
func (s *SQLStore) GetSessionByHash(ctx context.Context, hash []byte) (authx.Session, error) {
	var r sessionRow
	err := s.q.GetContext(ctx, &r, s.bind(`SELECT `+sessionColumns+` FROM auth_sessions WHERE secret_hash=?`), hash)
	if err != nil {
		return authx.Session{}, translateNotFound(err, authx.ErrSessionNotFound)
	}
	return r.model(), nil
}
func (s *SQLStore) GetSession(ctx context.Context, id string) (authx.Session, error) {
	var r sessionRow
	err := s.q.GetContext(ctx, &r, s.bind(`SELECT `+sessionColumns+` FROM auth_sessions WHERE id=?`), id)
	if err != nil {
		return authx.Session{}, translateNotFound(err, authx.ErrSessionNotFound)
	}
	return r.model(), nil
}
func (s *SQLStore) TouchSession(ctx context.Context, id string, at, idle time.Time) error {
	result, err := s.q.ExecContext(ctx, s.bind(`UPDATE auth_sessions SET last_seen_at=?,idle_expires_at=? WHERE id=? AND revoked_at IS NULL AND idle_expires_at>? AND absolute_expires_at>?`), at, idle, id, at, at)
	if err != nil {
		return err
	}
	return requireAffected(result, authx.ErrSessionExpired)
}
func (s *SQLStore) UpdateSessionAuthentication(ctx context.Context, id string, methods authx.AuthenticationMethod, assurance authx.AssuranceLevel, authenticatedAt time.Time) error {
	result, err := s.q.ExecContext(ctx, s.bind(`UPDATE auth_sessions SET auth_method=(auth_method | ?),assurance=CASE WHEN assurance<? THEN ? ELSE assurance END,authenticated_at=? WHERE id=? AND revoked_at IS NULL`), methods, assurance, assurance, authenticatedAt, id)
	if err != nil {
		return err
	}
	return requireAffected(result, authx.ErrSessionNotFound)
}

func (s *SQLStore) RevokeSession(ctx context.Context, id string, at time.Time, reason string) error {
	if s.q == s.db {
		return s.WithinTx(ctx, func(store authx.Store) error {
			return store.RevokeSession(ctx, id, at, reason)
		})
	}
	var row sessionRow
	if err := s.q.GetContext(ctx, &row, s.bind(`SELECT `+sessionColumns+` FROM auth_sessions WHERE id=?`), id); err != nil {
		return translateNotFound(err, authx.ErrSessionNotFound)
	}
	result, err := s.q.ExecContext(ctx, s.bind(`UPDATE auth_sessions SET revoked_at=?,revoke_reason=? WHERE id=? AND revoked_at IS NULL`), at, reason, id)
	if err != nil {
		return err
	}
	if _, err := result.RowsAffected(); err != nil {
		return err
	}
	return s.persistSessionRevocation(ctx, row.model(), at)
}
func (s *SQLStore) RevokeUserSessions(ctx context.Context, userID string, at time.Time, reason string) error {
	if s.q == s.db {
		return s.WithinTx(ctx, func(store authx.Store) error {
			return store.RevokeUserSessions(ctx, userID, at, reason)
		})
	}
	var rows []sessionRow
	if err := s.q.SelectContext(ctx, &rows, s.bind(`SELECT `+sessionColumns+` FROM auth_sessions WHERE user_id=?`), userID); err != nil {
		return err
	}
	if _, err := s.q.ExecContext(ctx, s.bind(`UPDATE auth_sessions SET revoked_at=?,revoke_reason=? WHERE user_id=? AND revoked_at IS NULL`), at, reason, userID); err != nil {
		return err
	}
	for _, row := range rows {
		if err := s.persistSessionRevocation(ctx, row.model(), at); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLStore) persistSessionRevocation(ctx context.Context, session authx.Session, at time.Time) error {
	if session.ID == "" {
		return nil
	}
	expiresAt := session.AbsoluteExpiresAt
	if expiresAt.IsZero() || !expiresAt.After(at) {
		expiresAt = at.Add(24 * time.Hour)
	}
	if err := s.PutRevocation(ctx, authx.Revocation{Kind: "session", Value: session.ID, ExpiresAt: expiresAt, CreatedAt: at}); err != nil {
		return err
	}
	_, err := s.PublishInvalidation(ctx, authx.Invalidation{Kind: "revocation", Key: "session:" + session.ID, CreatedAt: at})
	return err
}
func (s *SQLStore) ListSessions(ctx context.Context, userID string) ([]authx.Session, error) {
	var rows []sessionRow
	if err := s.q.SelectContext(ctx, &rows, s.bind(`SELECT `+sessionColumns+` FROM auth_sessions WHERE user_id=? ORDER BY created_at DESC`), userID); err != nil {
		return nil, err
	}
	out := make([]authx.Session, len(rows))
	for i := range rows {
		out[i] = rows[i].model()
	}
	return out, nil
}

const apiKeyColumns = `id,lookup_prefix,hash,pepper_version,owner_id,tenant_id,name,environment,scopes_json,permissions_json,allowed_cidrs_json,allowed_origins_json,created_at,last_used_at,not_before,expires_at,revoked_at,rotation_group`

func (s *SQLStore) CreateAPIKey(ctx context.Context, v authx.APIKey) error {
	scopes, e := json.Marshal(v.Scopes)
	if e != nil {
		return e
	}
	perms, e := json.Marshal(v.Permissions)
	if e != nil {
		return e
	}
	cidrs, e := json.Marshal(v.AllowedCIDRs)
	if e != nil {
		return e
	}
	origins, e := json.Marshal(v.AllowedOrigins)
	if e != nil {
		return e
	}
	_, e = s.q.ExecContext(ctx, s.bind(`INSERT INTO auth_api_keys (`+apiKeyColumns+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`), v.ID, v.LookupPrefix, v.Hash, v.PepperVersion, v.OwnerID, v.TenantID, v.Name, v.Environment, string(scopes), string(perms), string(cidrs), string(origins), v.CreatedAt, nullTime(v.LastUsedAt), nullTime(v.NotBefore), nullTime(v.ExpiresAt), nullTime(v.RevokedAt), v.RotationGroup)
	return normalizeConflict(e)
}
func (s *SQLStore) GetAPIKeyByPrefix(ctx context.Context, prefix string) (authx.APIKey, error) {
	var r apiKeyRow
	err := s.q.GetContext(ctx, &r, s.bind(`SELECT `+apiKeyColumns+` FROM auth_api_keys WHERE lookup_prefix=?`), prefix)
	if err != nil {
		return authx.APIKey{}, translateNotFound(err, authx.ErrCredentialNotFound)
	}
	return r.model()
}
func (s *SQLStore) MarkAPIKeyUsed(ctx context.Context, id string, at time.Time) error {
	result, err := s.q.ExecContext(ctx, s.bind(`UPDATE auth_api_keys SET last_used_at=? WHERE id=?`), at, id)
	if err != nil {
		return err
	}
	return requireAffected(result, authx.ErrCredentialNotFound)
}
func (s *SQLStore) RevokeAPIKey(ctx context.Context, id string, at time.Time) error {
	result, err := s.q.ExecContext(ctx, s.bind(`UPDATE auth_api_keys SET revoked_at=? WHERE id=? AND revoked_at IS NULL`), at, id)
	if err != nil {
		return err
	}
	return requireAffected(result, authx.ErrCredentialNotFound)
}

func (s *SQLStore) ListAPIKeys(ctx context.Context, ownerID, tenantID string) ([]authx.APIKey, error) {
	query := `SELECT ` + apiKeyColumns + ` FROM auth_api_keys WHERE owner_id=?`
	args := []any{ownerID}
	if tenantID != "" {
		query += ` AND tenant_id=?`
		args = append(args, tenantID)
	}
	query += ` ORDER BY created_at DESC`
	var rows []apiKeyRow
	if err := s.q.SelectContext(ctx, &rows, s.bind(query), args...); err != nil {
		return nil, err
	}
	out := make([]authx.APIKey, 0, len(rows))
	for _, row := range rows {
		key, err := row.model()
		if err != nil {
			return nil, err
		}
		key.Hash = ""
		out = append(out, key)
	}
	return out, nil
}

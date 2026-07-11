package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/oarkflow/authx/authx"
)

const userColumns = `id,email,email_canonical,email_verified,display_name,status,credential_version,created_at,updated_at,deleted_at`

func (s *SQLStore) CreateUser(ctx context.Context, u authx.User) error {
	_, err := s.q.ExecContext(ctx, s.bind(`INSERT INTO auth_users (`+userColumns+`) VALUES (?,?,?,?,?,?,?,?,?,?)`), u.ID, u.Email, u.EmailCanonical, u.EmailVerified, u.DisplayName, string(u.Status), u.CredentialVersion, u.CreatedAt, u.UpdatedAt, nullTime(u.DeletedAt))
	return normalizeConflict(err)
}
func (s *SQLStore) GetUser(ctx context.Context, id string) (authx.User, error) {
	var r userRow
	err := s.q.GetContext(ctx, &r, s.bind(`SELECT `+userColumns+` FROM auth_users WHERE id=?`), id)
	if err != nil {
		return authx.User{}, translateNotFound(err, authx.ErrUserNotFound)
	}
	return r.model(), nil
}
func (s *SQLStore) GetUserByEmail(ctx context.Context, email string) (authx.User, error) {
	var r userRow
	err := s.q.GetContext(ctx, &r, s.bind(`SELECT `+userColumns+` FROM auth_users WHERE email_canonical=?`), email)
	if err != nil {
		return authx.User{}, translateNotFound(err, authx.ErrUserNotFound)
	}
	return r.model(), nil
}
func (s *SQLStore) UpdateUser(ctx context.Context, u authx.User) error {
	result, err := s.q.ExecContext(ctx, s.bind(`UPDATE auth_users SET email=?,email_canonical=?,email_verified=?,display_name=?,status=?,credential_version=?,updated_at=?,deleted_at=? WHERE id=?`), u.Email, u.EmailCanonical, u.EmailVerified, u.DisplayName, string(u.Status), u.CredentialVersion, u.UpdatedAt, nullTime(u.DeletedAt), u.ID)
	if err != nil {
		return normalizeConflict(err)
	}
	return requireAffected(result, authx.ErrUserNotFound)
}

const membershipColumns = `user_id,tenant_id,status,roles_json,scopes_json,permissions_json,entitlement_version,tenant_policy_version,created_at,updated_at`

func (s *SQLStore) GetMembership(ctx context.Context, userID, tenantID string) (authx.Membership, error) {
	var r membershipRow
	err := s.q.GetContext(ctx, &r, s.bind(`SELECT `+membershipColumns+` FROM auth_memberships WHERE user_id=? AND tenant_id=?`), userID, tenantID)
	if err != nil {
		return authx.Membership{}, translateNotFound(err, authx.ErrCredentialNotFound)
	}
	return r.model()
}
func (s *SQLStore) UpsertMembership(ctx context.Context, m authx.Membership) error {
	roles, err := json.Marshal(m.Roles)
	if err != nil {
		return err
	}
	scopes, err := json.Marshal(m.Scopes)
	if err != nil {
		return err
	}
	permissions, err := json.Marshal(m.Permissions)
	if err != nil {
		return err
	}
	query := `INSERT INTO auth_memberships (` + membershipColumns + `) VALUES (?,?,?,?,?,?,?,?,?,?)`
	switch s.driver {
	case "mysql":
		query += ` ON DUPLICATE KEY UPDATE status=VALUES(status),roles_json=VALUES(roles_json),scopes_json=VALUES(scopes_json),permissions_json=VALUES(permissions_json),entitlement_version=VALUES(entitlement_version),tenant_policy_version=VALUES(tenant_policy_version),updated_at=VALUES(updated_at)`
	default:
		query += ` ON CONFLICT(user_id,tenant_id) DO UPDATE SET status=excluded.status,roles_json=excluded.roles_json,scopes_json=excluded.scopes_json,permissions_json=excluded.permissions_json,entitlement_version=excluded.entitlement_version,tenant_policy_version=excluded.tenant_policy_version,updated_at=excluded.updated_at`
	}
	_, err = s.q.ExecContext(ctx, s.bind(query), m.UserID, m.TenantID, string(m.Status), string(roles), string(scopes), string(permissions), m.EntitlementVersion, m.TenantPolicyVersion, m.CreatedAt, m.UpdatedAt)
	return err
}

func (s *SQLStore) PutPassword(ctx context.Context, p authx.PasswordCredential) error {
	query := `INSERT INTO auth_password_credentials (user_id,encoded_hash,pepper_version,changed_at,created_at) VALUES (?,?,?,?,?)`
	if s.driver == "mysql" {
		query += ` ON DUPLICATE KEY UPDATE encoded_hash=VALUES(encoded_hash),pepper_version=VALUES(pepper_version),changed_at=VALUES(changed_at)`
	} else {
		query += ` ON CONFLICT(user_id) DO UPDATE SET encoded_hash=excluded.encoded_hash,pepper_version=excluded.pepper_version,changed_at=excluded.changed_at`
	}
	_, err := s.q.ExecContext(ctx, s.bind(query), p.UserID, p.EncodedHash, p.PepperVersion, p.ChangedAt, p.CreatedAt)
	return err
}
func (s *SQLStore) GetPassword(ctx context.Context, userID string) (authx.PasswordCredential, error) {
	var r struct {
		UserID        string       `db:"user_id"`
		EncodedHash   string       `db:"encoded_hash"`
		PepperVersion string       `db:"pepper_version"`
		ChangedAt     sql.NullTime `db:"changed_at"`
		CreatedAt     sql.NullTime `db:"created_at"`
	}
	err := s.q.GetContext(ctx, &r, s.bind(`SELECT user_id,encoded_hash,pepper_version,changed_at,created_at FROM auth_password_credentials WHERE user_id=?`), userID)
	if err != nil {
		return authx.PasswordCredential{}, translateNotFound(err, authx.ErrCredentialNotFound)
	}
	v := authx.PasswordCredential{UserID: r.UserID, EncodedHash: r.EncodedHash, PepperVersion: r.PepperVersion}
	if r.ChangedAt.Valid {
		v.ChangedAt = r.ChangedAt.Time
	}
	if r.CreatedAt.Valid {
		v.CreatedAt = r.CreatedAt.Time
	}
	return v, nil
}

const externalColumns = `id,user_id,provider_id,issuer,provider_subject,email,email_verified,display_name,claims_json,authenticated_at,methods,assurance,phishing_resistant,created_at,updated_at`

func (s *SQLStore) LinkExternalIdentity(ctx context.Context, e authx.ExternalIdentity) error {
	existing, err := s.GetExternalIdentity(ctx, e.ProviderID, e.Issuer, e.ProviderSubject)
	if err == nil {
		if existing.UserID != e.UserID {
			return authx.ErrConflict
		}
		_, err = s.q.ExecContext(ctx, s.bind(`UPDATE auth_external_identities SET email=?,email_verified=?,display_name=?,claims_json=?,authenticated_at=?,methods=?,assurance=?,phishing_resistant=?,updated_at=? WHERE provider_id=? AND issuer=? AND provider_subject=?`), e.Email, e.EmailVerified, e.DisplayName, e.ClaimsJSON, nullTime(e.AuthenticatedAt), uint32(e.Methods), uint8(e.Assurance), e.PhishingResistant, e.UpdatedAt, e.ProviderID, e.Issuer, e.ProviderSubject)
		return err
	}
	if !errors.Is(err, authx.ErrCredentialNotFound) {
		return err
	}
	_, err = s.q.ExecContext(ctx, s.bind(`INSERT INTO auth_external_identities (`+externalColumns+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`), e.ID, e.UserID, e.ProviderID, e.Issuer, e.ProviderSubject, e.Email, e.EmailVerified, e.DisplayName, e.ClaimsJSON, nullTime(e.AuthenticatedAt), uint32(e.Methods), uint8(e.Assurance), e.PhishingResistant, e.CreatedAt, e.UpdatedAt)
	return normalizeConflict(err)
}
func (s *SQLStore) GetExternalIdentity(ctx context.Context, provider, issuer, subject string) (authx.ExternalIdentity, error) {
	var r externalRow
	err := s.q.GetContext(ctx, &r, s.bind(`SELECT `+externalColumns+` FROM auth_external_identities WHERE provider_id=? AND issuer=? AND provider_subject=?`), provider, issuer, subject)
	if err != nil {
		return authx.ExternalIdentity{}, translateNotFound(err, authx.ErrCredentialNotFound)
	}
	return r.model(), nil
}
func (s *SQLStore) ListExternalIdentities(ctx context.Context, userID string) ([]authx.ExternalIdentity, error) {
	var rows []externalRow
	if err := s.q.SelectContext(ctx, &rows, s.bind(`SELECT `+externalColumns+` FROM auth_external_identities WHERE user_id=? ORDER BY created_at`), userID); err != nil {
		return nil, err
	}
	out := make([]authx.ExternalIdentity, len(rows))
	for i := range rows {
		out[i] = rows[i].model()
	}
	return out, nil
}

func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC()
}
func requireAffected(result sql.Result, notFound error) error {
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return notFound
	}
	return nil
}
func normalizeConflict(err error) error {
	if err == nil {
		return nil
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "unique") || strings.Contains(msg, "duplicate") || strings.Contains(msg, "constraint") {
		return authx.ErrConflict
	}
	return err
}

var _ = errors.Is

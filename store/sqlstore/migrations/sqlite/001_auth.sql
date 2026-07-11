CREATE TABLE IF NOT EXISTS auth_users (
 id TEXT PRIMARY KEY, email TEXT NOT NULL, email_canonical TEXT NOT NULL UNIQUE,
 email_verified INTEGER NOT NULL DEFAULT 0, display_name TEXT NOT NULL DEFAULT '', status TEXT NOT NULL,
 credential_version INTEGER NOT NULL DEFAULT 1, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, deleted_at DATETIME
);
CREATE TABLE IF NOT EXISTS auth_memberships (
 user_id TEXT NOT NULL, tenant_id TEXT NOT NULL, status TEXT NOT NULL,
 roles_json TEXT NOT NULL, scopes_json TEXT NOT NULL, permissions_json TEXT NOT NULL,
 entitlement_version INTEGER NOT NULL DEFAULT 1, tenant_policy_version INTEGER NOT NULL DEFAULT 1,
 created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, PRIMARY KEY(user_id, tenant_id),
 FOREIGN KEY(user_id) REFERENCES auth_users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS auth_password_credentials (
 user_id TEXT PRIMARY KEY, encoded_hash TEXT NOT NULL, pepper_version TEXT NOT NULL,
 changed_at DATETIME NOT NULL, created_at DATETIME NOT NULL,
 FOREIGN KEY(user_id) REFERENCES auth_users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS auth_external_identities (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL, provider_id TEXT NOT NULL, issuer TEXT NOT NULL, provider_subject TEXT NOT NULL,
 email TEXT NOT NULL DEFAULT '', email_verified INTEGER NOT NULL DEFAULT 0, display_name TEXT NOT NULL DEFAULT '', claims_json BLOB,
 authenticated_at DATETIME, methods INTEGER NOT NULL DEFAULT 0, assurance INTEGER NOT NULL DEFAULT 0,
 phishing_resistant INTEGER NOT NULL DEFAULT 0, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL,
 UNIQUE(provider_id, issuer, provider_subject), FOREIGN KEY(user_id) REFERENCES auth_users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_auth_external_user ON auth_external_identities(user_id);
CREATE TABLE IF NOT EXISTS auth_sessions (
 id TEXT PRIMARY KEY, secret_hash BLOB NOT NULL UNIQUE, user_id TEXT NOT NULL, tenant_id TEXT NOT NULL,
 auth_method INTEGER NOT NULL, assurance INTEGER NOT NULL, authenticated_at DATETIME NOT NULL,
 credential_version INTEGER NOT NULL, entitlement_version INTEGER NOT NULL, policy_version INTEGER NOT NULL,
 device_id TEXT NOT NULL DEFAULT '', device_hash BLOB, user_agent_hash BLOB, ip_prefix TEXT NOT NULL DEFAULT '', csrf_hash BLOB NOT NULL,
 created_at DATETIME NOT NULL, last_seen_at DATETIME NOT NULL, idle_expires_at DATETIME NOT NULL, absolute_expires_at DATETIME NOT NULL,
 revoked_at DATETIME, revoke_reason TEXT NOT NULL DEFAULT '', FOREIGN KEY(user_id) REFERENCES auth_users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_expiry ON auth_sessions(idle_expires_at, absolute_expires_at);
CREATE TABLE IF NOT EXISTS auth_api_keys (
 id TEXT PRIMARY KEY, lookup_prefix TEXT NOT NULL UNIQUE, hash TEXT NOT NULL, pepper_version TEXT NOT NULL,
 owner_id TEXT NOT NULL DEFAULT '', tenant_id TEXT NOT NULL, name TEXT NOT NULL DEFAULT '', environment TEXT NOT NULL,
 scopes_json TEXT NOT NULL, permissions_json TEXT NOT NULL, allowed_cidrs_json TEXT NOT NULL, allowed_origins_json TEXT NOT NULL,
 created_at DATETIME NOT NULL, last_used_at DATETIME, not_before DATETIME, expires_at DATETIME, revoked_at DATETIME,
 rotation_group TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_auth_api_keys_tenant ON auth_api_keys(tenant_id, owner_id);
CREATE TABLE IF NOT EXISTS auth_challenges (
 id TEXT PRIMARY KEY, type TEXT NOT NULL, provider_id TEXT NOT NULL, user_id TEXT NOT NULL DEFAULT '', tenant_id TEXT NOT NULL,
 lookup_hash BLOB, secret_hash BLOB, payload BLOB, attempts INTEGER NOT NULL DEFAULT 0, max_attempts INTEGER NOT NULL,
 created_at DATETIME NOT NULL, expires_at DATETIME NOT NULL, consumed_at DATETIME
);
CREATE INDEX IF NOT EXISTS idx_auth_challenges_expiry ON auth_challenges(expires_at);
CREATE TABLE IF NOT EXISTS auth_refresh_grants (
 jti TEXT PRIMARY KEY, session_id TEXT NOT NULL, family_id TEXT NOT NULL, user_id TEXT NOT NULL,
 expires_at DATETIME NOT NULL, used_at DATETIME, revoked_at DATETIME
);
CREATE INDEX IF NOT EXISTS idx_auth_refresh_family ON auth_refresh_grants(family_id);
CREATE TABLE IF NOT EXISTS auth_revocations (
 kind TEXT NOT NULL, value TEXT NOT NULL, expires_at DATETIME NOT NULL, created_at DATETIME NOT NULL, PRIMARY KEY(kind, value)
);
CREATE INDEX IF NOT EXISTS idx_auth_revocations_expiry ON auth_revocations(expires_at);
CREATE TABLE IF NOT EXISTS auth_passkeys (
 credential_id BLOB PRIMARY KEY, user_id TEXT NOT NULL, relying_party_id TEXT NOT NULL, public_key_cose BLOB NOT NULL,
 algorithm INTEGER NOT NULL, sign_count INTEGER NOT NULL, transports_json TEXT NOT NULL, backup_eligible INTEGER NOT NULL,
 backup_state INTEGER NOT NULL, attestation_type TEXT NOT NULL, aaguid BLOB, name TEXT NOT NULL DEFAULT '',
 created_at DATETIME NOT NULL, last_used_at DATETIME, revoked_at DATETIME,
 FOREIGN KEY(user_id) REFERENCES auth_users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_auth_passkeys_user ON auth_passkeys(user_id);
CREATE TABLE IF NOT EXISTS auth_totp_factors (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL UNIQUE, encrypted_key BLOB NOT NULL, key_version TEXT NOT NULL,
 digits INTEGER NOT NULL, period_seconds INTEGER NOT NULL, algorithm TEXT NOT NULL, last_counter INTEGER NOT NULL,
 created_at DATETIME NOT NULL, verified_at DATETIME, revoked_at DATETIME,
 FOREIGN KEY(user_id) REFERENCES auth_users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS auth_recovery_codes (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL, hash BLOB NOT NULL, created_at DATETIME NOT NULL, used_at DATETIME,
 FOREIGN KEY(user_id) REFERENCES auth_users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_auth_recovery_user ON auth_recovery_codes(user_id, used_at);
CREATE TABLE IF NOT EXISTS auth_audit_chain (id INTEGER PRIMARY KEY CHECK(id=1), sequence INTEGER NOT NULL, event_hash BLOB);
INSERT OR IGNORE INTO auth_audit_chain(id, sequence, event_hash) VALUES(1,0,NULL);
CREATE TABLE IF NOT EXISTS auth_audit_events (
 sequence INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE, at DATETIME NOT NULL, tenant_id TEXT, actor_id TEXT, subject_id TEXT,
 session_id TEXT, request_id TEXT, type TEXT NOT NULL, action TEXT, resource TEXT, decision TEXT, reason TEXT,
 ip TEXT, user_agent TEXT, policy TEXT, details_json BLOB, previous_hash BLOB, event_hash BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_audit_tenant_time ON auth_audit_events(tenant_id, at DESC);
CREATE TABLE IF NOT EXISTS auth_invalidations (
 sequence INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, key TEXT NOT NULL, created_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_invalidations_time ON auth_invalidations(created_at);

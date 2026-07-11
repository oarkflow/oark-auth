CREATE TABLE IF NOT EXISTS auth_users (
 id TEXT PRIMARY KEY, email TEXT NOT NULL, email_canonical TEXT NOT NULL UNIQUE,
 email_verified BOOLEAN NOT NULL DEFAULT FALSE, display_name TEXT NOT NULL DEFAULT '', status TEXT NOT NULL,
 credential_version BIGINT NOT NULL DEFAULT 1, created_at TIMESTAMPTZ NOT NULL, updated_at TIMESTAMPTZ NOT NULL, deleted_at TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS auth_memberships (
 user_id TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE, tenant_id TEXT NOT NULL, status TEXT NOT NULL,
 roles_json JSONB NOT NULL DEFAULT '[]', scopes_json JSONB NOT NULL DEFAULT '[]', permissions_json JSONB NOT NULL DEFAULT '[]',
 entitlement_version BIGINT NOT NULL DEFAULT 1, tenant_policy_version BIGINT NOT NULL DEFAULT 1,
 created_at TIMESTAMPTZ NOT NULL, updated_at TIMESTAMPTZ NOT NULL, PRIMARY KEY(user_id, tenant_id)
);
CREATE TABLE IF NOT EXISTS auth_password_credentials (
 user_id TEXT PRIMARY KEY REFERENCES auth_users(id) ON DELETE CASCADE, encoded_hash TEXT NOT NULL, pepper_version TEXT NOT NULL,
 changed_at TIMESTAMPTZ NOT NULL, created_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_external_identities (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE, provider_id TEXT NOT NULL,
 issuer TEXT NOT NULL, provider_subject TEXT NOT NULL, email TEXT NOT NULL DEFAULT '', email_verified BOOLEAN NOT NULL DEFAULT FALSE,
 display_name TEXT NOT NULL DEFAULT '', claims_json BYTEA, authenticated_at TIMESTAMPTZ, methods BIGINT NOT NULL DEFAULT 0,
 assurance SMALLINT NOT NULL DEFAULT 0, phishing_resistant BOOLEAN NOT NULL DEFAULT FALSE,
 created_at TIMESTAMPTZ NOT NULL, updated_at TIMESTAMPTZ NOT NULL, UNIQUE(provider_id, issuer, provider_subject)
);
CREATE INDEX IF NOT EXISTS idx_auth_external_user ON auth_external_identities(user_id);
CREATE TABLE IF NOT EXISTS auth_sessions (
 id TEXT PRIMARY KEY, secret_hash BYTEA NOT NULL UNIQUE, user_id TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
 tenant_id TEXT NOT NULL, auth_method BIGINT NOT NULL, assurance SMALLINT NOT NULL, authenticated_at TIMESTAMPTZ NOT NULL,
 credential_version BIGINT NOT NULL, entitlement_version BIGINT NOT NULL, policy_version BIGINT NOT NULL,
 device_id TEXT NOT NULL DEFAULT '', device_hash BYTEA, user_agent_hash BYTEA, ip_prefix TEXT NOT NULL DEFAULT '', csrf_hash BYTEA NOT NULL,
 created_at TIMESTAMPTZ NOT NULL, last_seen_at TIMESTAMPTZ NOT NULL, idle_expires_at TIMESTAMPTZ NOT NULL,
 absolute_expires_at TIMESTAMPTZ NOT NULL, revoked_at TIMESTAMPTZ, revoke_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_expiry ON auth_sessions(idle_expires_at, absolute_expires_at);
CREATE TABLE IF NOT EXISTS auth_api_keys (
 id TEXT PRIMARY KEY, lookup_prefix TEXT NOT NULL UNIQUE, hash TEXT NOT NULL, pepper_version TEXT NOT NULL,
 owner_id TEXT NOT NULL DEFAULT '', tenant_id TEXT NOT NULL, name TEXT NOT NULL DEFAULT '', environment TEXT NOT NULL,
 scopes_json JSONB NOT NULL DEFAULT '[]', permissions_json JSONB NOT NULL DEFAULT '[]', allowed_cidrs_json JSONB NOT NULL DEFAULT '[]',
 allowed_origins_json JSONB NOT NULL DEFAULT '[]', created_at TIMESTAMPTZ NOT NULL, last_used_at TIMESTAMPTZ,
 not_before TIMESTAMPTZ, expires_at TIMESTAMPTZ, revoked_at TIMESTAMPTZ, rotation_group TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_auth_api_keys_tenant ON auth_api_keys(tenant_id, owner_id);
CREATE TABLE IF NOT EXISTS auth_challenges (
 id TEXT PRIMARY KEY, type TEXT NOT NULL, provider_id TEXT NOT NULL, user_id TEXT NOT NULL DEFAULT '', tenant_id TEXT NOT NULL,
 lookup_hash BYTEA, secret_hash BYTEA, payload BYTEA, attempts INTEGER NOT NULL DEFAULT 0, max_attempts INTEGER NOT NULL,
 created_at TIMESTAMPTZ NOT NULL, expires_at TIMESTAMPTZ NOT NULL, consumed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_auth_challenges_expiry ON auth_challenges(expires_at);
CREATE TABLE IF NOT EXISTS auth_refresh_grants (
 jti TEXT PRIMARY KEY, session_id TEXT NOT NULL, family_id TEXT NOT NULL, user_id TEXT NOT NULL,
 expires_at TIMESTAMPTZ NOT NULL, used_at TIMESTAMPTZ, revoked_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_auth_refresh_family ON auth_refresh_grants(family_id);
CREATE TABLE IF NOT EXISTS auth_revocations (
 kind TEXT NOT NULL, value TEXT NOT NULL, expires_at TIMESTAMPTZ NOT NULL, created_at TIMESTAMPTZ NOT NULL, PRIMARY KEY(kind, value)
);
CREATE INDEX IF NOT EXISTS idx_auth_revocations_expiry ON auth_revocations(expires_at);
CREATE TABLE IF NOT EXISTS auth_passkeys (
 credential_id BYTEA PRIMARY KEY, user_id TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
 relying_party_id TEXT NOT NULL, public_key_cose BYTEA NOT NULL, algorithm INTEGER NOT NULL, sign_count BIGINT NOT NULL,
 transports_json JSONB NOT NULL DEFAULT '[]', backup_eligible BOOLEAN NOT NULL, backup_state BOOLEAN NOT NULL,
 attestation_type TEXT NOT NULL, aaguid BYTEA, name TEXT NOT NULL DEFAULT '', created_at TIMESTAMPTZ NOT NULL,
 last_used_at TIMESTAMPTZ, revoked_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_auth_passkeys_user ON auth_passkeys(user_id);
CREATE TABLE IF NOT EXISTS auth_totp_factors (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL UNIQUE REFERENCES auth_users(id) ON DELETE CASCADE,
 encrypted_key BYTEA NOT NULL, key_version TEXT NOT NULL, digits INTEGER NOT NULL, period_seconds INTEGER NOT NULL,
 algorithm TEXT NOT NULL, last_counter BIGINT NOT NULL, created_at TIMESTAMPTZ NOT NULL,
 verified_at TIMESTAMPTZ, revoked_at TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS auth_recovery_codes (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
 hash BYTEA NOT NULL, created_at TIMESTAMPTZ NOT NULL, used_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_auth_recovery_user ON auth_recovery_codes(user_id, used_at);
CREATE TABLE IF NOT EXISTS auth_audit_chain (id SMALLINT PRIMARY KEY CHECK(id=1), sequence BIGINT NOT NULL, event_hash BYTEA);
INSERT INTO auth_audit_chain(id, sequence, event_hash) VALUES(1,0,NULL) ON CONFLICT(id) DO NOTHING;
CREATE TABLE IF NOT EXISTS auth_audit_events (
 sequence BIGINT PRIMARY KEY, id TEXT NOT NULL UNIQUE, at TIMESTAMPTZ NOT NULL, tenant_id TEXT, actor_id TEXT, subject_id TEXT,
 session_id TEXT, request_id TEXT, type TEXT NOT NULL, action TEXT, resource TEXT, decision TEXT, reason TEXT,
 ip TEXT, user_agent TEXT, policy TEXT, details_json BYTEA, previous_hash BYTEA, event_hash BYTEA NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_audit_tenant_time ON auth_audit_events(tenant_id, at DESC);
CREATE TABLE IF NOT EXISTS auth_invalidations (
 sequence BIGSERIAL PRIMARY KEY, kind TEXT NOT NULL, key TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_invalidations_time ON auth_invalidations(created_at);

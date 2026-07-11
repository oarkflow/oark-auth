CREATE TABLE IF NOT EXISTS auth_users (
 id VARCHAR(128) PRIMARY KEY, email VARCHAR(320) NOT NULL, email_canonical VARCHAR(320) NOT NULL UNIQUE,
 email_verified BOOLEAN NOT NULL DEFAULT FALSE, display_name VARCHAR(512) NOT NULL DEFAULT '', status VARCHAR(32) NOT NULL,
 credential_version BIGINT UNSIGNED NOT NULL DEFAULT 1, created_at DATETIME(6) NOT NULL, updated_at DATETIME(6) NOT NULL, deleted_at DATETIME(6) NULL
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS auth_memberships (
 user_id VARCHAR(128) NOT NULL, tenant_id VARCHAR(128) NOT NULL, status VARCHAR(32) NOT NULL,
 roles_json JSON NOT NULL, scopes_json JSON NOT NULL, permissions_json JSON NOT NULL,
 entitlement_version BIGINT UNSIGNED NOT NULL DEFAULT 1, tenant_policy_version BIGINT UNSIGNED NOT NULL DEFAULT 1,
 created_at DATETIME(6) NOT NULL, updated_at DATETIME(6) NOT NULL, PRIMARY KEY(user_id, tenant_id),
 CONSTRAINT fk_auth_membership_user FOREIGN KEY(user_id) REFERENCES auth_users(id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS auth_password_credentials (
 user_id VARCHAR(128) PRIMARY KEY, encoded_hash TEXT NOT NULL, pepper_version VARCHAR(128) NOT NULL,
 changed_at DATETIME(6) NOT NULL, created_at DATETIME(6) NOT NULL,
 CONSTRAINT fk_auth_password_user FOREIGN KEY(user_id) REFERENCES auth_users(id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS auth_external_identities (
 id VARCHAR(128) PRIMARY KEY, user_id VARCHAR(128) NOT NULL, provider_id VARCHAR(128) NOT NULL,
 issuer VARCHAR(512) NOT NULL, provider_subject VARCHAR(512) NOT NULL, email VARCHAR(320) NOT NULL DEFAULT '',
 email_verified BOOLEAN NOT NULL DEFAULT FALSE, display_name VARCHAR(512) NOT NULL DEFAULT '', claims_json LONGBLOB,
 authenticated_at DATETIME(6) NULL, methods BIGINT UNSIGNED NOT NULL DEFAULT 0, assurance TINYINT UNSIGNED NOT NULL DEFAULT 0,
 phishing_resistant BOOLEAN NOT NULL DEFAULT FALSE, created_at DATETIME(6) NOT NULL, updated_at DATETIME(6) NOT NULL,
 UNIQUE KEY uq_auth_external(provider_id, issuer(191), provider_subject(191)), KEY idx_auth_external_user(user_id),
 CONSTRAINT fk_auth_external_user FOREIGN KEY(user_id) REFERENCES auth_users(id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS auth_sessions (
 id VARCHAR(128) PRIMARY KEY, secret_hash VARBINARY(64) NOT NULL UNIQUE, user_id VARCHAR(128) NOT NULL,
 tenant_id VARCHAR(128) NOT NULL, auth_method BIGINT UNSIGNED NOT NULL, assurance TINYINT UNSIGNED NOT NULL,
 authenticated_at DATETIME(6) NOT NULL, credential_version BIGINT UNSIGNED NOT NULL,
 entitlement_version BIGINT UNSIGNED NOT NULL, policy_version BIGINT UNSIGNED NOT NULL,
 device_id VARCHAR(256) NOT NULL DEFAULT '', device_hash VARBINARY(64), user_agent_hash VARBINARY(64),
 ip_prefix VARCHAR(128) NOT NULL DEFAULT '', csrf_hash VARBINARY(64) NOT NULL, created_at DATETIME(6) NOT NULL,
 last_seen_at DATETIME(6) NOT NULL, idle_expires_at DATETIME(6) NOT NULL, absolute_expires_at DATETIME(6) NOT NULL,
 revoked_at DATETIME(6) NULL, revoke_reason VARCHAR(512) NOT NULL DEFAULT '',
 KEY idx_auth_sessions_user(user_id, created_at), KEY idx_auth_sessions_expiry(idle_expires_at, absolute_expires_at),
 CONSTRAINT fk_auth_session_user FOREIGN KEY(user_id) REFERENCES auth_users(id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS auth_api_keys (
 id VARCHAR(128) PRIMARY KEY, lookup_prefix VARCHAR(255) NOT NULL UNIQUE, hash VARCHAR(255) NOT NULL,
 pepper_version VARCHAR(128) NOT NULL, owner_id VARCHAR(128) NOT NULL DEFAULT '', tenant_id VARCHAR(128) NOT NULL,
 name VARCHAR(255) NOT NULL DEFAULT '', environment VARCHAR(32) NOT NULL, scopes_json JSON NOT NULL,
 permissions_json JSON NOT NULL, allowed_cidrs_json JSON NOT NULL, allowed_origins_json JSON NOT NULL,
 created_at DATETIME(6) NOT NULL, last_used_at DATETIME(6) NULL, not_before DATETIME(6) NULL,
 expires_at DATETIME(6) NULL, revoked_at DATETIME(6) NULL, rotation_group VARCHAR(128) NOT NULL DEFAULT '',
 KEY idx_auth_api_keys_tenant(tenant_id, owner_id)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS auth_challenges (
 id VARCHAR(128) PRIMARY KEY, type VARCHAR(64) NOT NULL, provider_id VARCHAR(128) NOT NULL,
 user_id VARCHAR(128) NOT NULL DEFAULT '', tenant_id VARCHAR(128) NOT NULL, lookup_hash VARBINARY(64),
 secret_hash VARBINARY(64), payload LONGBLOB, attempts INT NOT NULL DEFAULT 0, max_attempts INT NOT NULL,
 created_at DATETIME(6) NOT NULL, expires_at DATETIME(6) NOT NULL, consumed_at DATETIME(6) NULL,
 KEY idx_auth_challenges_expiry(expires_at)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS auth_refresh_grants (
 jti VARCHAR(128) PRIMARY KEY, session_id VARCHAR(128) NOT NULL, family_id VARCHAR(128) NOT NULL,
 user_id VARCHAR(128) NOT NULL, expires_at DATETIME(6) NOT NULL, used_at DATETIME(6) NULL,
 revoked_at DATETIME(6) NULL, KEY idx_auth_refresh_family(family_id)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS auth_revocations (
 kind VARCHAR(32) NOT NULL, value VARCHAR(191) NOT NULL, expires_at DATETIME(6) NOT NULL,
 created_at DATETIME(6) NOT NULL, PRIMARY KEY(kind, value), KEY idx_auth_revocations_expiry(expires_at)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS auth_passkeys (
 credential_id VARBINARY(1024) PRIMARY KEY, user_id VARCHAR(128) NOT NULL, relying_party_id VARCHAR(255) NOT NULL,
 public_key_cose BLOB NOT NULL, algorithm INT NOT NULL, sign_count BIGINT UNSIGNED NOT NULL, transports_json JSON NOT NULL,
 backup_eligible BOOLEAN NOT NULL, backup_state BOOLEAN NOT NULL, attestation_type VARCHAR(64) NOT NULL,
 aaguid VARBINARY(16), name VARCHAR(255) NOT NULL DEFAULT '', created_at DATETIME(6) NOT NULL,
 last_used_at DATETIME(6) NULL, revoked_at DATETIME(6) NULL, KEY idx_auth_passkeys_user(user_id),
 CONSTRAINT fk_auth_passkey_user FOREIGN KEY(user_id) REFERENCES auth_users(id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS auth_totp_factors (
 id VARCHAR(128) PRIMARY KEY, user_id VARCHAR(128) NOT NULL UNIQUE, encrypted_key BLOB NOT NULL,
 key_version VARCHAR(128) NOT NULL, digits INT NOT NULL, period_seconds INT NOT NULL, algorithm VARCHAR(32) NOT NULL,
 last_counter BIGINT NOT NULL, created_at DATETIME(6) NOT NULL, verified_at DATETIME(6) NULL,
 revoked_at DATETIME(6) NULL, CONSTRAINT fk_auth_totp_user FOREIGN KEY(user_id) REFERENCES auth_users(id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS auth_recovery_codes (
 id VARCHAR(128) PRIMARY KEY, user_id VARCHAR(128) NOT NULL, hash VARBINARY(64) NOT NULL,
 created_at DATETIME(6) NOT NULL, used_at DATETIME(6) NULL, KEY idx_auth_recovery_user(user_id, used_at),
 CONSTRAINT fk_auth_recovery_user FOREIGN KEY(user_id) REFERENCES auth_users(id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS auth_audit_chain (id TINYINT PRIMARY KEY, sequence BIGINT UNSIGNED NOT NULL, event_hash VARBINARY(64));
INSERT IGNORE INTO auth_audit_chain(id, sequence, event_hash) VALUES(1,0,NULL);
CREATE TABLE IF NOT EXISTS auth_audit_events (
 sequence BIGINT UNSIGNED PRIMARY KEY, id VARCHAR(128) NOT NULL UNIQUE, at DATETIME(6) NOT NULL,
 tenant_id VARCHAR(128), actor_id VARCHAR(128), subject_id VARCHAR(128), session_id VARCHAR(128), request_id VARCHAR(128),
 type VARCHAR(128) NOT NULL, action VARCHAR(255), resource VARCHAR(512), decision VARCHAR(64), reason VARCHAR(512),
 ip VARCHAR(128), user_agent TEXT, policy VARCHAR(128), details_json LONGBLOB, previous_hash VARBINARY(64), event_hash VARBINARY(64) NOT NULL,
 KEY idx_auth_audit_tenant_time(tenant_id, at)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS auth_invalidations (
 sequence BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY, kind VARCHAR(64) NOT NULL,
 `key` VARCHAR(512) NOT NULL, created_at DATETIME(6) NOT NULL, KEY idx_auth_invalidations_time(created_at)
) ENGINE=InnoDB;

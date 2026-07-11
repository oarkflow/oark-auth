# Security policy

## Reporting

Report suspected vulnerabilities privately to the repository owner. Include the affected revision, configuration, reproduction steps, impact, and any proposed remediation. Do not include active credentials or production personal data.

## Security invariants

- Provider credentials are used only on login/control paths.
- Passwords are stored only as securetoken Argon2id/PBKDF2 encodings with an external pepper.
- Opaque session and API-key plaintext secrets are never persisted.
- Refresh tokens are one-time and their JTI is consumed atomically.
- Identity linking uses provider, issuer, and provider subject; email linking is opt-in and requires a verified email.
- Unsafe browser requests require CSRF validation.
- Authorization is deny-by-default when a route requires a named policy.
- Financial and other transactional state is rechecked and reserved atomically.
- OIDC key and metadata retrieval is constrained to HTTPS and configured hosts.
- Pending TOTP enrollment state is encrypted and retained server-side; clients receive only an opaque enrollment ID and provisioning URI.
- Audit records exclude raw passwords, tokens, API keys, OTPs, passkey assertions, and TOTP secrets.

## Key handling

Use independent random values for session, CSRF, device, token, API-key, password, recovery, and TOTP purposes. Configuration accepts standard base64 values decoding to at least 32 bytes. Place production secrets in a secret manager and inject them at startup. When all required values are supplied by the process environment, startup does not create or modify `.env`, so read-only production filesystems are supported.

Rotation should preserve prior verification/decryption keys only for the required overlap period. Revoke sessions/tokens after compromise. TOTP encrypted records contain a key version so a key-ring migration can decrypt with the old version and rewrite with the active version.

## Deployment boundaries

The service assumes TLS has been correctly configured, the database account has least privilege, clocks are synchronized, database transactions are durable, trusted-proxy settings are accurate, and operators protect logs/backups. Compliance certifications require controls and evidence outside this repository.


## Development-only surfaces

The in-memory mailbox and policy/funds lab are for a single-developer local environment. The generated profile binds to loopback, and Compose publishes to loopback. Keep `AUTHX_DEV_MAILBOX=false`, `AUTHX_DEV_MAIL_LOG=false`, and `AUTHX_DEMO_FEATURES=false` in shared and production environments.

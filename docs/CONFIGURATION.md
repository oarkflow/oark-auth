# Configuration and automatic secret management

## Startup sequence

`config.Load(path)` performs these operations in order:

1. Resolve dotenv path from `AUTHX_ENV_FILE` or `<config-directory>/.env`.
2. Parse dotenv without executing shell syntax.
3. Generate missing/invalid local cryptographic secrets with `crypto/rand`.
4. Atomically write dotenv with mode `0600` only when generated values must be persisted. If every required secret is already injected through the process environment, no dotenv file is created or modified.
5. Create a default `config.json` if absent.
6. Expand `${VARIABLE}` references using non-empty process environment values first and dotenv second.
7. Strictly decode JSON with unknown-field rejection.
8. Apply non-security defaults.
9. Validate database, token, passkey, and secret requirements.

`.env` is loaded by the application; sourcing it in a shell is not required.

## Generated secret variables

Each is independently generated from 32 random bytes and encoded as standard Base64:

| Variable | Purpose |
|---|---|
| `AUTHX_SESSION_PEPPER` | Opaque-session token hashing |
| `AUTHX_CSRF_PEPPER` | CSRF and one-time challenge hashing |
| `AUTHX_DEVICE_PEPPER` | Device/user-agent binding hashes |
| `AUTHX_TOKEN_AUTH_KEY` | `securetoken` HMAC access/refresh tokens |
| `AUTHX_API_KEY_PEPPER` | Structured API-key checksums/hashes |
| `AUTHX_PASSWORD_PEPPER` | Argon2id pre-hash pepper |
| `AUTHX_RECOVERY_PEPPER` | Recovery-code keyed hashes |
| `AUTHX_TOTP_KEY` | AES-GCM encryption of TOTP secrets |

Existing valid values are never regenerated. An invalid placeholder in `.env.example`, such as `REPLACE_WITH...`, is replaced on initialization. A non-empty process environment value is considered operator-managed and is validated rather than overwritten.

## Visibility of dotenv changes

AuthX reads `.env` on every process start before expanding JSON. Restart the process after changing it:

```bash
make run
```

Cryptographic secret hot reload is intentionally unsupported. Silent live rotation can split a cluster and invalidate credentials. Use an explicit versioned rotation procedure.

## Secret persistence

For Docker, mount a persistent path and set:

```text
AUTHX_ENV_FILE=/app/state/.env
```

For Kubernetes, inject all variables from a Secret and do not rely on the container filesystem. For Vault/KMS, render a short-lived file before process start or inject environment values.

## Local profile

The generated profile uses:

- SQLite WAL.
- Local HTTP and non-`__Host-` cookie names.
- Registration enabled.
- Verified email not required for password login.
- Development mailbox enabled.
- TCPGuard policy directory enabled.
- Development mailbox and contextual authorization/funds lab enabled only on the loopback local profile.

## Production profile

Start from `config.production.example.json` and change:

- Public HTTPS issuer.
- PostgreSQL/MySQL DSN.
- RP ID and exact origins.
- SMTP settings.
- Registration policy.
- Tenant defaults.
- OIDC and OAuth2/social providers.
- trusted-proxy handling only when the proxy boundary is known.

Set `secure_cookies: true`. Production cookies then use the `__Host-` prefix, `Secure`, `HttpOnly` for the session, root path, no Domain, and SameSite Lax.

## Provider collections

Use `oidc` for OpenID Connect issuers that return and sign ID tokens. Use `oauth2` for providers that expose an authorization endpoint, token endpoint, and user-info endpoint but no OIDC identity layer. Provider IDs must be unique because the frontend and callback routes address them as `/v1/auth/providers/:id/...`. See [PROVIDERS.md](PROVIDERS.md).

## Local-only feature switches

- `AUTHX_DEV_MAILBOX`: bounded in-memory OTP/magic mailbox. Defaults on only for insecure-cookie local mode.
- `AUTHX_DEV_MAIL_LOG`: logs development messages; defaults off.
- `AUTHX_DEMO_FEATURES`: registers the policy/funds lab. Defaults on only when `secure_cookies=false`.

The generated server binds to `127.0.0.1:8080`. Docker Compose publishes port 8080 only on `127.0.0.1`. Do not expose these local-only routes to an untrusted network.

## Database

SQLite:

```json
"database": {
  "driver": "sqlite",
  "dsn": "file:authx.db?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)",
  "max_open_conns": 1,
  "migrate": true
}
```

PostgreSQL:

```json
"database": {
  "driver": "postgres",
  "dsn": "${AUTHX_DATABASE_DSN}",
  "max_open_conns": 40,
  "max_idle_conns": 20,
  "migrate": true
}
```

MySQL uses `driver: "mysql"` and a normal go-sql-driver-compatible DSN.

## Validation

Unknown JSON keys are rejected. Durations accept strings such as `30s`, `10m`, and `24h`. Every cryptographic secret must decode from standard Base64 to at least 32 bytes.

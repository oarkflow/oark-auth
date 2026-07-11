# AuthX

AuthX is a complete provider-oriented authentication and contextual authorization service for Go. It keeps expensive login work away from protected-request hot paths and uses only the requested Oarkflow stack:

- `github.com/oarkflow/fh` — HTTP server, middleware, cookies, request context, and frontend delivery.
- `github.com/oarkflow/squealx` — SQLite, MySQL, and PostgreSQL persistence.
- `github.com/oarkflow/securetoken` — fixed-algorithm access/refresh tokens, Argon2id passwords, and structured API keys.
- `github.com/oarkflow/tcpguard` — BCL-based network, abuse, risk, and business controls.

The archive contains a dependency-free browser frontend. No Node, npm, React build, external CDN, alternate HTTP framework, SQLX fork, JWT package, password package, or API-key package is used.

## Run it

Requirements: Go 1.26.2+ and network access once to download the pinned Oarkflow modules.

```bash
unzip oark-auth-complete.zip
cd oark-auth
./scripts/quickstart.sh
```

Open **http://localhost:8080/**.

The first run automatically:

1. Creates `config.json` when absent.
2. Creates `.env` when absent.
3. Generates eight independent 256-bit secrets.
4. Repairs empty/example secret placeholders.
5. Sets `.env` permissions to `0600`.
6. Creates a SQLite database and applies all migrations.
7. Enables local registration, the browser frontend, email OTP, magic links, and the development mailbox.

Existing valid secrets are preserved. AuthX never prints generated secrets.

Equivalent Make targets:

```bash
make setup       # dependencies + config + secrets + migrations
make doctor      # configuration, secret, and database checks
make run         # start server
make quickstart  # setup and start
```

## Frontend coverage

The included console exercises the actual production handlers:

- Password registration and login.
- Passkey/WebAuthn login and enrollment.
- Email OTP and magic-link login.
- Configured OIDC providers and generic OAuth2/social providers such as GitHub.
- User profile, tenant membership, and linked identities.
- Session inventory and per-session revocation.
- TOTP enrollment, automatic AAL2 step-up, verification, recovery-code regeneration, and disable.
- API-key creation, listing, CIDR/origin restrictions, plaintext-once display, and revocation.
- Password change and recovery-authorized password reset with global session/token revocation.
- Access/refresh token display, isolated bearer-token test, and refresh rotation.
- Plaintext-once API-key test performed without session cookies.
- Contextual authorization policy lab with AAL2, permission, funds, atomic reservation, and idempotency checks.
- Local development mailbox and service diagnostics.

mTLS is a transport/client-certificate feature and therefore is tested through a TLS client rather than browser controls.

## Automatic `.env` behavior

`config.Load` now loads dotenv values before JSON expansion. Resolution order is:

1. Non-empty process environment variable.
2. Value from `.env` or `AUTHX_ENV_FILE`.
3. Generated value for required cryptographic secrets.

The JSON file can safely contain:

```json
{
  "secrets": {
    "session_pepper": "${AUTHX_SESSION_PEPPER}",
    "token_auth_key": "${AUTHX_TOKEN_AUTH_KEY}"
  }
}
```

Changes to `.env` are visible after restarting the process. AuthX does not hot-rotate cryptographic secrets while requests are running because that would invalidate sessions and encrypted TOTP factors without an explicit rotation plan.

Production deployments should inject secrets through the environment, a mounted `0600` dotenv file, Kubernetes Secrets, Vault, KMS, or an equivalent secret manager. Automatic generation is intended to make a secure local first run possible; persistent deployments must preserve the generated file.

## Authentication architecture

```text
Password / OIDC / email / passkey / TOTP / recovery / mTLS
                         │
                         ▼
                Normalized identity
                         │
             user + tenant membership
                         │
            opaque session + securetoken
                         │
Request ─ credential extraction ─ local verification ─ compiled authorization
                         │                              │
                         └──────── TCPGuard facts ──────┘
                                      │
                       allow / deny / step-up / obligation
```

Interactive providers are never contacted for ordinary protected requests.

## Main API routes

| Method | Route | Purpose |
|---|---|---|
| GET | `/` | Browser console |
| GET | `/v1/auth/providers` | Enabled provider/features metadata |
| POST | `/v1/auth/register` | Local registration when enabled |
| POST | `/v1/auth/login/password` | Password login |
| POST | `/v1/auth/email/start` | Start email OTP |
| POST | `/v1/auth/email/verify` | Complete email OTP |
| POST | `/v1/auth/magic/start` | Start magic link |
| POST | `/v1/auth/magic/verify` | Complete magic link |
| GET | `/v1/auth/providers/:id/begin` | Start OIDC/social login |
| GET | `/v1/auth/providers/:id/callback` | Complete OIDC/social login |
| POST | `/v1/auth/passkeys/login/begin` | Start WebAuthn assertion |
| POST | `/v1/auth/passkeys/login/finish` | Complete WebAuthn assertion |
| POST | `/v1/auth/token/refresh` | Rotate refresh/access pair |
| GET | `/v1/auth/me` | Profile and principal |
| GET/DELETE | `/v1/auth/sessions[/:id]` | List/revoke sessions |
| GET | `/v1/auth/identities` | Linked identities |
| GET/POST/DELETE | `/v1/auth/api-keys[/:id]` | API-key lifecycle |
| GET/POST/DELETE | `/v1/auth/passkeys[/:id]` | Passkey lifecycle |
| GET/POST/DELETE | `/v1/auth/totp...` | TOTP and recovery lifecycle |
| POST | `/v1/auth/password/change` | Change password and revoke sessions |
| POST | `/v1/auth/logout` | Revoke current session |
| GET | `/healthz`, `/readyz` | Health/readiness |
| GET | `/v1/dev/mailbox` | Local-only mailbox when enabled |
| GET | `/v1/demo/funds/:account` | Local-only current funds snapshot |
| POST | `/v1/demo/payments` | Local-only contextual authorization and atomic reservation demo |

Unsafe cookie-authenticated requests require `X-CSRF-Token` matching the readable CSRF cookie. Bearer, API-key, and mTLS requests are not ambient browser credentials and do not require that cookie check.

## Configuration profiles

- `config.example.json` — runnable local SQLite profile bound to loopback.
- `config.production.example.json` — hardened PostgreSQL-oriented profile.
- `config.compose.postgres.json` — Docker Compose PostgreSQL profile.
- `.env.example` — optional variables; cryptographic fields may remain empty locally.

## Administrative CLI

```bash
go run ./cmd/authctl init -config config.json
go run ./cmd/authctl doctor -config config.json

go run ./cmd/authctl create-user \
  -config config.json \
  -email admin@example.com \
  -password-file /run/secrets/admin-password \
  -roles admin,security_admin \
  -permissions profile:view,api_keys:manage

go run ./cmd/authctl verify-audit -config config.json
```

## Verification

```bash
make fmt-check
make test
make race
make vet
make build
AUTHX_INTEGRATION_SQLITE=1 go test ./store/sqlstore -run TestSQLiteLifecycleIntegration -v
node --check frontend/assets/app.js
```

## Documentation

- [Feature matrix and complete exercise guide](docs/FEATURE_MATRIX.md)
- [Quick start and guided feature walkthrough](docs/QUICKSTART.md)
- [Frontend behavior and WebAuthn mapping](docs/FRONTEND.md)
- [Configuration and automatic secrets](docs/CONFIGURATION.md)
- [Provider configuration](docs/PROVIDERS.md)
- [HTTP API](docs/API.md)
- [Architecture and hot paths](docs/ARCHITECTURE.md)
- [Production deployment](docs/PRODUCTION.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)
- [Security model](SECURITY.md)

## Compliance boundary

The code provides technical controls aligned with modern authentication guidance. Source code by itself does not confer SOC 2, ISO 27001, PCI DSS, HIPAA, FIPS, or similar certification. Compliance also requires validated deployment controls, key custody, operational processes, monitoring, evidence, and independent assessment.

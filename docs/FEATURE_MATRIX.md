# Feature matrix and exercise guide

This matrix distinguishes what works immediately in the generated local profile from features that require an external identity provider, TLS, SMTP, or production infrastructure.

| Capability | Browser console | HTTP/API or CLI | Local first run | Production requirement |
|---|---|---|---|---|
| Password registration | Sign in | `POST /v1/auth/register` | Enabled | Usually disable public registration |
| Password login | Sign in | `POST /v1/auth/login/password` | Enabled | TLS and hardened policy |
| Password parameter/pepper upgrade | Automatic | Successful password login | Enabled | Preserve versioned peppers |
| Password change | Account | `POST /v1/auth/password/change` | Enabled | Recent authenticated session |
| Email-proof password reset | Account | `POST /v1/auth/password/reset` | Enabled after OTP/magic login | SMTP and verified recovery policy |
| Email OTP | Sign in + Developer mailbox | `/v1/auth/email/*` | Enabled through local mailbox | SMTP or another `EmailSender` |
| Magic link | Sign in + Developer mailbox | `/v1/auth/magic/*` | Enabled through local mailbox | SMTP and public callback origin |
| OIDC | Dynamic provider button | `/v1/auth/providers/:id/*` | Add provider credentials | Registered callback, HTTPS, issuer allowlist |
| OAuth2/social | Dynamic provider button | `/v1/auth/providers/:id/*` | Add provider credentials | Trusted user-info endpoint and claim mapping |
| Passkey/WebAuthn login | Sign in | `/v1/auth/passkeys/login/*` | `localhost` browser secure-context exception | HTTPS, exact RP ID and origin |
| Passkey enrollment/revocation | Security | `/v1/auth/passkeys/*` | Enabled | User-verification policy |
| TOTP enrollment | Security | `/v1/auth/totp/enroll/*` | Enabled | Persist encryption key and recovery pepper |
| TOTP/recovery step-up | Security | `POST /v1/auth/totp/verify` | Enabled | Risk/policy-driven challenge handling |
| Recovery-code rotation | Security | `POST /v1/auth/totp/recovery/regenerate` | Enabled | Secure one-time display/storage by user |
| Opaque browser sessions | All authenticated views | Session cookie | Enabled | TLS, `__Host-` cookies, durable shared store |
| Session listing/revocation | Sessions | `/v1/auth/sessions*` | Enabled | Cross-node invalidation monitoring |
| Securetoken access/refresh | Account/Developer | `/v1/auth/token/refresh` | Enabled | Shared signing key and replay store |
| Bearer-token verification | Developer test button | `Authorization: Bearer` | Enabled | Audience/issuer/key lifecycle |
| API-key creation/revocation | API keys | `/v1/auth/api-keys*` | Enabled after AAL2 | Key ownership, scopes, CIDR/origin policy |
| API-key authentication | API keys test button | `X-API-Key` | Enabled | Pepper custody and cache invalidation |
| mTLS authentication | Not browser-capable | `authx.MTLSAuthenticator` | Requires test TLS client | Verified client chain at trusted TLS boundary |
| RBAC/scopes/permissions | Policy lab and protected pages | Compiled `PolicySpec` | Enabled | Organization-specific policy source |
| Contextual funds check | Policy lab | `/v1/demo/payments` | Enabled locally | Replace demo provider with transactional ledger |
| Atomic reservation/idempotency | Policy lab | `Idempotency-Key` | Enabled locally | Durable financial transaction implementation |
| TCPGuard risk/business controls | Response enforcement | BCL policy pack | Enabled | Tune policy, stores, and threat feeds |
| Tamper-evident audit chain | Not exposed to browser | `authctl verify-audit` | Enabled | Immutable export/retention and monitoring |
| SQLite persistence | Transparent | `authctl init/doctor` | Default | Single-instance/embedded only |
| PostgreSQL/MySQL persistence | Transparent | Config + migrations | Compose profile for PostgreSQL | Managed HA database and pool sizing |
| Automatic secrets | Transparent | `authctl init`, application startup | Generates `.env` | Inject shared secrets; read-only FS supported |
| Development mailbox | Developer | `GET /v1/dev/mailbox` | Loopback local only | Disable |
| Diagnostics | Developer | `/healthz`, `/readyz` | Enabled | Restrict/monitor as appropriate |

## Complete local walkthrough

1. Run `./scripts/quickstart.sh` and open `http://localhost:8080/`.
2. Register and sign in with a password.
3. Start email OTP and magic-link flows, then retrieve them from **Developer**.
4. Enroll TOTP under **Security** and store the recovery codes.
5. Add a passkey and test passkey login.
6. Create an API key, use **Test key**, then revoke it.
7. Use **Developer → Test bearer token**, then rotate the refresh token under **Account**.
8. Review and revoke sessions.
9. Use **Policy lab** to perform AAL2 contextual authorization and a funds reservation/commit.
10. Sign in through email OTP or a magic link and exercise **Recovery password reset**.
11. Run `make doctor` and `go run ./cmd/authctl verify-audit -config config.json`.

OIDC/OAuth2 and mTLS cannot be self-contained without external issuer/client-certificate configuration. Their implementations and configuration paths are included, while the matrix states the infrastructure needed to exercise them.

# Production deployment

## Pre-deployment requirements

- Go 1.26.2+ for source builds.
- PostgreSQL or MySQL for multiple application instances.
- HTTPS at `fh` or a trusted reverse proxy.
- Durable secret management.
- SMTP or another production `EmailSender` when email authentication/recovery is enabled.
- Central metrics/log/audit collection.
- Backups and restore testing.

## Secret custody

Do not let every replica generate its own `.env`. All replicas must receive the same current secret set. Use environment injection, a persistent read-only secret file, Vault, Kubernetes Secrets, KMS-backed rendering, or equivalent.

Never rotate these values by deleting `.env`. Plan versioned migration because they protect persisted state:

- Password pepper protects password hashes.
- API-key pepper protects stored API-key hashes.
- TOTP key encrypts authenticator secrets.
- Session/token keys validate active credentials.

Store `.env` with `0600` permissions and exclude it from backups only when an independent recoverable secret manager is authoritative.

## Configuration hardening

Start from `config.production.example.json`:

- `secure_cookies: true`.
- Public HTTPS issuer.
- Exact passkey RP ID/origins.
- `allow_registration: false` unless public registration is intentional.
- `require_verified_email: true` where email recovery is enabled.
- SMTP TLS verification enabled.
- TCPGuard enforce mode and reviewed policy pack.
- Trusted proxy headers disabled unless requests can arrive only through the configured proxy.
- Development mailbox/log disabled.

## Database

Run migrations with a single deployment job or one elected instance. The bundled migrations are idempotent, but coordinated schema rollout is preferable.

Recommended PostgreSQL starting pool per replica:

```json
{"max_open_conns":40,"max_idle_conns":20,"conn_max_lifetime":"1h","conn_max_idle_time":"10m"}
```

Tune against total database capacity and number of replicas.

SQLite is appropriate for local, embedded, and single-instance deployments. Keep WAL, busy timeout, and one open connection as shown in the local config.

## Reverse proxy

Forward the original host and scheme correctly. Only enable `trusted_proxy_headers` when clients cannot bypass the proxy. Strip any client-supplied internal headers before forwarding; AuthX also removes its known internal identity/business headers before constructing the authenticated context.

Preserve WebAuthn origin consistency. Avoid redirecting between `www` and bare domains during a passkey ceremony.

## Cookies and CSRF

Production session cookies use:

- `__Host-` prefix.
- `Secure`.
- `HttpOnly` for session token.
- Path `/`.
- No Domain.
- SameSite Lax.

The CSRF cookie is intentionally readable by the same-origin frontend and must match `X-CSRF-Token` for unsafe ambient-cookie requests.

## Email

Use STARTTLS or implicit TLS, verify the server name, and keep `insecure_skip_verify=false`. Apply SPF, DKIM, and DMARC for the sending domain. OTP/magic start endpoints are anti-enumeration but still require TCPGuard/rate policy tuning against abuse.

## OIDC

- Register exact callback URIs.
- Restrict discovery/JWKS/UserInfo hosts.
- Use provider-recommended authorization-code + PKCE clients.
- Keep client secrets outside JSON.
- Review allowed algorithms.
- Disable automatic email linking unless the provider and business policy justify it.

## Multi-node revocation

AuthX stores invalidation events. Every process runs a consumer that evicts local session, bearer revocation, and API-key caches. Monitor consumer errors and lag. For very large deployments, replace polling with a durable event transport while retaining the store as the source of truth.

## Audit

Audit records form a deterministic hash chain. Run:

```bash
authctl verify-audit -config /etc/authx/config.json
```

Export records to immutable retention storage. Protect access to audit details because they may contain security-sensitive metadata.

## Docker

Local SQLite:

```bash
docker compose up --build
```

Local PostgreSQL:

```bash
docker compose -f compose.postgres.yml up --build
```

Both preserve generated secrets in the `authx-state` volume. The bundled Compose passwords and HTTP settings are for local use only.

For production images, inject a production config and secrets and terminate HTTPS appropriately.

## Health and shutdown

- `/healthz` checks process liveness.
- `/readyz` pings the database with a bounded timeout.
- Use graceful process termination and remove a replica from load balancing before its shutdown deadline.

## Verification gate

```bash
make doctor
make fmt-check
make test
make race
make vet
make build
AUTHX_INTEGRATION_SQLITE=1 go test ./store/sqlstore -run TestSQLiteLifecycleIntegration -v
```

Also run provider-specific conformance and end-to-end browser tests in the deployment environment.

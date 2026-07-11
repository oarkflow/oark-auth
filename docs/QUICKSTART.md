# Quick start and complete feature walkthrough

## 1. Start from a clean directory

```bash
./scripts/quickstart.sh
```

The script resolves the exact dependency commits, initializes configuration, creates secrets, applies SQLite migrations, and starts `authd`. Open `http://localhost:8080/`.

Files created on first run:

```text
config.json        runnable local configuration
.env               generated secrets, mode 0600
authx.db           SQLite database
authx.db-wal       SQLite WAL while the server is running
```

Do not delete `.env` after users, sessions, API keys, or TOTP factors exist. Losing it invalidates credentials and makes encrypted TOTP secrets unreadable.

## 2. Create and sign into an account

1. Open **Sign in**.
2. Under **Create local account**, enter a name, email, and a unique password of at least 12 bytes.
3. Use the password form to sign in.
4. The response establishes an opaque session cookie and returns an access/refresh pair. The browser stores tokens only in `sessionStorage`; refreshing/closing the tab behaves predictably and does not put bearer tokens in persistent local storage.

Local registration is enabled only in the generated development configuration. Disable it in production and bootstrap administrators through `authctl create-user`.

## 3. Email OTP and magic links

Because SMTP is disabled locally, AuthX installs a bounded in-memory development mailbox.

1. Register an account first.
2. Start an email code or magic link.
3. Open **Developer → Development mailbox**.
4. Open the message. The UI fills the OTP or magic token into the verification form.
5. Complete login.

The public start endpoints intentionally return the same response whether the account exists. Messages are sent only for active eligible accounts.

Production: enable SMTP and disable `AUTHX_DEV_MAILBOX` and `AUTHX_DEV_MAIL_LOG`.

## 4. Enable TOTP and reach AAL2

1. Sign in with password.
2. Open **Security**.
3. Choose **Set up authenticator**.
4. Copy the `otpauth://` URI into an authenticator application.
5. Enter the current code.
6. Save the one-time recovery codes.

Successful enrollment automatically upgrades the current session to AAL2 and issues a new token pair. Future step-up requests can use a TOTP or recovery code.

## 5. Create an API key

API-key administration requires:

- `api_keys:manage` permission.
- AAL2.
- Authentication within the configured maximum age.
- CSRF validation for cookie sessions.

After TOTP enrollment:

1. Open **API keys**.
2. Enter a name, scopes, permissions, and optional CIDR/origin restrictions.
3. Copy the plaintext key immediately. It is not recoverable from storage.
4. Choose **Test key** to authenticate a request without session cookies, or test it from a terminal:

```bash
curl -H 'X-API-Key: <key>' http://localhost:8080/v1/auth/me
```

The `/v1/auth/me` route represents a user profile and may require a user session depending on your policy. For service endpoints, use the authentication middleware and an API-key-compatible policy.

## 6. Register and use a passkey

WebAuthn requires a secure context. Browsers treat `http://localhost` as secure for development.

1. Sign in.
2. Open **Security → Add passkey**.
3. Complete the browser/device prompt.
4. Sign out.
5. Use **Passkey** on the sign-in page. Leave User ID empty for a discoverable credential or provide the internal user ID for a non-discoverable flow.

Production RP ID and origin must exactly match the public HTTPS host.

## 7. Recovery-authorized password reset

After signing in with an email OTP or magic link, open **Account → Recovery password reset**. This flow proves email possession, accepts a new password without the old password, and revokes all sessions. A password-authenticated session cannot use this recovery endpoint; use **Change password** instead.

## 8. Session management

Open **Sessions** to review creation and last-seen timestamps. Revoking a session:

- Marks the session revoked.
- Persists a securetoken session blacklist record.
- Publishes cross-node cache invalidation.
- Clears local caches immediately.
- Clears browser cookies when the current session is revoked.

Changing a password revokes all user sessions and bearer tokens.

## 9. Exercise contextual authorization and funds

1. Enroll TOTP or complete a TOTP step-up so the current session is AAL2.
2. Open **Policy lab**.
3. Keep `account-1`, enter a positive amount in minor units, and submit.
4. AuthX evaluates the compiled `payments.create` policy. It requires `payments:create`, AAL2, authentication within five minutes, and a live funds check.
5. An allow decision produces a funds-reservation obligation. The local funds provider atomically reserves and commits it with an idempotency key.
6. The page shows the complete decision, reservation, and updated balance.

The generated local configuration grants `payments:create` so this can be exercised immediately. The routes are absent when `AUTHX_DEMO_FEATURES=false`; production should keep them disabled.

## 10. OIDC and OAuth2/social providers

Add an entry under `oidc` for OpenID Connect or under `oauth2` for a social provider such as GitHub, then restart. The frontend discovers providers through `/v1/auth/providers` and renders buttons automatically. Callback tenant and redirect values are recovered from the consumed server-side state; providers are not expected to echo them. See [PROVIDERS.md](PROVIDERS.md).

## 11. Run diagnostics

```bash
make doctor
curl http://localhost:8080/healthz
curl http://localhost:8080/readyz
```

The frontend **Developer** page shows health, readiness, provider metadata, local mail, and current token-based curl examples.

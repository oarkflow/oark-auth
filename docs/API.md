# HTTP API

All endpoint bodies are JSON unless stated otherwise. Login responses set an opaque session cookie and readable CSRF cookie, and return a `securetoken` access/refresh pair.

## Error format

```json
{"error":"AUTHENTICATION_FAILED","message":"authentication failed"}
```

Public authentication endpoints avoid revealing whether an account exists.

## Authentication forms

```http
Authorization: Bearer s1.auth...
X-API-Key: ak_live_...
Cookie: authx_session=...; authx_csrf=...
X-CSRF-Token: <authx_csrf value>
```

The production cookie names are `__Host-authx_session` and `__Host-authx_csrf`. CSRF is required only for unsafe cookie-authenticated requests.

## Provider metadata

### `GET /v1/auth/providers`

Returns enabled providers and frontend feature switches.

## Local registration

### `POST /v1/auth/register`

```json
{
  "tenant_id":"tenant-main",
  "email":"user@example.com",
  "password":"a long unique password",
  "display_name":"Example User"
}
```

Registration is controlled by `auth.allow_registration`.

## Password login

### `POST /v1/auth/login/password`

```json
{
  "tenant_id":"tenant-main",
  "email":"user@example.com",
  "password":"a long unique password",
  "device_id":"browser-1"
}
```

## Email OTP

### `POST /v1/auth/email/start`

```json
{"tenant_id":"tenant-main","email":"user@example.com"}
```

### `POST /v1/auth/email/verify`

```json
{"tenant_id":"tenant-main","challenge_id":"...","code":"123456","device_id":"browser-1"}
```

## Magic link

### `POST /v1/auth/magic/start`

```json
{"tenant_id":"tenant-main","email":"user@example.com","return_to":"/"}
```

### `POST /v1/auth/magic/verify`

```json
{"tenant_id":"tenant-main","challenge_id":"...","token":"...","device_id":"browser-1"}
```

## OIDC/social

### `GET /v1/auth/providers/:provider/begin`

Query parameters:

- `tenant_id`
- `redirect_uri` — must exactly match configured provider URI.
- `login_hint`
- `return_to` — relative application path only.

### `GET /v1/auth/providers/:provider/callback`

Provider callback. Only the provider-supplied `code` and `state` are required. Tenant, redirect URI, PKCE verifier, nonce, and safe return path are recovered from the consumed server-side challenge. A valid stored relative return path causes a `303` redirect after the session is established; otherwise JSON login data is returned.

## Token refresh

### `POST /v1/auth/token/refresh`

```json
{"refresh_token":"s1.auth..."}
```

Refresh tokens are one-time. Reuse revokes the entire family.

## Passkey login

### `POST /v1/auth/passkeys/login/begin`

```json
{"user_id":"optional-internal-user-id"}
```

### `POST /v1/auth/passkeys/login/finish`

```json
{
  "tenant_id":"tenant-main",
  "device_id":"browser-1",
  "response":{
    "challenge_id":"...",
    "credential_id":"base64url",
    "client_data_json":"base64url",
    "authenticator_data":"base64url",
    "signature":"base64url",
    "user_handle":"base64url"
  }
}
```

## Current account

### `GET /v1/auth/me`

Returns user, membership, and normalized principal.

### `GET /v1/auth/identities`

Returns linked provider identities without raw claims.

## Sessions

### `GET /v1/auth/sessions`

Returns the current user's sessions with credential hashes removed.

### `DELETE /v1/auth/sessions/:id`

Revokes only a session owned by the current user. Requires CSRF for cookie sessions.

### `POST /v1/auth/logout`

Revokes the current session and clears cookies.

## API keys

API-key lifecycle uses the `manage_api_keys` policy: `api_keys:manage`, AAL2, and recent authentication.

### `GET /v1/auth/api-keys`

Lists keys belonging to the current principal/tenant without hashes.

### `POST /v1/auth/api-keys`

```json
{
  "name":"reporting",
  "scopes":["reports:read"],
  "permissions":["reports:view"],
  "allowed_cidrs":["203.0.113.0/24"],
  "allowed_origins":["https://app.example.com"],
  "expires_at":"2027-01-01T00:00:00Z"
}
```

The plaintext key is returned exactly once.

### `DELETE /v1/auth/api-keys/:id`

The handler verifies current-user ownership before revoking.

## Passkey management

### `GET /v1/auth/passkeys`

Lists metadata only; COSE public-key material is omitted.

### `POST /v1/auth/passkeys/register/begin`

Returns registration options.

### `POST /v1/auth/passkeys/register/finish`

```json
{
  "challenge_id":"...",
  "client_data_json":"base64url",
  "attestation_object":"base64url",
  "transports":["internal"],
  "name":"Laptop passkey"
}
```

### `DELETE /v1/auth/passkeys/:base64url-id`

Verifies ownership before revocation.

## TOTP and recovery

### `GET /v1/auth/totp`

Returns enabled status and non-secret factor metadata.

### `POST /v1/auth/totp/enroll/begin`

Creates a short-lived server-side enrollment challenge and returns only an opaque `enrollment_id`, `otpauth_uri`, and expiry. Encrypted factor state is never accepted back from the client.

### `POST /v1/auth/totp/enroll/confirm`

```json
{"enrollment_id":"opaque-server-challenge","code":"123456"}
```

Returns one-time recovery codes and automatically upgrades the current session to AAL2.

### `POST /v1/auth/totp/verify`

```json
{"code":"123456","recovery":false}
```

Performs step-up and returns a new token pair.

### `POST /v1/auth/totp/recovery/regenerate`

```json
{"code":"current-totp-code"}
```

Replaces all recovery codes after TOTP proof.

### `DELETE /v1/auth/totp`

Deletes the TOTP factor and all recovery codes.

## Password lifecycle

### `POST /v1/auth/password/change`

```json
{"old_password":"...","new_password":"..."}
```

Revokes all sessions and associated bearer-token session IDs.

### `POST /v1/auth/password/reset`

```json
{"new_password":"..."}
```

Allowed only after email-OTP or magic-link authentication.

## Health

- `GET /healthz` — process health.
- `GET /readyz` — database readiness.

## Development mailbox

### `GET /v1/dev/mailbox?after=0`

Exists only when the local development mailbox is enabled. It must never be exposed in production.


## Local contextual authorization demo

These routes exist only when `AUTHX_DEMO_FEATURES=true`. They are not a production ledger.

### `GET /v1/demo/funds/:account?currency=USD`

Returns the authenticated tenant's local demo balance.

### `POST /v1/demo/payments`

Requires cookie/bearer authentication, `payments:create`, AAL2, recent authentication, sufficient live funds, and CSRF for cookie sessions.

```json
{"account_id":"account-1","amount":2500,"currency":"USD"}
```

Send an `Idempotency-Key` header to make retries return the same reservation. An allowed request atomically reserves and commits funds and returns the complete authorization decision.

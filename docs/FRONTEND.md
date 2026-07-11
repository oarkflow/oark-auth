# Browser frontend

## Design

The frontend is plain HTML, CSS, and JavaScript embedded into the Go binary with `embed.FS`. It has no build step and no remote assets. It runs on the same origin as the API, preserving cookie and CSRF semantics.

Files:

```text
frontend/frontend.go
frontend/assets/index.html
frontend/assets/styles.css
frontend/assets/app.js
```

## Authentication state

- The opaque session is held in an HttpOnly cookie.
- The CSRF token is held in a readable SameSite cookie and copied to `X-CSRF-Token` on unsafe requests.
- Access/refresh tokens returned to the browser are kept in `sessionStorage`, not `localStorage`.
- The UI always revalidates session state through `/v1/auth/me`.
- Bearer-token and API-key test buttons use `credentials: omit` so a valid session cookie cannot hide a broken non-cookie authenticator.
- The account page exposes both old-password change and email-proof password reset, matching the backend authorization distinction.

## WebAuthn conversion

Backend options use Base64URL strings. The frontend converts them to `ArrayBuffer` values for `navigator.credentials.create/get`, then converts response buffers back to unpadded Base64URL. Supported algorithms are supplied by the backend and currently include ES256, EdDSA, and RS256 according to policy.

Passkeys require HTTPS except for the browser-defined `localhost` development exception.

## OIDC flow

Provider buttons are discovered dynamically. Before redirect, the backend stores only a validated relative return path in a short-lived HttpOnly SameSite cookie. The callback establishes the authenticated session, deletes that cookie, and redirects to the console. Absolute or scheme-relative return URLs are rejected.

## Contextual authorization policy lab

The **Policy lab** page calls real protected routes rather than simulating a decision in JavaScript. It demonstrates:

- permission enforcement;
- AAL2 and recent-authentication step-up;
- lazy contextual funds lookup;
- a generated funds-reservation obligation;
- atomic reserve/commit behavior;
- idempotency-key handling;
- decision and balance rendering.

These routes are local-development aids and are registered only when `AUTHX_DEMO_FEATURES=true`, which defaults to true only for the insecure local-cookie profile.

## Development mailbox

When SMTP is disabled, local HTTP is used, and `AUTHX_DEV_MAILBOX=true`, outgoing OTP and magic-link messages are stored in a bounded in-memory mailbox. The frontend can open messages and populate verification fields.

The mailbox:

- Is not persisted.
- Is capped at 100 messages by default.
- Is never enabled when secure cookies are active through the default server wiring.
- Must be disabled in any shared or production environment.

## CSP compatibility

The frontend has no inline JavaScript and uses same-origin assets, making it compatible with restrictive security-header defaults. If the TCPGuard or security middleware CSP is customized, allow only same-origin scripts/styles and required OIDC navigation targets.

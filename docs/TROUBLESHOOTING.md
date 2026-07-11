# Troubleshooting

## `secret ... is required` or Base64 errors

Run:

```bash
make setup
```

AuthX now reads `.env` itself. Verify the file is beside `config.json` or set `AUTHX_ENV_FILE`. Process environment values override dotenv when non-empty; remove a stale exported value if you intend to use the file.

## `.env` changed but behavior did not

Restart `authd`. Cryptographic settings are loaded at process start and are not hot-reloaded.

## `toolchain ... could not be downloaded`

Install Go 1.26.2 or newer, or enable Go toolchain download/network access. The pinned TCPGuard revision declares this Go version.

## Browser shows `CSRF_INVALID`

Use the same origin for frontend and API. Confirm the CSRF cookie exists and the request sends it in `X-CSRF-Token`. Avoid mixing `localhost` and `127.0.0.1`, which creates different cookie origins.

## Passkey unavailable

- Use `http://localhost` locally or HTTPS in production.
- Ensure `passkey.rp_id` is `localhost` locally or the real domain in production.
- Ensure `origins` exactly matches scheme, host, and port.
- Check browser/authenticator WebAuthn support.

## API-key page asks for step-up

Enroll and confirm TOTP or sign in with a passkey. API-key management requires AAL2 and recent authentication.

## Email code did not arrive locally

Open **Developer → Development mailbox**. Ensure SMTP is disabled, `secure_cookies` is false, and `AUTHX_DEV_MAILBOX=true`. OTPs are sent only to active existing accounts with a membership in the requested tenant.

## Registration is forbidden

Set `auth.allow_registration=true` only for local/testing or intentionally public registration. Production administrators can be created with `authctl create-user`.

## Database is locked with SQLite

Use the provided WAL and busy-timeout DSN and keep `max_open_conns: 1`. Use PostgreSQL/MySQL for multi-instance production.

## TCPGuard blocks a local route

Inspect response headers such as `X-TCPGuard-Decision` and the policy files under `policy/`. Run in monitor mode while tuning a new pack, then return to enforce mode.

## Verify installation

```bash
make doctor
make test
make race
make vet
node --check frontend/assets/app.js
```

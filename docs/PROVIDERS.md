# Provider configuration

## Password

The local password provider uses `securetoken/pkg/password` Argon2id with a per-password salt and deployment pepper. It performs a dummy Argon2id verification for unknown accounts to reduce timing-based enumeration and upgrades parameters/pepper version after a successful login.

Production recommendations:

- `min_bytes: 15` when password is the only factor.
- Block common and organization-specific passwords.
- Preserve the old pepper during an explicit migration; do not replace it casually.
- Require verified email where recovery depends on email ownership.

## Email OTP and magic link

These providers are installed when an `EmailSender` exists. SMTP is selected when `smtp.enabled=true`; otherwise the local mailbox/log sender can be used for development.

Both providers:

- Return anti-enumeration responses.
- Store keyed hashes rather than plaintext secrets.
- Enforce expiry, bounded attempts, and single consumption.
- Mark email verified after successful possession proof.

## OIDC and social login

Example:

```json
"oidc": [
  {
    "id": "google",
    "issuer": "https://accounts.google.com",
    "client_id": "${GOOGLE_CLIENT_ID}",
    "client_secret": "${GOOGLE_CLIENT_SECRET}",
    "scopes": ["openid", "profile", "email"],
    "redirect_uris": ["https://auth.example.com/v1/auth/providers/google/callback"],
    "allowed_algorithms": ["RS256"],
    "allowed_hosts": ["accounts.google.com", "www.googleapis.com"],
    "userinfo": true
  }
]
```

Controls include discovery issuer matching, PKCE S256, state, nonce, strict redirect registration, JWKS caching/rollover, algorithm allowlists, signature validation, audience/authorized-party checks, time checks, nonce, `at_hash`, and SSRF host restrictions.

Do not use email as the external account key. AuthX links on provider ID + issuer + provider subject.

### GitHub OAuth2/social example

GitHub is OAuth2 rather than an OpenID Connect issuer. Use the built-in preset:

```json
"oauth2": [
  {
    "id": "github",
    "provider": "github",
    "client_id": "${GITHUB_CLIENT_ID}",
    "client_secret": "${GITHUB_CLIENT_SECRET}",
    "redirect_uris": ["https://auth.example.com/v1/auth/providers/github/callback"],
    "allowed_hosts": ["github.com", "api.github.com"]
  }
]
```

The preset requests `read:user` and `user:email`, loads the authenticated email endpoint, and accepts only a primary verified email for safe linking.

### Generic OAuth2 provider

```json
"oauth2": [
  {
    "id": "social",
    "authorization_url": "https://id.example.com/oauth/authorize",
    "token_url": "https://id.example.com/oauth/token",
    "userinfo_url": "https://id.example.com/api/user",
    "client_id": "${SOCIAL_CLIENT_ID}",
    "client_secret": "${SOCIAL_CLIENT_SECRET}",
    "scopes": ["profile", "email"],
    "redirect_uris": ["https://auth.example.com/v1/auth/providers/social/callback"],
    "allowed_hosts": ["id.example.com"],
    "subject_claim": "id",
    "email_claim": "email",
    "display_name_claim": "name",
    "email_verified_claim": "email_verified"
  }
]
```

Generic OAuth2 uses Authorization Code + PKCE S256, server-side state, exact redirect registration, endpoint host allowlists, bounded responses, and configurable claim mapping. Unlike OIDC, it cannot infer identity assurance from an ID token; configure and trust the user-info endpoint deliberately.

## Passkeys

Configure:

```json
"passkey": {
  "rp_id": "auth.example.com",
  "rp_name": "Example",
  "origins": ["https://auth.example.com"],
  "require_user_verification": true
}
```

The origin must exactly match browser client data. RP ID is a domain, not a URL.

## TOTP and recovery codes

TOTP secrets are encrypted with AES-GCM and bound to user/factor IDs as AAD. Pending enrollment state is stored in a short-lived, attempt-limited server challenge; the browser receives only an opaque enrollment ID and provisioning URI. Counters are updated atomically to prevent replay. Recovery codes are random, keyed-hashed, and single-use.

## API keys

API keys contain a public lookup prefix, high-entropy secret, and checksum. Only a keyed hash is stored. Optional restrictions include tenant, owner, scopes, permissions, not-before, expiry, CIDRs, and origins.

## mTLS

The `authx.MTLSAuthenticator` verifies certificate chains, client-auth EKU, validity, allowed DNS/SPIFFE identities, optional revocation, and maps certificate identity into a normalized principal. Configure TLS at the server/terminating proxy so verified certificate information cannot be forged by a client header.

# Architecture

## Planes

### Login and federation plane

Password, passkey, email OTP, magic link, OIDC, OAuth, and mTLS providers normalize successful authentication to `ExternalIdentity`. `Service.CompleteIdentityLogin` resolves or creates the user, verifies membership, builds a `Principal`, creates an opaque browser session, and issues securetoken access/refresh tokens.

### Protected-request plane

`fhadapter.Authentication` examines credentials in this order: bearer securetoken, API key, then session cookie. Each authenticator validates locally or through a bounded local cache before constructing the same principal representation. `fh.SetPrincipal` exposes a framework principal while `authx.Principal` remains in request locals for version and assurance details.

### Authorization plane

`Authorizer.Publish` compiles and atomically swaps policy snapshots. Static role/scope/permission/IP/assurance conditions run first. Context checks are resolved lazily and ordered by cost. A decision can include obligations. TCPGuard runs after authentication, receiving identity and business facts through temporary internal request headers consumed by its native fh adapter.

### Persistence plane

The `Store` interface is capability-oriented but composed into one application contract. `MemoryStore` supports local development and deterministic tests. `sqlstore.SQLStore` implements the full contract using squealx and dialect-aware binding. Multi-write operations use `WithinTx`.

### Invalidation plane

Session/API-key/revocation mutations publish monotonic invalidation rows. `InvalidationConsumer` polls after a cursor and lets each process evict local caches. A production deployment may replace polling with a message bus while retaining the store as recovery history.

## Principal

A principal contains stable subject, tenant, session/client IDs, roles, scopes, permissions, authentication methods, assurance, authentication time, and credential/entitlement/policy versions. Mutable balances and limits are never principal claims.

## Session design

A browser receives `session_id.random_secret`. The database stores only an HMAC of the secret. Lookup uses the keyed digest; the ID is checked after lookup. The local cache key is the digest. Revocation deletes cache entries and publishes invalidation. Session touch writes are asynchronous and bounded.

## Token design

Access and refresh tokens use securetoken's fixed `s1.auth` protocol. Access tokens are short-lived and reusable until revoked. Refresh tokens are one-time, have a family ID, and are checked through an atomic replay store. Replay revokes the family.

## Audit chain

The audit stream has a monotonically increasing global sequence. An event hash is calculated from canonical length-delimited fields. The chain hash commits to the previous chain hash and event hash. SQL append locks/updates the tenant audit head in the same transaction as inserting the record.

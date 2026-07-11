# Validation record

The revised source tree was formatted and validated on Linux/amd64 with temporary API-compatible local modules representing the exact exported Oarkflow surfaces used by AuthX:

```text
go test ./...
go test -race ./...
go vet ./...
go test ./authx -run '^$' -bench='Benchmark(CompiledPolicyAllow|SessionCacheHit)$' -benchmem -count=1
node --check frontend/assets/app.js
sh -n scripts/bootstrap.sh scripts/generate-secrets.sh scripts/quickstart.sh
JSON parsing for every config*.json file
HTML parsing and JavaScript-to-DOM selector validation
```

Observed local benchmark sample:

```text
BenchmarkCompiledPolicyAllow  ~129 ns/op      0 B/op   0 allocs/op
BenchmarkSessionCacheHit      ~1.17 us/op   744 B/op  12 allocs/op
```

Numbers are not contractual and must be regenerated with the pinned upstream dependencies, deployment Go version, CPU, and database topology.

The test suite includes coverage for:

- session creation, cache hits, expiry, revocation, and binding;
- access/refresh issuance, rotation, replay-family revocation, and durable blacklist checks;
- compiled authorization and contextual funds obligations;
- concurrent idempotent funds reservation;
- password, TOTP, recovery, passkey/OIDC token verification helpers;
- OAuth2 state-derived tenant/redirect/PKCE callback completion;
- tamper-evident audit-chain verification;
- automatic secret generation, `0600` dotenv creation, process-environment precedence, read-only production behavior, and same-process dotenv reload visibility;
- optional SQLite migration/store lifecycle integration.

## Environment limitation

The build environment used to assemble this archive has Go 1.23.2 and no outbound module-download access. The reviewed upstream TCPGuard revision requires Go 1.26.2. Therefore, package compilation here used temporary API-compatible validation modules after checking the exact exported APIs in the pinned Oarkflow repositories. Those validation modules are outside the project tree, are not included in the archive, and the final `go.mod` contains no `replace` directives.

This environment could not perform a final build against freshly downloaded upstream modules. Before release, use Go 1.26.2 or newer with network access and run:

```bash
make deps
make fmt-check
make test
make race
make vet
make build
AUTHX_INTEGRATION_SQLITE=1 go test ./store/sqlstore -run TestSQLiteLifecycleIntegration -v
```

CI is configured to resolve the exact reviewed Oarkflow commits and run these checks with the required toolchain.

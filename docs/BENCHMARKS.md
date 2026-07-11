# Benchmarks

Run:

```bash
go test ./authx -run '^$' -bench=. -benchmem
go test ./authx -run '^$' -bench=BenchmarkSessionCacheHit -cpu=1,2,4,8 -benchtime=3s
```

Report the Go version, dependency revisions, CPU, operating system, database mode, cache state, and benchmark flags. Do not compare login password hashing with protected-request authentication; Argon2id is intentionally expensive and occurs only on credential flows.

The relevant hot paths are warm session lookup, securetoken verification, API-key cache hit, and compiled policy evaluation. Profile before optimizing and preserve security invariants when reducing allocations.

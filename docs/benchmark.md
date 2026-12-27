# Benchmark and evidence

This document records a reproducible method and **honest, measured** results for `aig` on its own synthetic fixtures. Nothing here is an external adoption claim or a comparison against other tools; every number below was produced by running the commands shown on the committed synthetic demo and fixtures.

## Environment

| Item | Value |
|---|---|
| Date | 2026-12-27 |
| Host | Windows 11 (amd64), 13th Gen Intel Core i9-13900H |
| Go | go1.27.5 windows/amd64 |
| Binary | `go build -o bin/aig.exe ./cmd/aig` (v0.7.0, no `-ldflags` overrides) |
| Data | `examples/demo/` (synthetic, 44 nodes / 56 edges / 7 usage events) and `examples/fixtures/` (synthetic v0.7 inputs) |

Timings are wall-clock time of the whole process (process start + work), so they are dominated by OS process startup on Windows. Treat them as upper bounds, not engine timings. The Go micro-benchmarks isolate engine work.

## 1. Reproducing the demo evidence

```sh
go build -o bin/aig ./cmd/aig

# Query coverage and demo health (requires 11/11 queries with findings)
./bin/aig doctor

# Analyze the committed demo snapshot
./bin/aig analyze examples/demo/snapshot.json --out json --fail-on none

# Least-privilege proposals for the demo
./bin/aig least-privilege examples/demo/snapshot.json --out json

# Deterministic rebuild
./bin/aig build \
  --github examples/demo/github.json --aws examples/demo/aws.json \
  --k8s examples/demo/k8s.json --agent-preflight examples/demo/agent-preflight-report.json \
  --usage examples/demo/usage.json --generated-at 2026-12-17T00:00:00Z \
  -o snapshot.json
```

Measured on the committed demo snapshot (default options, v0.7.0):

| Metric | Result |
|---|---:|
| Nodes / edges / usage events | 44 / 56 / 7 |
| Built-in queries with ≥ 1 demo finding | 11 / 11 |
| Total demo findings | 42 (critical 13, high 18, medium 11) |
| `AIG-011` unused-grant findings | 20 (12 high wildcard/admin, 8 medium) |
| Least-privilege proposals | 21 (`scope_admin_policy` 1, `remove_unused_actions` 4, `remove_unused_grant` 16; high 13, medium 8) |
| Deterministic rebuild (`--generated-at 2026-12-17T00:00:00Z`) | byte-identical to `examples/demo/snapshot.json` |

Per-query demo finding counts: `AIG-001` 2, `AIG-002` 5, `AIG-003` 2, `AIG-004` 2, `AIG-005` 1, `AIG-006` 5, `AIG-007` 1, `AIG-008` 2, `AIG-009` 1, `AIG-010` 1, `AIG-011` 20.

**Note on the synthetic demo:** all 42 findings are intentional in `examples/demo/` — the demo exists to exercise every query and to document realistic identity failures (public trust, cross-account chaining, dormant admin, unused grants). They are not findings on real infrastructure. The demo inputs are unchanged from v0.6.x; v0.7.0's transitive attribution and time windows leave default demo output byte-identical.

## 2. v0.7 features measured on the synthetic fixtures

```sh
# Multi-hop attribution: demo graph + synthetic agent/workflow usage events
./bin/aig build --github examples/demo/github.json --aws examples/demo/aws.json \
  --k8s examples/demo/k8s.json --usage examples/fixtures/usage-multihop.json \
  --generated-at 2026-12-17T00:00:00Z -o multi.json
./bin/aig analyze multi.json --out json --fail-on none
./bin/aig least-privilege multi.json --out json
./bin/aig analyze multi.json --query AIG-011 --out json --fail-on none --max-hops 1
```

| Scenario | Nodes / edges / usage | Findings | `AIG-011` | Least-privilege proposals |
|---|---|---:|---:|---|
| Demo snapshot (default) | 44 / 56 / 7 | 42 (13 critical, 18 high, 11 medium) | 20 | 21 (1 scope, 4 prune, 16 remove) |
| Multi-hop fixture (`usage-multihop.json`, default `--max-hops 3`) | 43 / 55 / 4 | 45 (13 critical, 16 high, 16 medium) | 18 | 21 (3 scope, 2 prune, 16 remove) |
| Demo snapshot, window `--since 2026-12-16T09:00:00Z --until 2026-12-16T09:10:00Z` | 44 / 56 / 7 (2 in window) | 45 (13 critical, 19 high, 13 medium) | 21 | 21 (3 prune, 18 remove) |
| Demo snapshot, `--until 2026-12-15T00:00:00Z` (before any usage) | 44 / 56 / 0 in window | 27 (13 critical, 6 high, 8 medium) | 0 | 0 |

What changes and why:

- The multi-hop fixture emits usage only for `agent:release-agent` and `workflow:...:release.yml` (no credential/role is named directly). With default `--max-hops 3`, the agent's events are attributed through `uses → assumes → has_policy` to `partner-admin`'s policy and through `uses → assumes → has_policy` to `prod-deploy`'s policy, and the workflow's events through `assumes → has_policy`. That produces three `scope_admin_policy` proposals (wildcards now shown as exercised on `prod-artifacts-bucket`, `prod-config-secret` and `prod-deploy-target`), fewer unused-action findings, and three dormant admin roles + five sensitive credentials with no direct usage (`AIG-008` 3, `AIG-009` 5).
- With `--max-hops 1` on the multi-hop snapshot, the agent/workflow usage is no longer attributed to roles/policies, so `partner-admin`'s wildcard on `prod-config-secret` is reported unused again.
- The 09:00–09:10 window includes the first two demo events (`credential:aws-prod-deploy → role:aws:prod-deploy` and `role:aws:prod-deploy s3:PutObject`); the remaining five (including `partner-admin`'s `s3:GetObject` at 09:21) are excluded, so `partner-admin`'s wildcard on `prod-config-secret` becomes unused and no scoping proposal is produced for it. A window before all usage leaves no usage evidence: `AIG-011` and least-privilege emit nothing, while `AIG-008`/`AIG-009` report all 3 admin roles and 5 sensitive credentials as dormant (13 critical, 6 high, 8 medium = 27 findings).
- Diff of the no-usage rebuild vs the demo snapshot: usage +7, findings +20 / −5, weighted risk score 176 → 242 (+66, increased). Risk weights: critical 10, high 5, medium 2, low 1.

## 3. Importer/collector evidence (synthetic fixtures)

```sh
./bin/aig build --aws-iam examples/fixtures/aws-iam-export.json --generated-at 2026-12-27T00:00:00Z -o aws-iam.json
./bin/aig build --aws-iam examples/fixtures/aws-iam-export.json --github examples/demo/github.json \
  --aws examples/demo/aws.json --usage examples/fixtures/usage-multihop.json --generated-at 2026-12-27T00:00:00Z -o aws-mixed.json
./bin/aig build --github-org examples/fixtures/github-org-export.json --generated-at 2026-12-27T00:00:00Z -o github-org.json
./bin/aig build --vault-policy examples/fixtures/vault-policy.hcl --generated-at 2026-12-27T00:00:00Z -o vault.json
./bin/aig build --gcp-iam examples/fixtures/gcp-iam.json --agent examples/demo/github.json --generated-at 2026-12-27T00:00:00Z -o gcp.json
```

| Fixture build | Result |
|---|---|
| `--aws-iam examples/fixtures/aws-iam-export.json` alone | 9 nodes, 8 edges; 1 finding (`AIG-008` dormant admin `legacy-admin`) |
| `--aws-iam` + demo GitHub + demo AWS + multi-hop usage | 32 nodes, 34 edges, 4 usage events; 16 findings (2 high, 14 medium; `AIG-011` 11, `AIG-009` 5, `AIG-008` 1) |
| `--github-org examples/fixtures/github-org-export.json` alone | 7 nodes (1 Credential, 4 Identity, 2 Resource), 5 edges, 0 usage |
| `--vault-policy examples/fixtures/vault-policy.hcl` alone | 5 nodes (1 Policy, 3 Resource, 1 Role), 4 edges (1 `has_policy`, 3 `allows`), 0 usage |
| `--gcp-iam examples/fixtures/gcp-iam.json` + demo agent manifest | 34 nodes, 33 edges; 6 findings (1 high `AIG-002` — `release-agent → release.yml → assumes (workload identity) → ci-deploy service account → secretAccessor policy → prod-db-password`, 5 medium `AIG-009` for the unused demo credentials) |
| `--github-org` + usage from team/user/deploy key (CLI test `TestCollectGitHubAndBuildAnalyzeCLI`) | 3 `AIG-011` findings (deploy key `repo:write` unused, team `repo:admin` unused, user `bob` `repo:read` unused; user `alice` fully exercised), 4 least-privilege proposals |
| `--vault-policy` HCL + usage from a credential mapped to the Vault role (CLI test) | wildcard path `secret/data/ci/*` exercised (no finding); `deploy-token` path all 4 actions unused; `sys/policies/acl/*` all 3 unused (sudo → high) |

Every snapshot built from these fixtures is validated against `schemas/agent-identity-graph.v1.schema.json` in `go test ./...` (`cmd/aig`: `TestFixtureBuildsValidateAgainstSchema`).

## 4. Engine micro-benchmarks

```sh
go test ./internal/analyze/ ./internal/grants/ -run xxx -bench . -benchtime 300x
```

Measured output (`goos: windows`, `goarch: amd64`, `cpu: 13th Gen Intel(R) Core(TM) i9-13900H`):

```text
pkg: github.com/Amirhosseing/agent-identity-graph/internal/analyze
BenchmarkRunDemo-20                     300    580338 ns/op   328235 B/op   2311 allocs/op
BenchmarkRunDemoWindowed-20             300    631665 ns/op   337502 B/op   2387 allocs/op
BenchmarkRunAIG011MaxHops/hops=1-20     300    177167 ns/op   101869 B/op    961 allocs/op
BenchmarkRunAIG011MaxHops/hops=3-20     300    209156 ns/op   118554 B/op   1099 allocs/op
BenchmarkRunAIG011MaxHops/hops=10-20    300    170098 ns/op   118636 B/op   1099 allocs/op

pkg: github.com/Amirhosseing/agent-identity-graph/internal/grants
BenchmarkPrincipalsWith/hops=1-20       300      2068 ns/op      200 B/op      3 allocs/op
BenchmarkPrincipalsWith/hops=3-20       300      7661 ns/op     1296 B/op     15 allocs/op
BenchmarkPrincipalsWith/hops=10-20      300      9988 ns/op     1296 B/op     15 allocs/op
BenchmarkEvaluateWith-20                300     14198 ns/op     1704 B/op     26 allocs/op
BenchmarkFilterUsage-20                 300     56103 ns/op    48848 B/op     10 allocs/op
```

Interpretation (honest):

- Running all 11 queries on the 44-node demo takes well under a millisecond of engine time (~0.6 ms including allocations). The single-shot `-benchtime 300x` numbers are noisy at this scale; the relative shape (attribution with `hops=3` is a few microseconds on the synthetic 250-node layered graph used by `internal/grants/bench_test.go`) is the useful signal.
- `hops=10` does not cost more than `hops=3` on these graphs because the breadth-first walk reaches every reachable principal in 2–3 hops and stops on an empty frontier; the hop cap is a safety bound, not a typical cost.
- `FilterUsage` allocates a filtered copy of the usage slice (~56 µs for the 1,250-event synthetic graph: 50 policies × 5 resources × 5 observed actions).

## 5. Whole-process timings on Windows (wall clock, 5 runs)

Measured with `bin/aig.exe` (v0.7.0) on the synthetic demo snapshot; medians of 5 runs after one warm-up. These are dominated by process startup.

| Command | Median | Runs (ms) |
|---|---:|---|
| `build` demo inputs (5 sources) | 136 ms | 144, 120, 115, 136, 137 |
| `analyze --out json` | 134 ms | 122, 123, 134, 136, 140 |
| `analyze --out sarif` | 125 ms | 129, 138, 125, 117, 109 |
| `analyze --out html` | 102 ms | 114, 102, 108, 99, 102 |
| `analyze --out json --since ... --until ...` | 110 ms | 110, 111, 105, 118, 102 |
| `least-privilege --out json` | 98 ms | 105, 99, 95, 92, 98 |
| `least-privilege --out terraform` | 104 ms | 119, 107, 104, 97, 102 |
| `diff --out json` | 97 ms | 93, 96, 101, 97, 101 |
| `export --format cypher` | 94 ms | 94, 91, 94, 110, 92 |
| `snapshot inspect --json` | 94 ms | 89, 67, 102, 98, 94 |

## 6. Collector tests are offline

Collector tests (`internal/collect/aws_test.go`, `github_test.go`, `cmd/aig/trackc_test.go`) use `net/http/httptest` servers only; no test contacts AWS or GitHub. They assert the SigV4 `Authorization` header shape and signature (plus the published AWS `get-vanilla` known-answer vector), pagination via `IsTruncated`/`Marker` and `Link` headers, XML/JSON error handling, request budgets, pagination caps and that credentials never appear in exports, errors or CLI output.

## Limits of this evidence

- Everything here is on synthetic data from this repository; no real cloud account, real GitHub organization or external user was measured.
- Whole-process timings are Windows-specific and include interpreter/loader startup; other OSes will differ.
- The demo findings are intentionally planted; this document does not claim detection efficacy on real environments.

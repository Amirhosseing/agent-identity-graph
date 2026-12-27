# Contributing to Agent Identity Graph

Thanks for helping improve blast-radius analysis for AI agents and non-human identities.

## Ways to contribute

- New read-only importers (Entra ID/Okta, CloudTrail JSONL) or collectors (users/groups/access keys, Actions secrets), following the `--aws-iam` / `--github-org` / `--vault-policy` / `--gcp-iam` pattern.
- New built-in path queries with clear remediation and false-positive notes.
- Improved IAM/Kubernetes/Vault/GCP semantics (conditions, deny statements, permission boundaries, resource policies).
- Report formats, Rego policies, demo scenarios, docs and tests.
- Bug reports with sanitized synthetic exports. **Never attach real snapshots, collector exports, ARNs, account IDs, tokens or keys.**

## Development setup

Requires Go 1.27.5+ (no third-party Go dependencies).

```sh
git clone https://github.com/Amirhosseing/agent-identity-graph.git
cd agent-identity-graph

go test ./...
go vet ./...
go run ./cmd/aig doctor
```

`go test ./...` also runs the snapshot schema validation (`internal/schemacheck` validates `examples/demo/snapshot.json` against `schemas/agent-identity-graph.v1.schema.json` and exercises the validator). Release SBOMs and `checksums.txt` are produced by the stdlib-only `scripts/make-sbom.py`; run it locally against a `dist/` directory with:

```sh
python3 scripts/make-sbom.py --dist dist --tool "Agent Identity Graph" --version 0.7.0
```

Optional: OPA 1.23+ for the Rego policy pack:

```sh
opa eval -d policies/aig.rego -i examples/demo/snapshot.json 'data.aig.violations' --format pretty
```

## Adding an importer

1. Add a new file in `internal/importer/` with strict JSON decoding (`decodeStrict`) and explicit structs with `json` tags.
2. Use canonical node IDs (`docs/input-formats.md`). Do not invent new ID shapes without updating the docs.
3. Create nodes before edges, or use `ensureRole`/`ensureResource`/`ensureCredential` placeholders.
4. If the importer needs cross-import resolution, add an expansion step in `Graph.Finalize` or resolve in a post-pass; usage is imported last.
5. Add unit tests for:
   - expected nodes/edges and flags
   - placeholder merge with another importer
   - strict-decode rejection of unknown fields
   - malformed/missing required fields
6. Add a synthetic example under `examples/demo/` and rebuild the demo snapshot so `aig doctor` and query tests cover it. Importer formats that are not part of the demo (like `--aws-iam`, `--github-org`, `--vault-policy`, `--gcp-iam`) get a synthetic fixture under `examples/fixtures/` plus an importer unit test and a CLI test in `cmd/aig/trackc_test.go` (including schema validation of a built snapshot).
7. Document the schema and the exact graph mapping in `docs/input-formats.md`.

## Adding a collector

1. Add a file in `internal/collect/` that performs read-only API calls only, with bounded pagination, a total request budget, a response size cap, an HTTP client timeout and an overall context timeout.
2. Read credentials only from environment variables (or explicit options populated from them). Never print, log or write credentials; error messages must not include request headers.
3. Emit a versioned export document (`<name>-export/v1`) with a matching strict importer (`decodeStrict` + schema check) and wire it into `aig build` and `aig collect`.
4. Tests must be fully offline: use `net/http/httptest` servers and assert request shapes (SigV4 scope/signature, GET-only, pagination markers, headers), error handling (XML/JSON errors, 401/403/404, budget exhaustion, pagination caps) and that secrets never appear in output or errors.
5. Document flags, API calls, bounds and credentials in README and `docs/input-formats.md`, and add the threat-model entry in `docs/threat-model.md` and `SECURITY.md`.

## Usage attribution and time windows

- `internal/grants` owns attribution: `PrincipalsWith(g, source, opts)` walks incoming `maps_to`, `assumes`, `has_policy`, `has_credential`, `uses_identity`, `bound_to`, `uses` edges breadth-first up to `opts.MaxHops` (default 3, max 10). `can_assume` is intentionally excluded. `Options{Since, Until}` are inclusive RFC3339 bounds; `FilterUsage` drops out-of-window events.
- `analyze.RunWithOptions` and `leastpriv.BuildWithOptions` must stay in sync; default output (`Run`, `Build`) must remain byte-identical unless the change is intentional and documented.
- New delegation edge types must be added to `AttributionEdgeTypes()` with a test proving usage flows through them (and a test proving trust edges do not).

## Adding a query

1. Add a `Query` entry in `internal/analyze/queries.go` and implement `queryX`.
2. Register it in `queryList` and `runQuery`.
3. Follow the query rules:
   - start nodes and goal predicate must be explicit
   - severity must follow the existing scale
   - every finding must have summary, explanation, remediation and tags
   - document false-positive cases
   - avoid unbounded traversal; use `findPaths` with a bounded depth and path cap
4. Extend the demo so the query fires at least once (`aig doctor` fails otherwise).
5. Update exact count assertions in `internal/analyze/analyze_test.go`, `internal/report/report_test.go` and `cmd/aig/main_test.go`.
6. Update `docs/queries.md`, the README query table and the demo numbers.

## Modifying the graph or snapshot format

- Backward-incompatible changes to `agent-identity-graph/v1` require a schema version bump and migration notes.
- Keep snapshot serialization deterministic: sort nodes, edges, usage and sources; never emit map-ordered output.
- Any new node/edge type must be documented in `docs/graph-model.md`, added to the enums in `schemas/agent-identity-graph.v1.schema.json`, and covered by the schema tests (additive optional fields only within `v1`).
- Unknown fields in snapshot loading must remain rejected (the schema mirrors this with `additionalProperties: false`).
- Changing the SBOM/checksum or release-signing steps? Keep `scripts/make-sbom.py` stdlib-only and deterministic (sorted components, `sort_keys=True`, fixed timestamp via `--timestamp` or `SOURCE_DATE_EPOCH`).

## Code style

- `gofmt -w cmd internal` and `go vet ./...` before committing.
- Prefer the standard library; adding a runtime dependency requires a clear justification in the PR.
- Keep functions small and deterministic; avoid time, randomness and map-order in outputs.
- Conventional commit prefixes are encouraged: `feat(importer):`, `feat(query):`, `fix(analyze):`, `docs:`, `test:`, `ci:`.

## Demo snapshot

`examples/demo/snapshot.json` is generated, not hand-edited. Rebuild it after importer/query changes:

```sh
go run ./cmd/aig build \
  --github examples/demo/github.json \
  --aws examples/demo/aws.json \
  --k8s examples/demo/k8s.json \
  --agent-preflight examples/demo/agent-preflight-report.json \
  --usage examples/demo/usage.json \
  --generated-at 2026-12-17T00:00:00Z \
  -o examples/demo/snapshot.json
```

If you add files, document them in `examples/demo` and the README table.

## Pull request checklist

- [ ] `go test ./...` passes (includes `internal/schemacheck` snapshot schema validation and the fixture-build schema contract test in `cmd/aig/trackc_test.go`).
- [ ] `go vet ./...` passes.
- [ ] `go run ./cmd/aig doctor` passes with 11/11 demo query coverage.
- [ ] Snapshot format changes update `schemas/agent-identity-graph.v1.schema.json` and `schemas/README.md`; script changes keep `scripts/make-sbom.py` deterministic.
- [ ] Demo snapshot rebuilt deterministically if inputs/importers changed. Demo counts (44 nodes, 56 edges, 7 usage events, 42 findings, 21 least-privilege proposals) stay unchanged unless the demo inputs change; attribution/window changes must keep the default outputs identical.
- [ ] Collector changes keep tests offline (`httptest`), read-only, bounded and free of credential logging.
- [ ] Docs updated (input formats, graph model, queries, threat model, README, CHANGELOG, SECURITY).
- [ ] No real account IDs, ARNs, tokens, keys, customer data, collector exports or private snapshots in the PR.
- [ ] PR description explains the risk/modeling change, false positives and how tests prove it.

## Community expectations

Be precise, be kind, and critique models and evidence rather than people. Identity graphs are simplifications of complex cloud semantics; reviewers should state assumptions explicitly.

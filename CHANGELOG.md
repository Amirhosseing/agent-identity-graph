# Changelog

All notable changes to Agent Identity Graph are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Repository CODEOWNERS, issue/PR templates and CITATION.cff.

## [0.7.0] - 2026-12-27

### Added

- **Read-only live AWS IAM collector** `aig collect aws [--region R] [--endpoint URL] [--environment E] [--owner O] [--max-pages N] [--max-requests N] [--timeout D] [-o FILE]`: stdlib-only AWS Signature Version 4 client (`AWS4-HMAC-SHA256`, region/service `iam`), credentials read only from `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and optional `AWS_SESSION_TOKEN` (region from `--region`, `AWS_REGION`, `AWS_DEFAULT_REGION`, else `us-east-1`). Calls only `ListRoles`, `GetRole`, `ListRolePolicies`, `GetRolePolicy`, `ListAttachedRolePolicies`, `GetPolicy`, `GetPolicyVersion`, `ListOpenIDConnectProviders` and `GetOpenIDConnectProvider`. Emits `aws-iam-export/v1` (account, roles with trust policy + inline + attached managed policies, OIDC providers) with bounded `IsTruncated`/`Marker` pagination, request budget, 8 MiB response cap, repeated-marker loop detection and XML error parsing (code, message, request ID). Credentials are never printed or written to exports; managed policy documents are fetched once and cached per ARN.
- **AWS IAM collector importer** `aig build --aws-iam FILE` (repeatable): adds the AWS account (`identity:aws:account:<id>`), OIDC providers (`identity:aws:oidc:<slug(url)>`), roles, `can_assume` trust edges (including OIDC provider → role and public/account/role/service/federated principals, same semantics as `--aws`), inline and attached policies (`Role -[has_policy]-> Policy`, `Policy -[allows]-> Resource`, `"*"` resources expanded by `Finalize` across AWS resources in the graph).
- **Read-only live GitHub org collector** `aig collect github --org NAME [--api-url URL] [--max-pages N] [--max-repos N] [--max-requests N] [--timeout D] [-o FILE]`: GET-only requests to `/orgs/{org}/repos`, `/orgs/{org}/teams`, `/orgs/{org}/teams/{team}/repos`, `/repos/{org}/{repo}/keys` and `/repos/{org}/{repo}/collaborators` with token only from `GITHUB_TOKEN`/`GH_TOKEN`. Bounded `Link` pagination, repository cap, request budget, 8 MiB response cap; 403/404 on teams, deploy keys or collaborators degrades to a warning while 401, rate-limit exhaustion and other errors abort. Emits `github-org-export/v1`; deploy-key material is never copied into the export.
- **GitHub org importer** `aig build --github-org FILE` (repeatable): repositories → `Resource resource:github:<org>/<repo>` (`resource_type: "repository"`, merged with an existing `--github` repository node when present), teams → `Identity` (`kind: "GitHubTeam"`) with `grants` edges to repositories (permission → `repo:read|write|admin` actions and flags), deploy keys → `Credential` (`kind: "deploy-key"`, sensitive) with `grants` edges (`repo:read` for read-only keys, `repo:write` + `repo:read` otherwise), collaborators → `Identity` (`GitHubUser`/`GitHubBot`) with `grants` edges.
- **Transitive, bounded usage attribution** for `AIG-011` and `aig least-privilege`: attributed principals for a grant are the grant source plus every node reaching it through at most `--max-hops N` attribution edges (`maps_to`, `assumes`, `has_policy`, `has_credential`, `uses_identity`, `bound_to`, `uses`), traversed breadth-first in reverse, cycle-safe, default 3, valid 1–10 (`1` = direct only). `can_assume` trust edges are deliberately not attribution edges. `internal/grants` gains `Options{Since, Until, MaxHops}`, `PrincipalsWith`, `ObservedActionsWith`, `EvaluateWith`, `FilterUsage`, `PrincipalUsageCountWith` and `AttributionEdgeTypes`.
- **Time-window filtering** `--since RFC3339` / `--until RFC3339` (inclusive) on `aig analyze` and `aig least-privilege` (and `analyze.Options` / `leastpriv.BuildWithOptions` in Go): `AIG-008`, `AIG-009` and `AIG-011` and least-privilege proposals consider only in-window usage events; events with an empty or unparseable timestamp are excluded once a window is set; an empty window behaves like a snapshot without usage. Invalid timestamps, `since > until` and out-of-range hop counts fail with a clear error.
- **Additive output metadata:** `aig analyze --out json` adds `usage_since`, `usage_until` (when a window is set) and `max_hops` (when non-default) via `report.BuildWithOptions`; `aig least-privilege --out json` adds `attribution: {since, until, max_hops}` when non-default and counts only in-window usage events; Terraform output gains a `# attribution: ...` header line when non-default. Default outputs are unchanged.
- **HashiCorp Vault policy importer** `aig build --vault-policy FILE` (repeatable): accepts Vault policy text (`path "<pattern>" { capabilities = [...] }`, `#`/`//` comments, `+`/`-` path prefixes), a JSON `{"name","policy"}` object, or JSON `{"policies":[...]}` / array. Each policy becomes `role:vault:<slug>` + `policy:vault:<slug>`; each path becomes `resource:vault:<slug>` with `allows` edges carrying the capabilities (`read`/`list` → read, `create`/`update`/`patch`/`delete` → write, `sudo` → admin+write, `deny` skipped). Malformed policies fail with a line/offset error.
- **GCP IAM importer** `aig build --gcp-iam FILE` (repeatable, `gcp-iam-export/v1`): project resource, service accounts (`identity:gcp:<slug(email)>`), Workload Identity Federation bindings (principal → service account `assumes` edge with conditions; principal may be an existing node, a canonical `workflow:`/`agent:`/`credential:`/`role:` ID from another importer, or synthesized), IAM policy bindings (one policy per role, `Identity -[has_policy]-> Policy`, `Policy -[allows]-> Resource` or the project; well-known predefined roles mapped to synthetic actions), and explicit `grants`.
- Synthetic fixtures under `examples/fixtures/` (`aws-iam-export.json`, `github-org-export.json`, `vault-policy.hcl`, `vault-policies.json`, `gcp-iam.json`, `usage-multihop.json`).
- Tests: offline `httptest` collector tests (SigV4 `Authorization` header shape and independent signature verification, the published AWS `get-vanilla` known-answer vector, pagination via `IsTruncated`/`Marker` and `Link`, XML/JSON error handling, request budgets, pagination caps, loop detection, token/secret non-leakage), importer unit tests, CLI tests (`collect aws|github` → `build --aws-iam|--github-org` → `analyze`/`export`, `--vault-policy`, `--gcp-iam`, windowed/hop-bounded `analyze` and `least-privilege`), schema contract test validating snapshots built from every fixture, and Go benchmarks in `internal/analyze` and `internal/grants`.
- Documentation: `docs/benchmark.md` (reproducible method and measured results on synthetic fixtures), `docs/comparison.md` (what `aig` does and does not replace), README Documentation index, and updated README, `docs/input-formats.md` (exact mappings for all new formats), `docs/graph-model.md`, `docs/queries.md`, `docs/threat-model.md`, `SECURITY.md`, `CONTRIBUTING.md`, `schemas/README.md`.

### Changed

- `model.ActionFlags`: the verbs `admin` and `owner` now also set the `admin` flag (GitHub `repo:admin`, GCP `gcp:owner`), and `access` is a read verb (`secretmanager.versions.access`). Existing demo classifications are unchanged (demo counts remain 42 findings and 21 proposals).
- `AIG-011` explanations now state the hop bound and the usage window (when set); `AIG-011` query description and `aig queries` text mention transitive attribution and time windows.
- `aig analyze` and `aig least-privilege` help text and `aig collect` usage list the new collectors and flags.
- Demo snapshot inputs and default outputs are unchanged (44 nodes, 56 edges, 7 usage events, 11/11 query coverage, 42 findings, 21 least-privilege proposals).
- Version bump to `0.7.0` (`internal/version`, `cmd/aig` version test, `scripts/build-release.sh` default, README status/docs); `schemas/agent-identity-graph.v1.schema.json` description notes that v0.7 importers are additive and reuse existing node/edge types.
- Distribution packaging: added a Homebrew formula (`Formula/aig.rb`, class `Aig`), a Scoop manifest (`bucket/aig.json`) and a winget singleton manifest (`packaging/winget/Amirhosseing.Aig.yaml`, PackageIdentifier `Amirhosseing.Aig`, manual submission) pinned to the v0.6.1 release assets and `checksums.txt` hashes. `scripts/update_packaging.py` (stdlib only) refreshes version, URLs, extract directory and SHA-256 hashes in all three manifests; the release workflow now runs it after publishing and commits any changes to `main` as `github-actions[bot]`. README adds an Install section with Homebrew, Scoop and `go install` instructions; packaging details live in `packaging/README.md`.

### Fixed

- `internal/drift` risk-delta test now exercises transitive attribution: an `agent:a` usage event counts for `policy:p` through `uses → has_policy` (2 hops), while an unrelated identity's usage does not, and a `can_assume` trust edge never attributes usage.
- `go.mod` remains dependency-free (standard library only); AWS SigV4 and the GitHub REST client are implemented with `crypto/hmac`, `crypto/sha256`, `net/http` and `encoding/xml`/`encoding/json`.

### Planned

- Entra ID/Okta and CloudTrail JSONL import; AWS IAM users/groups/access keys and GitHub Actions secrets/workflow files in the collectors.
- Optional PostgreSQL snapshot store and live Neo4j synchronization; change-aware drift over historical snapshots.
- Permission boundaries/SCPs, resource policies and condition satisfiability in IAM evaluation.

## [0.6.1] - 2026-12-26

### Added

- CycloneDX 1.5 SBOM (`<archive>.cdx.json`) for every release archive, generated deterministically by the stdlib-only `scripts/make-sbom.py` (`agentsec-make-sbom` 1.0.0), which hashes every archive member and rewrites `checksums.txt` to cover archives and SBOMs.
- Keyless Sigstore (cosign) signing of every release archive, SBOM and `checksums.txt` (`*.sigstore.json` bundles), plus pre-publish verification of GitHub build-provenance attestations (`gh attestation verify`) and cosign bundles (`cosign verify-blob`) in the release workflow.
- Published JSON Schema for the canonical snapshot format (`agent-identity-graph/v1`) at `schemas/agent-identity-graph.v1.schema.json` with `schemas/README.md` (versioning/compatibility policy), plus the stdlib-only validator and tests in `internal/schemacheck` that validate the demo snapshot in `go test ./...`.
- CodeQL (Go) and OpenSSF Scorecard workflows (`.github/workflows/codeql.yml`, `.github/workflows/scorecard.yml`), SHA-pinned and running on schedule, push and pull request/manual triggers.
- CI reliability: macOS test runner pinned to `macos-15-intel` (single macOS job, `fail-fast: false`), workflow-level concurrency to cancel superseded runs, and explicit job timeouts (20 minutes for the test matrix, 30 for the demo job).

### Changed

- Release workflow now attests every archive, SBOM and `checksums.txt` with GitHub build provenance (`actions/attest-build-provenance`, keyless OIDC) and signs them with cosign; this is active for `v0.6.1` and later releases. Verify with `gh attestation verify <archive> --repo Amirhosseing/agent-identity-graph` and the `cosign verify-blob` commands in the README "Verifying releases" section.
- Version bump to `0.6.1` (`internal/version`, `cmd/aig` version test, `scripts/build-release.sh` default, README status/docs); README, SECURITY and CONTRIBUTING updated for release verification, the published schema and the new workflows.

## [0.6.0] - 2026-12-22

### Added

- Snapshot drift command `aig diff <old.json> <new.json>`: deterministic text and JSON (`agent-identity-graph.drift/v1`) reports comparing added/removed/changed nodes (including `attributes.*`), added/removed/changed edges, added/removed usage events (multiset) and the analysis risk delta (added/removed findings, severity changes, per-severity counts and weighted risk score `critical=10, high=5, medium=2, low=1` with `increased|decreased|unchanged` direction). Provenance-only fields (`generated_at`, `sources`, node/edge `source`) are excluded from node/edge change detection. `--out text|json`, `--output/-o`, `--fail-on-drift` (exit 2 on node/edge/usage/finding drift) and `--fail-on-risk` (exit 2 when weighted risk increased).
- Built-in query `AIG-011` — "Granted permission is never used": when usage events exist, flags `Credential -[grants]-> Resource` and `Policy -[allows]-> Resource` actions never exercised by the grant's owning principals on that target resource. Policy owners include attached roles and credentials that `maps_to` those roles (one-hop attribution). Severity medium for explicit actions, high for administrative/wildcard grants; findings carry `unused: true`, `unused_actions`, and deterministic path/explanation/remediation.
- Least-privilege proposals command `aig least-privilege <snapshot> [--out terraform|json]` (`--output/-o`, optional `--public-key`/`--sig` verification): deterministic proposal IDs (`LP-<8 hex>`), severity and rationale for `scope_admin_policy` (replace exercised wildcard/admin grants with actions observed in usage on that resource), `remove_unused_actions` (prune unused actions, keep observed ones) and `remove_unused_grant` (remove unused grants/actions). JSON schema `agent-identity-graph.least-privilege/v1`; Terraform HCL output contains commented proposal details, escaped replacement `aws_iam_policy` resources rebuilt from all remaining policy grants with unique `Sid`s, and manual-review comment blocks for credential grants and non-AWS RBAC. No cloud calls, no `terraform` execution, no proposals when usage events are absent.
- Shared `internal/grants` usage-attribution helpers and new `internal/drift`, `internal/leastpriv` packages with unit and CLI tests; demo coverage updated to 11/11 queries and 42 findings (13 critical, 18 high, 11 medium) including 20 `AIG-011` findings and 21 demo least-privilege proposals.

### Changed

- README, query/format/graph-model/threat-model docs and roadmap updated for v0.6.0; demo snapshot inputs are unchanged (44 nodes, 56 edges, 7 usage events).
- CI demo job adds drift and least-privilege smoke checks; GitHub Actions in CI/release workflows are pinned to commit SHAs.

## [0.5.0] - 2026-12-17

### Added

- Detached signing for exports: `aig export ... -o FILE --sign-key PRIVATE [--signed-at RFC3339]` writes `FILE.sig` in `aig.file-signature/v1` (key ID, file name, SHA-256, Ed25519 signature over a domain-separated digest). Uses the same Ed25519 keys as snapshot signing; requires `--output FILE`. Combined with `--public-key`/`--sig`, the snapshot is verified before export and the export can be signed for downstream consumers.
- `snapshot.SignBytes`/`VerifyBytes`/`WriteFileSignature` helpers and CLI tests for signed export files, tampering detection and usage errors.

## [0.4.0] - 2026-12-17

### Added

- Read-only Kubernetes collector `aig collect k8s`: GET-only requests to the Kubernetes API for ClusterRoles, Roles, ClusterRoleBindings, RoleBindings and ServiceAccounts, emitted in the existing `--k8s` export schema. Supports `--api-url`, `--token`, `--token-file` (default in-cluster service account token when present), `--ca-cert`, cluster/environment/owner labels and bounded pagination (5 pages per list). No writes and no cloud credentials.
- Automatic URL correlation in the MCPMap importer: when an external MCPMap asset URL exactly matches the `url` attribute of an existing internal `MCPServer`/`Agent` node (trailing slash/case-insensitive normalized), MCPMap exposure and parsed metadata are merged onto the internal node (`mcpmap_correlated: true`, `internet_exposed` for reachable assets) and tools/edges attach to it. Unmatched assets keep separate `mcpmap-`-prefixed nodes.
- Collector and importer tests: RBAC mapping/sorting/authorization header/error paths, CLI collect → build → Cypher export, URL correlation vs unmatched separation, collision safety.

## [0.3.0] - 2026-12-17

### Added

- MCPMap inventory importer (`aig build --mcpmap FILE`, repeatable; schema `mcpmap.inventory/v1`): external MCP servers plus their discovered tools (with read-only/destructive hints and `exposes` edges), A2A agents (skills, security schemes) and OAuth metadata resources. Reachable MCPMap assets are marked `internet_exposed`; imported nodes use `mcpmap-`-prefixed IDs so external endpoints are not silently merged with internal nodes that share a display name.
- Importer and CLI tests covering node/edge/attribute mapping, candidate vs reachable exposure, collision safety with an internal `mcp:docs` node, schema/JSON errors, and `aig build --mcpmap` + Cypher export integration.

## [0.2.0] - 2026-12-17

### Added

- `aig export <snapshot> --format cypher` (alias `neo4j`): deterministic, idempotent Neo4j Cypher script with `MERGE` for every node (typed labels), relationship (upper-snake-case types), usage-event nodes, node/edge properties, proper Cypher string escaping and sorted output for stable diffs.
- `aig export --format json`: canonical snapshot JSON re-emission; both formats accept `--public-key`/`--sig` to verify the snapshot before export.
- Unit, demo-snapshot and CLI tests for Cypher counts (44 nodes, 56 relationships, 7 usage events), escaping, determinism, file output and invalid usage.

## [0.1.0] - 2026-12-17

Initial alpha release.

### Added

- Offline Go CLI `aig` with `build`, `analyze`, `queries`, `explain`, `snapshot` (`keygen`, `sign`, `verify`, `hash`, `inspect`), `doctor` and `version`.
- Directed, typed graph model for agents, MCP servers, tools, credentials, identities, roles, policies, resources, workflows and clusters.
- Strict, read-only JSON importers:
  - GitHub/agent manifest exports (`--github`, `--agent`)
  - AWS IAM export with trust policies, permission policies and resources (`--aws`)
  - Kubernetes RBAC export (`--k8s`)
  - `agent-preflight` JSON reports (`--agent-preflight`)
  - usage events JSON/JSONL (`--usage`) with ARN/role/name resolution
- Wildcard policy expansion scoped by cloud provider and Kubernetes cluster.
- 10 built-in path queries (`AIG-001` … `AIG-010`) with explanations, remediation, tags, deterministic finding IDs and shortest-path deduplication.
- Deterministic snapshot format (`agent-identity-graph/v1`) with strict loading validation.
- Detached Ed25519 snapshot signing/verification; `analyze --public-key` verifies before analysis.
- Reports in text, JSON, SARIF 2.1.0, Markdown and self-contained HTML.
- External OPA policy pack `policies/aig.rego`.
- Demo scenario under `examples/demo/`: 44 nodes, 56 edges, 7 usage events, 22 findings, 10/10 query coverage.
- CI workflow, unit/integration/CLI tests, documentation (input formats, graph model, queries, threat model).

### Known limitations

- Inputs are exports; no live cloud API calls.
- IAM/Kubernetes evaluation is simplified (no Deny/NotAction/SCPs/permission boundaries/condition solving).
- No persistent server, live Neo4j/PostgreSQL store or multi-user web UI in this release; Neo4j import is via an exported Cypher script.
- Usage attribution is direct (principal-only), not transitive.

[Unreleased]: https://github.com/Amirhosseing/agent-identity-graph/compare/v0.7.0...HEAD
[0.7.0]: https://github.com/Amirhosseing/agent-identity-graph/releases/tag/v0.7.0
[0.6.1]: https://github.com/Amirhosseing/agent-identity-graph/releases/tag/v0.6.1
[0.6.0]: https://github.com/Amirhosseing/agent-identity-graph/releases/tag/v0.6.0
[0.5.0]: https://github.com/Amirhosseing/agent-identity-graph/releases/tag/v0.5.0
[0.4.0]: https://github.com/Amirhosseing/agent-identity-graph/releases/tag/v0.4.0
[0.3.0]: https://github.com/Amirhosseing/agent-identity-graph/releases/tag/v0.3.0
[0.2.0]: https://github.com/Amirhosseing/agent-identity-graph/releases/tag/v0.2.0
[0.1.0]: https://github.com/Amirhosseing/agent-identity-graph/releases/tag/v0.1.0

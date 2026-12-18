# Changelog

All notable changes to Agent Identity Graph are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Planned

- Live read-only collectors for AWS IAM, GitHub org and Entra/Okta; CloudTrail JSONL import.
- Optional PostgreSQL snapshot store and live Neo4j synchronization.
- Action/resource-level least-privilege diffs and transitive usage attribution.
- GCP IAM, Entra ID/Okta and Vault policy importers.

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

[Unreleased]: https://github.com/Amirhosseing/agent-identity-graph/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/Amirhosseing/agent-identity-graph/releases/tag/v0.5.0
[0.4.0]: https://github.com/Amirhosseing/agent-identity-graph/releases/tag/v0.4.0
[0.3.0]: https://github.com/Amirhosseing/agent-identity-graph/releases/tag/v0.3.0
[0.2.0]: https://github.com/Amirhosseing/agent-identity-graph/releases/tag/v0.2.0
[0.1.0]: https://github.com/Amirhosseing/agent-identity-graph/releases/tag/v0.1.0

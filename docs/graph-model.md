# Graph model and snapshot format

**Snapshot schema:** `agent-identity-graph/v1`

The graph is a directed, typed multigraph stored as a deterministic JSON snapshot. It is intentionally small: no database is required to build, sign, verify or analyze a snapshot.

## Node types

| Type | Meaning | Key fields / attributes |
|---|---|---|
| `Agent` | An AI coding or autonomous agent | `environment`, `owner`, `internet_exposed`, `harness`, `repo` |
| `MCPServer` | A Model Context Protocol server/tool host | `environment`, `internet_exposed`, `transport`, `url`, `auth` |
| `Tool` | A tool exposed by an MCP server | `server`, `read_only`, `write`, `sensitive` |
| `Credential` | A key, token, app credential or OAuth grant | `provider`, `kind`, `scope`, `sensitive`; flags read/write/admin on grants |
| `Identity` | A human/workload/service account, AWS account root, service principal or public principal | `account`, `public`, `constrained`, `kind`, `namespace`, `cluster` |
| `Role` | An assumable or bound role (AWS IAM, Kubernetes Role/ClusterRole) | `provider`, `account`, `admin`, `arn`, `namespace`, `cluster` |
| `Policy` | Permission policy attached to a role | `actions`, `admin`, `wildcard_resources`, `role`, `cluster` |
| `Resource` | A bucket, secret, database, service, config map or placeholder target | `provider`, `environment`, `owner`, `account`, `sensitivity`, `resource_type`, `arn` |
| `Workflow` | CI/CD workflow that can assume roles or use credentials | `repo`, `oidc`, `triggers`, `permissions`, `environment` |
| `Cluster` | Kubernetes cluster | `environment`, `provider: kubernetes` |

Node IDs are canonical strings documented in [input-formats.md](input-formats.md#canonical-node-ids). The same ID from multiple importers is **merged**, not duplicated: missing metadata is filled in, `internet_exposed` is ORed, the higher sensitivity wins, and attributes are merged.

## Edge types

| Edge | Typical source → target | Meaning | Flags/metadata |
|---|---|---|---|
| `uses` | Agent → MCPServer / Workflow | Agent uses a tool host or workflow | evidence |
| `exposes` | MCPServer → Tool | MCP server exposes a tool | `read`, `write` |
| `has_credential` | Agent / MCPServer / Workflow → Credential | Component is configured with the credential | evidence |
| `maps_to` | Credential → Role | Holding the credential yields the role (e.g. AWS access key) | evidence |
| `grants` | Credential / Identity → Resource | Credential, GitHub team/user or deploy key directly grants access to a resource (API token, GitHub App, repository permission) | `actions`, `read`, `write`, `admin` |
| `assumes` | Workflow / Identity → Role or Identity | CI workflow assumes a role; a GCP workload identity impersonates a service account | evidence, `conditions` |
| `uses_identity` | Agent / Workflow → Identity | Workload runs as a service account / identity | evidence |
| `bound_to` | Identity → Role | Kubernetes RBAC binding | evidence |
| `can_assume` | Role / Identity → Role | Trust relationship permits assuming the target role (including OIDC providers → role) | `public`, `conditions` |
| `has_policy` | Role / Identity → Policy | Role has a permission policy; GCP member identity is bound to a role policy | `actions`, `read`, `write`, `admin` |
| `allows` | Policy → Resource | Policy permits actions on a resource (AWS/Kubernetes/Vault/GCP) | `actions`, `read`, `write`, `admin`, `wildcard` |

Edges with identical `(from, type, to)` are merged: actions and conditions are unioned; `read`/`write`/`admin`/`wildcard`/`public` are ORed. An edge is never silently retargeted.

### Action classification

`model.ActionFlags` converts action/verb lists into `(read, write, admin)`:

- `*`, `*:*`, `iam:*`, or any action starting with `*` → **admin, write, read**.
- Service prefix is removed at the last `:`; `s3:GetObject` → `getobject`, `rds:StartExportTask` → `startexporttask`, `repo:admin` → `admin`.
- Write verbs include `admin`, `owner`, `put`, `create`, `update`, `delete`, `write`, `modify`, `attach`, `detach`, `assume`, `passrole`, `invoke`, `send`, `publish`, `set`, `add`, `remove`, `run`, `execute`, `start`, `stop`, `reboot`, `terminate`, `tag`, `untag`, `grant`, `revoke`, `enable`, `disable`, `import`, `restore`, `patch`, `bind`, `escalate`, `impersonate`, `deploy`, `push`, `sign`, `upload`, `post`.
- Matching an administrative verb (`admin`, `owner`) also sets **admin** (for example GitHub `repo:admin` and GCP `gcp:owner`).
- Read verbs include `get`, `list`, `read`, `describe`, `query`, `select`, `scan`, `head`, `view`, `search`, `lookup`, `watch`, `decrypt`, `download`, `pull`, `access` (so `secretmanager.versions.access` is read).
- Unknown actions are classified as **write** (conservative) and not admin.

A role is administrative when its node has `attributes.admin == true` **or** it has a `has_policy` edge with `admin == true` (or its Policy node has `attributes.admin == true`).

### Wildcard expansion

Importers do **not** create an edge for every resource while reading a single file, because other importers may add resources later. Instead, a Policy with resource `"*"` (AWS) or resource `"*"` without `resourceNames` (Kubernetes) is stored with `attributes.wildcard_resources = true`. `Graph.Finalize()` runs after all graph importers and before usage import:

- AWS policy: connects to every `Resource` with `provider == "aws"`.
- Kubernetes policy: connects to every `Resource` with `provider == "kubernetes"` and the same `attributes.cluster`.
- Edges are `Policy -[allows {wildcard:true, actions, read, write, admin}]-> Resource`.

A wildcard admin policy therefore produces one path per reachable production resource. `analyze` keeps one finding per rule/start/target using the shortest path, so five production resources means five `AIG-006` findings, not dozens.

## Built-in query semantics

Queries are bounded cycle-free DFS over outgoing edges (`maxDepth` 4–8 per query), starting from typed nodes. A query stops at the first goal node on each path and records a `Finding` with all path steps.

- **Goal** predicates are defined in `internal/analyze/queries.go`; e.g. `AIG-001` goal is "last node is a Role and `roleIsAdmin`".
- **Edge filters** are used only by `AIG-007`, which follows `can_assume` edges exclusively.
- **Path step** for indices > 0 records the entering edge: type, actions, evidence, and `write`/`admin`/`public` flags.
- **Deduplication** is per `rule_id|start|target`; shortest path wins (ties keep the first deterministically sorted by next node ID).
- **Finding ID** is `rule_id-<8 hex>` where the hex is the first 4 bytes of SHA-256 over `rule_id|nodeID|nodeID|...`. IDs are stable as long as the path nodes are stable.
- **Ordering** is severity (critical → high → medium → low), then rule ID, start, target, finding ID.

`AIG-002` severity is dynamic: `critical` when the target is in `prod`/`production` and sensitivity is `critical`; otherwise `high`. A resource counts as sensitive if `resource_type` contains `secret`/`database`/`key` or sensitivity is `high`/`critical`.

## Snapshot format

```json
{
  "schema": "agent-identity-graph/v1",
  "generated_at": "2026-12-17T00:00:00Z",
  "sources": ["aws:examples/demo/aws.json", "github:examples/demo/github.json"],
  "nodes": [
    {
      "id": "agent:release-agent",
      "type": "Agent",
      "name": "release-agent",
      "provider": "github",
      "environment": "prod",
      "owner": "platform",
      "account": "acme",
      "attributes": {"harness": "claude-code", "repo": "acme/agent-platform"},
      "source": "github:examples/demo/github.json"
    }
  ],
  "edges": [
    {"from": "agent:release-agent", "to": "workflow:acme/agent-platform:release.yml", "type": "uses", "evidence": "agent release-agent uses workflow ...", "source": "github:examples/demo/github.json"}
  ],
  "usage": [
    {"timestamp": "2026-12-16T09:00:00Z", "principal": "credential:aws-prod-deploy", "action": "sts:AssumeRole", "resource": "role:aws:prod-deploy", "source": "usage:examples/demo/usage.json"}
  ]
}
```

Serialization rules:

- Nodes sorted by `id`.
- Edges sorted by `(from, type, to)`.
- Usage sorted by `(timestamp, principal, action, resource)`.
- Sources are deduplicated and sorted.
- JSON is pretty-printed with two spaces and a trailing newline.
- `generated_at` is the only intentionally non-deterministic field; pass `--generated-at` for reproducible snapshots.

`FromSnapshot` validation is strict:

- schema must be `agent-identity-graph/v1`
- every node has a non-empty ID and type; IDs are unique
- every edge endpoint exists and no duplicate `(from, type, to)` edges exist
- usage events have a non-empty `principal`

## Usage semantics

- `aig.UsedPrincipals()` is the set of `usage[].principal` values.
- `IsUsed(id)` checks direct usage only.
- A dormant admin role (`AIG-008`) is a Role where `roleIsAdmin` is true and no in-window usage event names `role.ID` as principal.
- An unused sensitive credential (`AIG-009`) is a Credential with `attributes.sensitive == true` or sensitivity `high+` and no in-window usage event naming `cred.ID` as principal.
- An unused grant (`AIG-011`) is a `Credential -[grants]-> Resource` or `Policy -[allows]-> Resource` edge action never exercised by in-window usage events for the principals **attributed** to its source on that exact target resource. Attribution is transitive and bounded: `grants.PrincipalsWith(g, source, opts)` starts at the source and walks incoming `maps_to`, `assumes`, `has_policy`, `has_credential`, `uses_identity`, `bound_to` and `uses` edges breadth-first up to `opts.MaxHops` (default 3, max 10; each node visited once). `can_assume` is not an attribution edge. See [queries.md](queries.md#aig-011--granted-permission-is-never-used).
- Time windows: `grants.Options{Since, Until}` are inclusive RFC3339 bounds; `grants.FilterUsage` drops out-of-window events (and, when a window is set, events without a parseable timestamp). `analyze.RunWithOptions` and `leastpriv.BuildWithOptions` apply the same options.
- Usage events are not deleted when they reference nodes that do not exist (for example a principal from an unimported account); they simply don't mark any imported node as used. **Limitation:** `AIG-008`/`AIG-009` remain direct principal checks and `diff` risk deltas use default attribution options.

## Snapshot drift and least-privilege outputs

- `aig diff old.json new.json` parses both snapshots with the same strict loader, compares nodes/edges/usage deterministically and runs the built-in queries on both graphs to compute the risk delta. Provenance-only fields (`generated_at`, `sources`, node/edge `source`) are excluded from node/edge change detection. Output schema: `agent-identity-graph.drift/v1` (JSON) or text.
- `aig least-privilege snapshot.json [--out terraform|json] [--since RFC3339] [--until RFC3339] [--max-hops N]` reads the graph and usage events only; it never calls a cloud API or executes Terraform. JSON schema: `agent-identity-graph.least-privilege/v1` with one proposal per affected grant edge (deterministic `LP-<8 hex>` ID, type, severity, rationale, current/keep/remove/observed actions). When non-default attribution options are used, the plan adds an `attribution` object (`since`, `until`, `max_hops`), `usage_events` counts only in-window events, and Terraform output adds a `# attribution: since=... until=... max_hops=...` header. Default output is unchanged. Terraform output rebuilds replacement `aws_iam_policy` resources for affected AWS policies from all remaining grants and emits manual-review comments for credential, GitHub, Vault, GCP and Kubernetes proposals.
- `aig analyze --out json` adds `usage_since`, `usage_until` (when a window is set) and non-default `max_hops` to the `agent-identity-graph.report/v1` document; these fields are omitted by default.

## Snapshot signing

`aig snapshot sign` computes:

```text
snapshot_sha256 = hex(SHA-256(raw snapshot file bytes))
signature       = base64(Ed25519.Sign(private_key, snapshot_sha256 as ASCII bytes))
key_id          = "ed25519:" + hex(SHA-256(public_key)[:8])
```

The detached signature file:

```json
{
  "schema": "agent-identity-graph.signature/v1",
  "algorithm": "ed25519",
  "snapshot_sha256": "…",
  "key_id": "ed25519:…",
  "signature": "…",
  "signed_at": "2026-12-17T01:02:03Z"
}
```

Verification uses the **raw file bytes**, so any change — including whitespace — invalidates the hash and signature. `analyze --public-key` verifies before loading the snapshot. Private keys are PKCS#8 PEM (`PRIVATE KEY`); public keys are PKIX PEM (`PUBLIC KEY`).

## Graph invariants for contributors

1. Importers add nodes **before** adding edges that reference them, or use `ensureRole`/`ensureResource`/`ensureCredential` placeholders that later merge.
2. Node IDs are canonical and deterministic; never include random values, timestamps or session-local indexes.
3. All importers are strict about unknown JSON fields.
4. Reference data as data; never execute or resolve remote content during import.
5. New edges must be documented in the table above and covered by an importer test and at least one demo finding or focused unit test.
6. New queries must state severity, goal predicate, explanation and remediation, and must be added to `analyze.Queries()` plus demo coverage. `aig doctor` requires every query to produce at least one finding on the demo.

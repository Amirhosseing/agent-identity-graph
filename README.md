# Agent Identity Graph (`aig`)

**See what your AI agents can reach — and why.**

Agent Identity Graph maps AI agents, MCP servers, tools, credentials, CI workflows, service accounts, cloud roles, policies and resources into one directed graph, then runs path queries to show administrative reach, secret access, internet-exposed production paths, cross-account trust chains and dormant privilege.

[![CI](https://github.com/Amirhosseing/agent-identity-graph/actions/workflows/ci.yml/badge.svg)](https://github.com/Amirhosseing/agent-identity-graph/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Amirhosseing/agent-identity-graph/badge)](https://scorecard.dev/viewer/?uri=github.com/Amirhosseing/agent-identity-graph)
[![Release](https://img.shields.io/github/v/release/Amirhosseing/agent-identity-graph)](https://github.com/Amirhosseing/agent-identity-graph/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go 1.27.5+](https://img.shields.io/badge/Go-1.27.5%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![Status: alpha](https://img.shields.io/badge/status-alpha-orange.svg)](#project-status)

```text
[CRITICAL] AIG-001  Agent can reach an administrative role
  id: AIG-001-6d0a4041
  path: Agent release-agent --[uses]--> Workflow release.yml --[assumes]--> Role partner-admin
  Agent "release-agent" can reach administrative role "partner-admin"
  why: The graph contains a 2-hop path from agent "release-agent" to role
       "partner-admin", which has an administrative policy (wildcard action
       or iam:*). Any agent, MCP server, workflow or credential on this path
       inherits administrative blast radius.
  fix: Remove the administrative policy from the role, scope permissions to
       the resources the agent actually needs, and rotate any credential on
       the path.
```

## Project status

**Alpha (`v0.6.1`).** The graph builder, read-only importers (including external MCPMap inventories), read-only live Kubernetes RBAC collector, 11 path queries, snapshot drift reports, least-privilege proposals (Terraform/JSON), Ed25519 snapshot signing, Neo4j Cypher export, and text/JSON/SARIF/Markdown/HTML reports are implemented and tested. Release archives ship with CycloneDX SBOMs, GitHub build-provenance attestations and keyless cosign signatures; CodeQL and OpenSSF Scorecard run in CI.

- **44 nodes, 56 edges, 7 usage events** in the included demo snapshot
- **11 / 11 built-in queries** produce explained findings on the demo
- **42 demo findings**: 13 critical, 18 high, 11 medium (includes 20 `AIG-011` unused-grant findings)
- **21 least-privilege proposals** for the demo (1 wildcard scoping, 4 action pruning, 16 unused-grant removals)
- `aig diff` deterministic text/JSON snapshot drift with node/edge/usage changes and risk delta
- Ed25519 snapshot sign/verify, tamper detection and verified analysis
- Unit, integration and CLI tests across importer, model, analysis, report, snapshot, drift, least-privilege and CLI layers

It is intentionally **offline and snapshot-based** in this release: it reads exported JSON, does not call cloud APIs, does not store secrets, and does not run an always-on server. See [Limits and roadmap](#limits-and-roadmap).

## What it does

- **Builds one identity graph** from read-only exports:
  - GitHub/agent manifests (agents, MCP servers, tools, workflows, credentials, grants)
  - AWS IAM (roles, trust policies, permission policies, resources)
  - Kubernetes RBAC (service accounts, roles, bindings, rule resources)
  - agent-preflight JSON reports (scanned agents, discovered MCP servers, findings)
  - MCPMap inventories (`--mcpmap inventory.json`, `mcpmap.inventory/v1`): external MCP servers and tools, A2A agents and OAuth metadata resources, marked `internet_exposed` when MCPMap observed them reachable; entries whose URL exactly matches an existing internal MCP server/agent are correlated onto that node (`mcpmap_correlated: true`) so exposure flows through existing paths
  - Usage events (JSON/JSONL) for granted-vs-used analysis
- **Collects Kubernetes RBAC live, read-only** (`aig collect k8s`): GET-only requests to the Kubernetes API for ClusterRoles, Roles, bindings and ServiceAccounts, emitted as a `--k8s` export; optional bearer token, token file and CA bundle.
- **Expands wildcard policies** into explicit `Policy -> Resource` edges only within the matching provider and cluster scope.
- **Runs 11 built-in path queries** for admin reach, secret reach, internet-exposed production paths, MCP production writes, CI admin, public trust, cross-account role assumption, dormant admin roles, unused sensitive credentials, credential blast radius and unused granted permissions.
- **Explains every finding** with the exact node/edge path, edge-covered actions/flags, why it matters and how to remediate it.
- **Compares granted vs used** access using usage events; identifies dormant admin roles, unused sensitive credentials and granted actions never exercised on their target resource (`AIG-011`).
- **Detects snapshot drift** (`aig diff`): added/removed/changed nodes and edges, added/removed usage events and the resulting finding/risk delta, with `--fail-on-drift` / `--fail-on-risk` CI gates.
- **Generates least-privilege proposals** (`aig least-privilege`): scopes wildcard/admin grants to actions observed in usage, prunes unused actions, and removes unused grants as reviewable Terraform HCL or JSON.
- **Signs and verifies snapshots** with Ed25519, and refuses verified analysis when the snapshot changed.
- **Renders reports** as text, JSON, SARIF 2.1.0, Markdown and self-contained HTML.
- **Treats exported inputs as untrusted data:** no cloud calls, no command execution, no telemetry, and no secrets required.

## Install

```sh
# Homebrew (macOS/Linux; this repository doubles as a tap)
brew tap Amirhosseing/agent-identity-graph https://github.com/Amirhosseing/agent-identity-graph && brew install aig

# Scoop (Windows; this repository doubles as a bucket)
scoop bucket add agent-identity-graph https://github.com/Amirhosseing/agent-identity-graph && scoop install aig

# Go install (any platform with Go 1.27.5+)
go install github.com/Amirhosseing/agent-identity-graph/cmd/aig@latest
```

Prebuilt archives for Linux, macOS and Windows (amd64/arm64) are attached to each [release](https://github.com/Amirhosseing/agent-identity-graph/releases); see [Verifying releases](#verifying-releases) to check hashes, provenance and signatures before use.

**winget (Windows):** a singleton manifest lives at [`packaging/winget/Amirhosseing.Aig.yaml`](packaging/winget/Amirhosseing.Aig.yaml) with PackageIdentifier `Amirhosseing.Aig` (portable `aig` alias). The release workflow refreshes it from the release `checksums.txt`; **submission to [microsoft/winget-pkgs](https://github.com/microsoft/winget-pkgs) is manual**, so `winget install Amirhosseing.Aig` becomes available only after that PR is merged. See [`packaging/README.md`](packaging/README.md) for packaging details.

## Quick start

Requires Go 1.27.5+.

```sh
git clone https://github.com/Amirhosseing/agent-identity-graph.git
cd agent-identity-graph

# Build
go build -o bin/aig ./cmd/aig

# Validate the repo, demo snapshot and query coverage
./bin/aig doctor

# Run unit/integration tests
go test ./...

# Build the demo snapshot yourself (deterministic output)
./bin/aig build \
  --github examples/demo/github.json \
  --aws examples/demo/aws.json \
  --k8s examples/demo/k8s.json \
  --agent-preflight examples/demo/agent-preflight-report.json \
  --usage examples/demo/usage.json \
  --generated-at 2026-12-17T00:00:00Z \
  -o snapshot.json

# Analyze
./bin/aig analyze snapshot.json --fail-on none
./bin/aig analyze snapshot.json --out html --output report.html --fail-on none
./bin/aig analyze snapshot.json --out sarif --output aig.sarif --fail-on high

# Explain one finding (IDs come from analyze --out json)
./bin/aig explain snapshot.json AIG-001-6d0a4041

# Compare two snapshots (drift + risk delta); gates exit 2
./bin/aig diff old-snapshot.json snapshot.json --out json --fail-on-drift

# Generate reviewable least-privilege proposals (Terraform HCL or JSON)
./bin/aig least-privilege snapshot.json --out terraform --output proposals.tf
./bin/aig least-privilege snapshot.json --out json --output proposals.json
```

On Windows PowerShell, use `.\bin\aig.exe`.

Inspect the demo case inputs in [`examples/demo/`](examples/demo/):

| File | Purpose |
|---|---|
| [github.json](examples/demo/github.json) | Org `acme`, three agents, two MCP servers, CI workflows, credentials and grants |
| [aws.json](examples/demo/aws.json) | Two AWS accounts, five roles, trust policies, permission policies and resources |
| [k8s.json](examples/demo/k8s.json) | Production cluster, release-agent service account, namespace admin role |
| [agent-preflight-report.json](examples/demo/agent-preflight-report.json) | Agent/MCP configuration findings from `agent-preflight` |
| [usage.json](examples/demo/usage.json) | Seven observed access events used for dormant/unused analysis |
| [snapshot.json](examples/demo/snapshot.json) | Deterministic built snapshot committed for docs, tests, schema validation and `aig doctor` |

## Verifying releases

Each GitHub release publishes five platform archives (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`), a CycloneDX 1.5 SBOM per archive (`aig_<version>_<os>_<arch>.cdx.json`), `checksums.txt`, GitHub build-provenance attestations and keyless Sigstore (cosign) signature bundles (`*.sigstore.json`). Provenance and cosign bundles cover the archives, the SBOMs and `checksums.txt`; the release workflow verifies every artifact before it is published.

```sh
# 1. Check archive and SBOM hashes
sha256sum -c checksums.txt --ignore-missing

# 2. Verify the GitHub build-provenance attestation for an archive
gh attestation verify <archive> --repo Amirhosseing/agent-identity-graph

# 3. Verify the keyless cosign signature bundle (replace <tag> with e.g. v0.6.1)
cosign verify-blob --bundle <archive>.sigstore.json \
  --certificate-identity "https://github.com/Amirhosseing/agent-identity-graph/.github/workflows/release.yml@refs/tags/<tag>" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com <archive>
```

The same `gh attestation verify` and `cosign verify-blob` commands work for `*.cdx.json` SBOMs and `checksums.txt`. CodeQL (Go) and OpenSSF Scorecard run in CI alongside the Linux, Windows and macOS test matrix.

## Commands

| Command | Purpose |
|---|---|
| `aig build` | Import exports into one graph, expand wildcards, save a deterministic snapshot |
| `aig collect k8s` | Read-only GET collector for live Kubernetes RBAC + ServiceAccounts, writing a `--k8s` export |
| `aig analyze <snapshot>` | Run queries, render a report, optionally verify a signature and gate CI |
| `aig diff <old> <new>` | Compare snapshots (nodes, edges, usage) and analysis risk delta; emits `text` or `json` (`agent-identity-graph.drift/v1`) |
| `aig least-privilege <snapshot>` | Derive scoped-policy / unused-grant proposals; emits `terraform` (default) or `json` (`agent-identity-graph.least-privilege/v1`), optionally verifying a snapshot signature |
| `aig queries` | List built-in queries with IDs, default severity and descriptions |
| `aig explain <snapshot> <finding-id>` | Show one finding's full path, edge evidence, explanation and fix |
| `aig export <snapshot> --format cypher\|json [--sign-key PRIV]` | Export an idempotent Neo4j `MERGE` Cypher script (with optional signature verification) or canonical snapshot JSON; `--sign-key` writes a detached `aig.file-signature/v1` signature (`<output>.sig`) for the export file |
| `aig snapshot keygen` | Generate an Ed25519 private/public key pair (PEM) |
| `aig snapshot sign` / `verify` | Create or verify a detached signature over a snapshot file |
| `aig snapshot hash` / `inspect` | Print the SHA-256 digest or a summary of a snapshot |
| `aig doctor` | Validate the demo snapshot, run all queries and require demo coverage 11/11 |
| `aig version` | Print version, commit and build date |

Flags may appear before or after positional arguments: `aig analyze snapshot.json --out json` and `aig analyze --out json snapshot.json` both work.

### Exit codes

| Code | Meaning |
|---:|---|
| `0` | Success |
| `1` | Usage/runtime error, verification failure, unknown finding, or missing required input |
| `2` | `analyze` findings met the `--fail-on` threshold (default `high`); `diff` met `--fail-on-drift` or `--fail-on-risk` |

Use `--fail-on none` to always exit `0` after a successful scan. `diff` exits `0` by default even when drift exists unless a gate flag is set.

## Built-in queries

| ID | Default severity | Query | What fires it |
|---|---|---|---|
| AIG-001 | critical | Agent can reach an administrative role | Agent → … → Role with wildcard/`iam:*` policy |
| AIG-002 | high (critical for prod critical) | Agent can reach a secret or sensitive resource | Agent → … → secret/database/key or high/critical resource |
| AIG-003 | critical | Internet-exposed agent or MCP server can reach production | Internet-exposed Agent/MCPServer → … → production Resource |
| AIG-004 | high | MCP server has write access to production | MCPServer → … → production Resource via a write/admin edge |
| AIG-005 | critical | CI workflow can assume an administrative role | Workflow → … → admin Role |
| AIG-006 | critical | Publicly trusted principal can reach production | Unconstrained public Identity → … → production Resource |
| AIG-007 | high | Role can assume a role in another account | `can_assume` chain between roles with different accounts |
| AIG-008 | medium | Dormant administrative role | Admin Role with no usage events (marked `unused`) |
| AIG-009 | medium | Sensitive credential is never used | Sensitive Credential with no usage events (marked `unused`) |
| AIG-010 | high | Credential can reach an administrative role | Credential → … → admin Role |
| AIG-011 | medium (high for wildcard/admin) | Granted permission is never used | Usage events exist and a Credential `grants` / Policy `allows` action on a resource is never exercised by the owning principal(s) |

Path queries are explained in [docs/queries.md](docs/queries.md). Each finding includes:

- deterministic `id` (`AIG-001-<8 hex>` hash of rule + path nodes)
- `rule_id`, `title`, `severity`, `summary`, `explanation`, `remediation`, `tags`
- `start`, `target`, `unused` (for dormant findings)
- `steps[]` with node IDs, types, names, environment, edge type, actions, evidence and write/admin/public flags

When multiple paths reach the same rule/start/target, `analyze` keeps the **shortest** path; this keeps reports readable while preserving blast-radius coverage. The HTML report includes every finding's path and remediation.

## Snapshot drift

`aig diff <old.json> <new.json>` compares two snapshots deterministically:

- **Nodes:** added/removed nodes and field-level changes (including `attributes.*`).
- **Edges:** added/removed edges and changes to actions, conditions, flags or evidence.
- **Usage:** added/removed usage events (multiset comparison).
- **Risk delta:** runs the built-in queries on both snapshots and reports added/removed findings, severity changes, per-severity deltas and a weighted risk score (`critical=10, high=5, medium=2, low=1`, `direction: increased|decreased|unchanged`).

```sh
aig diff old.json new.json                    # text report
aig diff old.json new.json --out json         # agent-identity-graph.drift/v1
aig diff old.json new.json --fail-on-drift    # exit 2 on node/edge/usage/finding drift
aig diff old.json new.json --fail-on-risk     # exit 2 only when weighted risk increased
```

Provenance-only differences are ignored for node/edge change detection: `generated_at`, snapshot `sources` and per-node/edge `source` labels do not count as drift, so rebuilding the same graph from another checkout path compares cleanly. The full risk delta also lets you diff analysis results between report runs.

## Least-privilege proposals

`aig least-privilege <snapshot> [--out terraform|json]` turns the graph and usage events into deterministic, reviewable proposals (IDs like `LP-xxxxxxxx`, severity, rationale and action lists):

- **`scope_admin_policy`** (high): a wildcard/admin grant that is exercised on a resource is replaced by the actions actually observed in usage on that resource.
- **`remove_unused_actions`** (medium): some granted actions were observed, others were never exercised; keep the observed ones and drop the rest.
- **`remove_unused_grant`** (medium, high for wildcard/admin): no usage event exercises any granted action on that resource; remove the grant (or the whole policy if all its grants are unused).

```sh
aig least-privilege snapshot.json --out json --output proposals.json
aig least-privilege snapshot.json --out terraform --output proposals.tf
aig least-privilege snapshot.json --public-key aig-public.pem --sig snapshot.json.sig --out json
```

The Terraform output contains commented proposal details for every change, ready-to-review replacement `aws_iam_policy` resources (with `jsonencode` policy documents rebuilt from all remaining grants on affected AWS policies, scoped `Action`/`Resource` statements and unique `Sid`s), and manual-review comment blocks for credential grants and Kubernetes RBAC policies. Proposals are offline recommendations only — the command never calls a cloud API and changes no state; review and apply through your normal IaC/change process. Without usage events, no proposals are generated.

## Snapshot signing and trusted analysis

Ed25519 keys and detached signatures provide snapshot integrity and provenance across machines and CI.

```sh
# 1. Generate keys (private key is written with mode 0600 on Unix)
aig snapshot keygen --private aig-private.pem --public aig-public.pem

# 2. Sign a snapshot (writes snapshot.json.sig by default)
aig snapshot sign snapshot.json --key aig-private.pem

# 3. Verify independently
aig snapshot verify snapshot.json --key aig-public.pem

# 4. Analyze only if the signature is valid
aig analyze snapshot.json --public-key aig-public.pem --sig snapshot.json.sig \
  --out sarif --output aig.sarif --fail-on high

# Optional: pin signed_at for reproducible signatures in tests
aig snapshot sign snapshot.json --key aig-private.pem --signed-at 2026-12-17T01:02:03Z
```

If `--public-key` is given without `--sig`, `analyze` uses `<snapshot>.sig`. Verification checks the file hash, key ID and Ed25519 signature **before** parsing the snapshot. Tampering with a single byte fails verification with a hash mismatch. Keep private keys offline or in a secret manager; distribute only the public key.

## Input formats

`aig build` takes repeatable flags; each input is JSON (JSONL for usage). See [docs/input-formats.md](docs/input-formats.md) for the complete schema and examples.

```sh
aig build \
  --github exports/github.json \
  --aws exports/aws.json \
  --k8s exports/k8s.json \
  --agent agent-manifest.json \
  --agent-preflight exports/agent-preflight.json \
  --usage exports/usage.jsonl \
  -o snapshot.json
```

| Flag | Input | Main content |
|---|---|---|
| `--github` | GitHub/agent export | `org`, `agents`, `mcp_servers`, `workflows`, `credentials` |
| `--agent` | Agent/MCP manifest | Same sections (`agents`, `mcp_servers`, `credentials`); no workflows required |
| `--aws` | AWS IAM export | `account_id`, `resources`, `roles` with `trust_policy` and inline `policies` |
| `--k8s` | Kubernetes RBAC export | `cluster`, `environment`, `service_accounts`, `roles`, `bindings` |
| `--agent-preflight` | agent-preflight JSON report | `target`, `files`, `summary`, `findings` (creates Agent and MCP nodes) |
| `--usage` | Usage events | `{"events":[{"principal","action","resource","timestamp"}]}` or JSON array/JSONL |

Usage events are imported **after** wildcard expansion so that ARN, bare role name and credential references resolve against the final graph. Usage events with CloudTrail-style assumed-role ARNs and resource ARNs are normalized to canonical node IDs.

## How it works

```text
GitHub / agent manifest ─┐
AWS IAM export ──────────┤
Kubernetes RBAC export ──┼──► Read-only importers ──► Graph nodes + typed edges
agent-preflight report ──┤                              │
agent / MCP manifest ────┘                              ▼
                                             Wildcard policy expansion
                                                         │
Usage events (JSON/JSONL) ──► granted-vs-used ◄──────────┤
                                                         ▼
                                              Deterministic snapshot JSON
                                                         │
                               ┌─────────────────────────┼─────────────────────────┐
                               ▼                         ▼                         ▼
                     Ed25519 sign/verify       11 path-query analyses      HTML / SARIF reports
                                                         │
                                        diff · least-privilege proposals
```

The engine, graph model and ID conventions are documented in [docs/graph-model.md](docs/graph-model.md). The snapshot JSON Schema (`agent-identity-graph/v1`, draft 2020-12) is published at [`schemas/agent-identity-graph.v1.schema.json`](schemas/agent-identity-graph.v1.schema.json) — see [`schemas/README.md`](schemas/README.md) for the compatibility policy — and the demo snapshot is validated against it in `go test ./...` (`internal/schemacheck`).

## Example: what the demo shows

The demo models a realistic agentic platform with several intentional identity failures:

- `release-agent` reaches `partner-admin` through `release.yml` and reaches the K8s `agent-namespace-admin` role through its service account.
- `support-triage-agent` is internet-exposed and holds a token that reaches the critical `prod-customer-db`.
- `prod-emergency-admin` is an **unused admin role publicly trusted by `Principal: "*"`**, producing five `AIG-006` findings across production resources.
- `partner-admin` (account `222233334444`) is reachable from `cross-account-ops` (account `111122223333`).
- `legacy-admin-key` maps to `partner-admin`.
- `mcp-docs-token` is sensitive and unused.
- `dev-assistant` only reaches a low-sensitivity dev bucket and produces no findings.
- Usage events exercise only a subset of granted actions: `github-app-release` uses `contents:write` but not `pull_requests:write`, `support-mcp-token` uses `rds:DescribeDBInstances` but not `rds:StartExportTask`, `partner-admin` uses only `s3:GetObject` on `prod-config-secret`, and most wildcard admin grants are never exercised (`AIG-011`).

Run `aig analyze examples/demo/snapshot.json --fail-on none` to see all 42 findings and their paths, then `aig least-privilege examples/demo/snapshot.json` to review the 21 resulting proposals.

## Rego policy pack

[`policies/aig.rego`](policies/aig.rego) is an external OPA policy pack for node-level CI invariants over snapshots: admin roles, unconstrained public principals and dormant sensitive credentials.

```sh
opa eval -d policies/aig.rego -i examples/demo/snapshot.json 'data.aig.violations' --format pretty
```

The policy pack is verified with OPA **1.23.3** and returns 5 violations on the demo. It complements the native graph path queries; see [policies/README.md](policies/README.md).

## Project layout

```text
agent-identity-graph/
├── cmd/aig/                    # CLI
├── internal/
│   ├── model/                  # node/edge/snapshot types, graph operations, action classification
│   ├── importer/               # GitHub, agent, AWS, Kubernetes, agent-preflight, usage importers
│   ├── analyze/                # 11 path queries, path DFS, findings, explanations
│   ├── grants/                 # usage attribution for grant edges (AIG-011 + least-privilege)
│   ├── drift/                  # snapshot diff + risk delta (text/JSON)
│   ├── leastpriv/              # least-privilege proposals (JSON + Terraform HCL)
│   ├── report/                 # text, JSON, SARIF, Markdown, HTML renderers
│   ├── snapshot/               # deterministic save/load, hash, Ed25519 keygen/sign/verify
│   ├── schemacheck/            # stdlib-only JSON Schema validator + snapshot schema tests
│   └── version/
├── policies/aig.rego           # external OPA policy pack
├── schemas/                    # published JSON Schema for agent-identity-graph/v1 + policy
├── Formula/aig.rb              # Homebrew formula (this repo doubles as a tap)
├── bucket/aig.json             # Scoop manifest (this repo doubles as a bucket)
├── packaging/winget/           # winget singleton manifest (manual submission)
├── scripts/
│   ├── build-release.sh        # cross-platform archive build
│   ├── make-sbom.py            # CycloneDX 1.5 SBOMs + checksums.txt (stdlib only)
│   └── update_packaging.py     # refresh Homebrew/Scoop/winget manifests from checksums.txt
├── examples/demo/              # read-only exports + deterministic snapshot
├── docs/                       # graph model, input formats, queries, threat model
└── .github/workflows/          # ci.yml, release.yml, codeql.yml, scorecard.yml
```

## Limits and roadmap

**Known limits (alpha):**

- AWS, GitHub and Entra inputs are **exported JSON**, not live cloud API calls; exporters are the trust boundary and a full AWS/GitHub collector is not included yet. Kubernetes RBAC can be collected live read-only with `aig collect k8s` (GET requests only, 5-page list cap per resource, no writes).
- AWS/GCP/Azure IAM evaluation is simplified: explicit `Allow` statements with `Action`/`Resource`, trust `Principal` and `Condition` capture; `Deny`, `NotAction`, `NotResource`, permission boundaries, SCPs and resource policies are not evaluated.
- Role chaining is captured from `trust_policy` principals and explicit role references; service control policies and session policies are not modeled.
- Kubernetes RBAC supports ServiceAccount/User/Group bindings, namespaced/cluster roles and wildcard resources; admission, Pod Security and workload manifests are not imported.
- Usage data is batch ETL, not streaming. `AIG-008`/`AIG-009` use direct principal matching; `AIG-011` and least-privilege proposals match granted actions per principal, resource and action name, with one-hop attribution from a credential to the role it `maps_to`. Actions observed only on another resource do not exercise a grant, and an empty `resource` in a usage event matches nothing. Wildcard actions (`*`, `service:*`) count as exercised when a usage action matching them is observed for the owning principal(s) on that resource.
- Drift and least-privilege outputs are deterministic for a fixed snapshot; least-privilege Terraform output renders replacement `aws_iam_policy` resources only for AWS policies. Credential-grant and Kubernetes proposals are emitted as manual-review comments because applying them requires environment-specific attachment/binding context, and no `terraform` binary is invoked or required.
- Snapshot drift ignores provenance-only fields (`generated_at`, `sources`, per-node/edge `source`) and compares analysis risk by finding ID and severity; it is not a semantic IAM equivalence checker.
- No persistent server, live Neo4j connection, PostgreSQL store or multi-user web UI; `aig export --format cypher` generates a reviewable, idempotent Neo4j `MERGE` script for import via `cypher-shell`, and reports are static HTML/JSON/SARIF.
- MCPMap-imported external assets use `mcpmap-`-prefixed node IDs (`mcp:mcpmap-...`, `agent:mcpmap-...`, `resource:mcpmap-...`) so they are never silently merged with internal nodes that share a display name. They appear as external MCP/A2A/OAuth inventory in the graph; cross-linking to internal agents/roles requires additional evidence or importer mappings.
- Heuristic path queries can produce multiple findings per resource (for example a wildcard admin role reaching every production resource). Findings are investigative leads, not proof of exploitability.

**Delivered so far:** offline importers + Kubernetes RBAC collector (v0.4), MCPMap import/correlation (v0.3/v0.4), signed exports (v0.5), snapshot drift, action/resource-level unused-grant analysis (`AIG-011`) and least-privilege Terraform/JSON proposals (v0.6).

**Roadmap (not yet implemented):**

- Opt-in, read-only live collectors for AWS IAM and GitHub org (GET-only, token from environment, bounded pagination), following the `aig collect k8s` pattern; Entra/Okta and CloudTrail JSONL import.
- Transitive multi-hop usage attribution and time-window filtering for unused-grant/least-privilege analysis; change-aware drift over historical snapshot stores.
- Optional PostgreSQL snapshot store, live Neo4j sync and OIDC SSO for a read-only web UI.
- Later: GCP IAM and Azure RBAC/Entra connectors, permission boundaries/SCPs, OPA/Rego-compiled query layer, Jira/Slack workflow integrations.

See [CHANGELOG.md](CHANGELOG.md) for release notes.

## Security and authorized use

- Agent Identity Graph is intended for **authorized security review** of identities, configurations and telemetry you are allowed to analyze.
- Snapshots and findings reveal sensitive infrastructure details. Treat them as confidential; do not commit real snapshots to public repos.
- Report issues privately per [SECURITY.md](SECURITY.md).
- Read [docs/threat-model.md](docs/threat-model.md) before deploying snapshots in CI or storing findings.

## Agent Security Stack

Agent Identity Graph is the **identity/blast-radius** layer of a seven-project open-source stack for securing AI agents and MCP:

| Layer | Project | Purpose |
|---|---|---|
| Prevent | [preflight](https://github.com/Amirhosseing/preflight) | Runtime-aware configuration preflight for self-hosted security stacks |
| Prevent | [agent-preflight](https://github.com/Amirhosseing/agent-preflight) | Offline, zero-execution preflight for AI coding agents and MCP configuration |
| Prevent (CI→cloud) | [trustgate](https://github.com/Amirhosseing/trustgate) | Offline CI-to-cloud OIDC identity trust auditor for GitHub Actions + AWS IAM |
| Detect | [preflight-detect](https://github.com/Amirhosseing/preflight-detect) | Testable detections, fixture replay and SIEM conversion for agent/MCP telemetry |
| **Map identity** | **[agent-identity-graph](https://github.com/Amirhosseing/agent-identity-graph)** | **Blast-radius paths from agents to credentials, roles and resources** |
| Respond | [agentir](https://github.com/Amirhosseing/agentir) | Offline DFIR, evidence vault and timeline reconstruction for coding agents |
| External ASM | [mcpmap](https://github.com/Amirhosseing/mcpmap) | Authorized, passive-first discovery of external MCP, A2A and OAuth endpoints |

Portfolio hub: [@Amirhosseing](https://github.com/Amirhosseing)

## Contributing

Contributions are welcome: new importers, path queries, report formats, IAM/Kubernetes semantics, docs and tests. Read [CONTRIBUTING.md](CONTRIBUTING.md), run `go test ./...` and `aig doctor`, and open a focused pull request.

## License

[Apache License 2.0](LICENSE).

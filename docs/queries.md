# Built-in path queries

`aig analyze` runs ten graph queries. Each finding has a deterministic ID, a full node/edge path, an explanation, a remediation and tags. Query code lives in [`internal/analyze/queries.go`](../internal/analyze/queries.go); shared path logic is in [`internal/analyze/analyze.go`](../internal/analyze/analyze.go).

```sh
aig queries
aig queries --json
aig analyze snapshot.json --query AIG-006 --fail-on none
aig explain snapshot.json <finding-id>
```

## Query summary

| ID | Severity | Title | Demo findings |
|---|---|---|---:|
| AIG-001 | critical | Agent can reach an administrative role | 2 |
| AIG-002 | high / critical | Agent can reach a secret or sensitive resource | 5 (3 critical, 2 high) |
| AIG-003 | critical | Internet-exposed agent or MCP server can reach production | 2 |
| AIG-004 | high | MCP server has write access to a production resource | 2 |
| AIG-005 | critical | CI workflow can assume an administrative role | 1 |
| AIG-006 | critical | Publicly trusted principal can reach production | 5 |
| AIG-007 | high | Role can assume a role in another account | 1 |
| AIG-008 | medium | Dormant administrative role | 2 |
| AIG-009 | medium | Sensitive credential is never used | 1 |
| AIG-010 | high | Credential can reach an administrative role | 1 |
| **Total** | | | **22** |

Demo snapshot: 44 nodes, 56 edges, 7 usage events, built from [`examples/demo/`](../examples/demo/). `aig doctor` fails if any built-in query has zero findings on the demo.

## AIG-001 — Agent can reach an administrative role

- **Start:** every `Agent`.
- **Goal:** a `Role` for which `roleIsAdmin` is true.
- **`roleIsAdmin`:** role has `attributes.admin == true`, or has a `has_policy` edge with `admin == true`, or its policy node has `attributes.admin == true`.
- **Edges:** any outgoing edge (uses, has_credential, assumes, uses_identity, bound_to, maps_to, can_assume, has_policy, allows, grants, exposes).
- **Severity:** critical.
- **Demo:** `release-agent → release.yml → partner-admin` and `release-agent → k8s SA → agent-namespace-admin`.
- **False-positive note:** an agent intentionally designed as a deployment operator may legitimately reach a deployment role. The finding still flags that the role policies are truly administrative (wildcard/`iam:*`), not merely deployment-scoped.
- **Remediation:** remove the administrative policy, scope permissions to required resources, rotate credentials on the path.

## AIG-002 — Agent can reach a secret or sensitive resource

- **Start:** every `Agent`.
- **Goal:** a `Resource` where `IsSensitiveResource` is true.
  - `resource_type` contains `secret`, `database` or `key`, or
  - `sensitivity` is `high` or `critical`.
- **Edges:** any outgoing edge.
- **Severity:** critical if target environment is `prod`/`production` and sensitivity is `critical`; otherwise high.
- **Demo:** `release-agent` can reach `prod-config-secret` and `prod-customer-db` (through workflow/`partner-admin`) and high-sensitivity `prod-artifacts-bucket` and `prod-deploy-target`; `support-triage-agent` reaches `prod-customer-db`.
- **False-positive note:** `dev-assistant` reaches only a low-sensitivity dev bucket and does not fire. A high-sensitivity resource that is intentionally part of the agent's job still warrants review of path and write capability.
- **Remediation:** remove credential grants, narrow policies, isolate the agent from sensitive resources.

## AIG-003 — Internet-exposed agent or MCP server can reach a production resource

- **Start:** `Agent` or `MCPServer` nodes with `internet_exposed == true`.
- **Goal:** a `Resource` with environment `prod` or `production`.
- **Edges:** any outgoing edge.
- **Severity:** critical.
- **Demo:** `support-triage-agent` and `mcp:support` both reach `prod-customer-db` via `support-mcp-token`.
- **False-positive note:** a public MCP server with only read access to public, non-production data does not fire; the finding requires a production resource. If `internet_exposed` is stale, fix the export.
- **Remediation:** remove public exposure or require authentication, split production credentials from internet-facing components, add approval gates for production.

## AIG-004 — MCP server has write access to a production resource

- **Start:** every `MCPServer`.
- **Goal:** a `Resource` with environment `prod`/`production` where the path contains at least one edge with `write == true` or `admin == true`.
- **Edges:** any outgoing edge; write/admin flags come from credential `grants` and `Policy -[allows]-> Resource`.
- **Severity:** high.
- **Demo:** `mcp:docs → mcp-docs-token → prod-docs-bucket` (`s3:PutObject`, write) and `mcp:support → support-mcp-token → prod-customer-db` (`rds:StartExportTask`, write).
- **False-positive note:** an MCP server explicitly built to write production docs may accept this risk. Finding is still useful to inventory all production-write MCP paths.
- **Remediation:** replace write credentials with read-only or environment-scoped ones; require approval for production writes.

## AIG-005 — CI workflow can assume an administrative role

- **Start:** every `Workflow`.
- **Goal:** an admin `Role`.
- **Edges:** any outgoing edge.
- **Severity:** critical.
- **Demo:** `release.yml → partner-admin`.
- **False-positive note:** a workflow with deliberate break-glass admin should be constrained by environment protection, manual approval and branch restrictions; those controls are not evaluated here, so the finding remains a prompt to verify them.
- **Remediation:** assume a least-privilege deployment role, add environment protection and branch restrictions, remove admin permissions.

## AIG-006 — Publicly trusted principal can reach production

- **Start:** every `Identity` with `attributes.public == true` and `attributes.constrained != true`. The AWS importer creates `identity:public-unconstrained` for `Principal: "*"` with no `Condition`.
- **Goal:** a `Resource` with environment `prod`/`production`.
- **Edges:** any outgoing edge.
- **Severity:** critical.
- **Demo:** `identity:public-unconstrained → prod-emergency-admin → emergency-admin policy →` five production resources.
- **False-positive note:** public front-door identities (e.g. a CDN) would be modeled as internet-exposed `Agent`/`MCPServer`, not as an unconstrained assume-role principal. A wildcard principal with conditions is modeled separately as `identity:aws-public-constrained` and does not fire.
- **Remediation:** remove wildcard `Principal`, or add strict conditions on audience, subject, repository, environment and source account; never allow unconstrained public role assumption.

## AIG-007 — Role can assume a role in another account

- **Start:** every `Role` with a non-empty `account`.
- **Edges allowed:** `can_assume` only.
- **Goal:** a different `Role` with a different, non-empty `account`.
- **Severity:** high.
- **Demo:** `role:aws:cross-account-ops` (account `111122223333`) → `role:aws:partner-admin` (account `222233334444`).
- **False-positive note:** cross-account access is sometimes intentional. The finding flags the chain for review of conditions and trust breadth.
- **Remediation:** replace broad role chaining with direct conditioned trust, require external IDs/source-account conditions, remove unused chains.

## AIG-008 — Dormant administrative role

- **Start / path:** single `Role` node (no graph traversal).
- **Condition:** `roleIsAdmin` and no usage event has `principal == role.ID`.
- **Severity:** medium; `unused: true`.
- **Demo:** `prod-emergency-admin` and K8s `agent-namespace-admin`. `partner-admin` is used by a usage event and is not reported here.
- **False-positive note:** usage export may be incomplete; confirm the observation window covers normal operations (recommend 30+ days) before deleting a role.
- **Remediation:** remove administrative permissions, delete the role, or make it break-glass-only with approval, expiry and alerting.

## AIG-009 — Sensitive credential is never used

- **Start / path:** single `Credential` node.
- **Condition:** credential has `attributes.sensitive == true` (or sensitivity high/critical) and no usage event has `principal == credential.ID`.
- **Severity:** medium; `unused: true`.
- **Demo:** `mcp-docs-token`.
- **False-positive note:** credentials used only by systems outside the exported usage window (or usage exports keyed only by agent/role ID) may appear unused. Confirm coverage before revoking.
- **Remediation:** revoke or rotate if obsolete; remove from agents/MCP servers that do not need it.

## AIG-010 — Credential can reach an administrative role

- **Start:** every `Credential`.
- **Goal:** an admin `Role`.
- **Edges:** any outgoing edge (typically `maps_to`, `grants`, `can_assume`).
- **Severity:** high.
- **Demo:** `legacy-admin-key → partner-admin`.
- **False-positive note:** a credential that is intentionally a break-glass admin key should be vaulted and monitored; possession still equals admin.
- **Remediation:** replace with a scoped role, rotate, monitor for privilege escalation.

## Path deduplication and limits

- For each `rule_id|start|target`, only the shortest path is reported; this prevents the same risk from being counted once per alternate route.
- If an admin wildcard policy reaches five production resources, `AIG-006` reports five findings (one per target resource), not one. This is intentional: each resource is a separate blast-radius target.
- Maximum path depth is 8 for most queries, 4 for `AIG-010`, 6 for `AIG-007`.
- DFS is cycle-free (visited set) and bounded at 50–150 paths per start.
- There is no transitive usage attribution in `v0.1.0` (see [input-formats.md](input-formats.md#usage)).

## Adding a query

1. Add a `Query` entry to `queryList` in `internal/analyze/queries.go` with a new ID, severity, description and remediation.
2. Implement `queryX(g, q)` in the same file and register it in `runQuery`.
3. Add findings to the demo graph (or extend the demo) so `aig doctor` sees at least one finding.
4. Add exact count/semantic assertions in `internal/analyze/analyze_test.go` and update the expected total in `cmd/aig/main_test.go` and `internal/report/report_test.go`.
5. Update this file, the README query table and `CHANGELOG.md`.

# Built-in path queries

`aig analyze` runs eleven graph queries. Each finding has a deterministic ID, a full node/edge path, an explanation, a remediation and tags. Query code lives in [`internal/analyze/queries.go`](../internal/analyze/queries.go); shared path logic is in [`internal/analyze/analyze.go`](../internal/analyze/analyze.go) and usage/grant attribution is in [`internal/grants/grants.go`](../internal/grants/grants.go).

```sh
aig queries
aig queries --json
aig analyze snapshot.json --query AIG-006 --fail-on none
aig explain snapshot.json <finding-id>
aig analyze snapshot.json --since 2026-12-01T00:00:00Z --until 2026-12-31T23:59:59Z --fail-on none
aig analyze snapshot.json --max-hops 2 --query AIG-011 --out json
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
| AIG-011 | medium / high | Granted permission is never used | 20 (12 high wildcard/admin, 8 medium) |
| **Total** | | | **42** |

Demo snapshot: 44 nodes, 56 edges, 7 usage events, built from [`examples/demo/`](../examples/demo/). `aig doctor` fails if any built-in query has zero findings on the demo.

## AIG-001 — Agent can reach an administrative role

- **Start:** every `Agent`.
- **Goal:** a `Role` for which `roleIsAdmin` is true.
- **`roleIsAdmin`:** role has `attributes.admin == true`, or has a `has_policy` edge with `admin == true`, or its policy node has `attributes.admin == true`.
- **Edges:** any outgoing edge (uses, has_credential, assumes, uses_identity, bound_to, maps_to, can_assume, has_policy, allows, grants, exposes). GCP workload identity bindings add `assumes` edges from workflows/agents to service-account identities, and Vault policies add `role:vault:*` → `policy:vault:*` → `resource:vault:*` paths.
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
- **Condition:** `roleIsAdmin` and no in-window usage event has `principal == role.ID` (direct match; `--since`/`--until` apply, `--max-hops` does not).
- **Severity:** medium; `unused: true`.
- **Demo:** `prod-emergency-admin` and K8s `agent-namespace-admin`. `partner-admin` is used by a usage event and is not reported here.
- **False-positive note:** usage export may be incomplete; confirm the observation window covers normal operations (recommend 30+ days) before deleting a role.
- **Remediation:** remove administrative permissions, delete the role, or make it break-glass-only with approval, expiry and alerting.

## AIG-009 — Sensitive credential is never used

- **Start / path:** single `Credential` node.
- **Condition:** credential has `attributes.sensitive == true` (or sensitivity high/critical) and no in-window usage event has `principal == credential.ID` (direct match; `--since`/`--until` apply, `--max-hops` does not).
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

## AIG-011 — Granted permission is never used

- **When it runs:** only when the snapshot contains at least one usage event. Without usage events there is no evidence and the query returns no findings.
- **Start / edges:** every grant edge with actions — `Credential -[grants]-> Resource` and `Policy -[allows]-> Resource` — sorted deterministically. The finding path is the source node and the target resource with the grant edge.
- **Attributed principals (transitive, bounded):** the grant source itself plus every node that reaches it through at most `--max-hops` attribution edges (`--max-hops` default **3**, valid 1–10, `--max-hops 1` = direct principal only), traversed in reverse: `maps_to`, `assumes`, `has_policy`, `has_credential`, `uses_identity`, `bound_to`, `uses`. Traversal is breadth-first, cycle-safe (each node visited once) and deterministic.
  - Credential grant: the credential, plus agents/MCP servers/workflows that `has_credential` it (1 hop), plus agents that `uses` those workflows or MCP servers (2 hops).
  - Role grant: the role, credentials that `maps_to` it, workflows that `assumes` it, identities `bound_to` it (1 hop), and agents that hold those credentials or use those workflows (2 hops).
  - Policy grant: the policy, its attached role(s) via `has_policy` (1 hop), credentials that `maps_to` the role and workflows that `assumes` it (2 hops), and agents that hold those credentials or use those workflows (3 hops). GCP member identities `has_policy` the role policy directly (1 hop).
  - `can_assume` trust edges are **not** attribution edges: being trusted to assume a role does not mean the trustor's usage exercised that role's permissions.
- **Time window:** `aig analyze --since RFC3339 --until RFC3339` (inclusive) restricts the usage events considered by `AIG-008`, `AIG-009` and `AIG-011` to the window. Events with an empty or unparseable timestamp are excluded once a window is set. Without a window every event is considered. With a window that leaves no usage events, `AIG-011` returns no findings (same rule as a snapshot without usage).
- **Condition:** a granted action is *unused* when no in-window usage event for an attributed principal has `resource == target resource ID` and an action matching the granted action (case-insensitive exact, or covered by a wildcard grant such as `*` or `s3:*`). Usage events with an empty `resource` or no `action` do not exercise a grant.
- **Wildcard actions:** a wildcard action counts as used when at least one observed usage action on that resource matches it (`*` matches any non-empty action; `s3:*` matches only `s3:` actions); with no matching observation the wildcard action is reported unused. Scoping an exercised wildcard grant is handled by `aig least-privilege`, not by this query.
- **Severity:** `medium` for unused explicit actions; `high` when the grant edge is administrative/wildcard (`admin == true` or a wildcard action). Findings carry `unused: true`, `unused_actions: [...]` and tags `usage`, `least-privilege`, `unused-grant` (plus `wildcard`/`credential` when applicable).
- **Demo (20 findings):**
  - Partial usage (8 medium): `github-app-release` (`pull_requests:write` unused), `support-mcp-token` (`rds:StartExportTask` unused), `dev-readonly` policy (`s3:ListBucket` unused; the credential's `s3:GetObject` maps to the role), `prod-deploy-policy` on `prod-artifacts-bucket` (`s3:GetObject`, `ecs:DescribeServices`, `ecs:UpdateService` unused; `s3:PutObject` observed), `prod-deploy-policy` on `prod-deploy-target` (all 4 unused), `mcp-docs-token` (both actions unused), `cross-account-ops-read` (both actions unused), K8s `config-reader` (`get`, `list` unused).
  - Wildcard/admin (12 high): `partner-admin` wildcard unused on 5 AWS resources (on `prod-config-secret`, `s3:GetObject` is observed so the wildcard is not reported as unused), `prod-emergency-admin` wildcard unused on all 6 AWS resources, K8s `agent-namespace-admin` wildcard unused on `configmaps/*`.
- **Transitive attribution example:** with the demo graph plus [`examples/fixtures/usage-multihop.json`](../examples/fixtures/usage-multihop.json), `agent:release-agent` usage (s3:PutObject/GetObject on prod-artifacts-bucket and s3:GetObject on prod-config-secret) reaches `policy:aws:partner-admin:partner-admin` through `uses → assumes → has_policy` (3 hops), and `workflow:...:release.yml` usage reaches `prod-deploy-policy` through `assumes → has_policy` (2 hops). With `--max-hops 1` the agent's usage no longer counts for `partner-admin`, and its wildcard on `prod-config-secret` is reported unused again. The committed demo snapshot keeps the original direct usage events, so the demo finding counts above are unchanged.
- **False-positive note:** usage exports may be incomplete or keyed at a different granularity (for example by a user instead of a team, or an assumed-role session ARN that does not resolve to the policy's role). Confirm coverage over at least 30 days before removing grants. Actions observed on a different resource do not exercise the grant. A lower `--max-hops` makes attribution stricter (more grants appear unused); a window that excludes usage has the same effect.
- **Remediation:** remove unused actions from the credential grant or role policy, scope wildcard/admin grants to observed actions and resources, then re-run analysis after a full usage window. `aig least-privilege` produces reviewable proposals for the same grant edges and accepts the same `--since`/`--until`/`--max-hops` flags.

## Path deduplication and limits

- For each `rule_id|start|target`, only the shortest path is reported; this prevents the same risk from being counted once per alternate route.
- If an admin wildcard policy reaches five production resources, `AIG-006` reports five findings (one per target resource), not one. This is intentional: each resource is a separate blast-radius target. `AIG-011` likewise reports one finding per grant edge (source → resource) listing all unused actions for that edge.
- Maximum path depth is 8 for most queries, 4 for `AIG-010`, 6 for `AIG-007`.
- DFS is cycle-free (visited set) and bounded at 50–150 paths per start.
- Usage attribution is direct for `AIG-008`/`AIG-009` (within the optional `--since`/`--until` window). `AIG-011` and least-privilege proposals use transitive attribution through `maps_to`, `assumes`, `has_policy`, `has_credential`, `uses_identity`, `bound_to` and `uses` up to `--max-hops` (default 3, max 10; cycle-safe), restricted to the optional window. See [input-formats.md](input-formats.md#usage) for the exact rules.

## Adding a query

1. Add a `Query` entry to `queryList` in `internal/analyze/queries.go` with a new ID, severity, description and remediation.
2. Implement `queryX(g, q)` in the same file and register it in `runQuery`.
3. Add findings to the demo graph (or extend the demo) so `aig doctor` sees at least one finding.
4. Add exact count/semantic assertions in `internal/analyze/analyze_test.go` and update the expected total in `cmd/aig/main_test.go` and `internal/report/report_test.go`.
5. Update this file, the README query table and `CHANGELOG.md`.

# Input formats

`aig build` reads offline, read-only exports. All files are JSON except `--usage`, which also accepts JSONL. Decoding is strict for graph exports: an unknown field is a build error, so typos do not silently drop edges. Inputs are treated as data and are never executed.

The importer is deterministic: node IDs come from names, and nodes/edges/usage are sorted in the output snapshot. Repeating the same build with `--generated-at TIME` produces byte-identical snapshots.

## Canonical node IDs

Every reference in every export uses one of these ID shapes. Names are lowercased and slugged (`Release Agent` → `release-agent`); slashes in repository names are kept where noted.

| Type | ID pattern | Example |
|---|---|---|
| Agent | `agent:<slug(name)>` | `agent:release-agent` |
| MCP server | `mcp:<slug(name)>` | `mcp:docs` |
| Tool | `tool:<mcp>/<slug(tool)>` | `tool:docs/write-docs` |
| Credential | `credential:<slug(name)>` | `credential:aws-prod-deploy` |
| Identity | `identity:<provider>:...` | `identity:k8s:prod-us-east:agents:release-agent` |
| AWS Role | `role:aws:<slug(name)>` | `role:aws:prod-deploy` |
| K8s Role | `role:k8s:<cluster>:<scope>:<slug(name)>` | `role:k8s:prod-us-east:agents:agent-namespace-admin` |
| Policy | `policy:aws:<role>:<policy>` / `policy:k8s:<cluster>:<scope>:<role>` | `policy:aws:prod-deploy:prod-deploy-policy` |
| Resource | `resource:<provider>:<slug(name)>` | `resource:aws:prod-artifacts-bucket` |
| Workflow | `workflow:<repo>:<name>` | `workflow:acme/agent-platform:release.yml` |
| Cluster | `cluster:<slug(cluster)>` | `cluster:prod-us-east` |
| Public AWS trust | `identity:public-unconstrained` or `identity:aws-public-constrained` | — |

Helpers accept some shorthand:

- `mcp_servers`, `credentials`, `workflows` in an agent manifest may omit the prefix for simple names.
- `maps_to` and `assumes_roles` may omit `role:aws:` for a bare role name; full canonical IDs are recommended.
- Resource references in AWS policies resolve by node ID, resource `arn`, resource `name`, or ARN base name.
- Usage principals and resources resolve by canonical ID, ARN (including `assumed-role/Role/session`), role name or resource name.

## `--github` — GitHub and agent manifest

Top-level object:

```json
{
  "org": "acme",
  "agents": [],
  "mcp_servers": [],
  "workflows": [],
  "credentials": []
}
```

### `agents[]`

| Field | Type | Notes |
|---|---|---|
| `name` | string | Required |
| `harness` | string | e.g. `claude-code`, `codex`, `openai-agents` |
| `repo` | string | Repository identifier |
| `owner` | string | Team/owner |
| `environment` | string | `prod`, `staging`, `dev`, ... |
| `internet_exposed` | boolean | Marks the Agent as reachable from untrusted input |
| `description` | string | Optional |
| `mcp_servers` | string[] | MCP IDs or names |
| `credentials` | string[] | Credential IDs or names |
| `workflows` | string[] | Workflow IDs or names |

Edges created: `Agent -[uses]-> MCPServer`, `Agent -[has_credential]-> Credential`, `Agent -[uses]-> Workflow`.

### `mcp_servers[]`

| Field | Type | Notes |
|---|---|---|
| `name` | string | Required |
| `transport` | string | `stdio`, `http`, `sse`, ... |
| `url` | string | Endpoint when remote |
| `auth` | string | e.g. `none`, `oauth`, `api-key` |
| `owner`, `environment`, `description` | string | Metadata |
| `internet_exposed` | boolean | Marks the MCP server as internet reachable |
| `tools[]` | object[] | `{name, read_only, write, sensitive, description}` |
| `credentials` | string[] | Credential IDs or names |

Edges created: `MCPServer -[exposes]-> Tool` (with read/write flags), `MCPServer -[has_credential]-> Credential`.

A tool that is neither declared `read_only` nor `write` is treated as write-capable (conservative default). `read_only: true` with no `write` becomes read-only.

### `workflows[]`

| Field | Type | Notes |
|---|---|---|
| `name` | string | Workflow file name, e.g. `release.yml` |
| `repo` | string | Repository identifier used in the workflow ID |
| `path` | string | Optional path; falls back to `name` |
| `owner`, `environment` | string | Metadata |
| `triggers` | string[] | e.g. `push`, `pull_request`, `schedule` |
| `oidc` | boolean | Whether OIDC federation is enabled |
| `permissions` | object | GitHub token permissions |
| `assumes_roles` | string[] | Role IDs or bare role names |
| `credentials` | string[] | Credential IDs or names |

Edges created: `Workflow -[assumes]-> Role`, `Workflow -[has_credential]-> Credential`.

### `credentials[]`

| Field | Type | Notes |
|---|---|---|
| `name` | string | Required |
| `kind` | string | `aws-access-key`, `github-app`, `api-token`, `oauth-token`, ... |
| `provider` | string | `aws`, `github`, `custom`, ... |
| `owner`, `environment`, `scope` | string | Metadata |
| `sensitive` | boolean | Marks a credential as sensitive for `AIG-009` |
| `maps_to` | string | Role ID or bare role name; creates `Credential -[maps_to]-> Role` |
| `grants[]` | object[] | `{resource, actions[]}`; creates `Credential -[grants]-> Resource` with read/write/admin flags |

Credential `grants` can reference resources before another importer defines them; placeholder Resource nodes are merged when the real resource arrives.

## `--agent` — agent/MCP manifest

`--agent` uses the same schema as `--github`. It exists so a repo-local agent/MCP manifest does not need to pretend to be a GitHub export:

```json
{
  "agents": [
    {"name": "release-agent", "harness": "claude-code", "environment": "prod", "mcp_servers": ["mcp:docs"], "credentials": ["credential:mcp-docs-token"]}
  ],
  "mcp_servers": [
    {"name": "docs", "transport": "stdio", "tools": [{"name": "write_docs", "write": true}], "credentials": ["credential:mcp-docs-token"]}
  ],
  "credentials": [
    {"name": "mcp-docs-token", "provider": "custom", "sensitive": true, "grants": [{"resource": "resource:aws:prod-docs-bucket", "actions": ["s3:PutObject"]}]}
  ]
}
```

## `--aws` — AWS IAM export

```json
{
  "account_id": "111122223333",
  "resources": [
    {"name": "prod-artifacts-bucket", "arn": "arn:aws:s3:::prod-artifacts-bucket", "resource_type": "bucket", "environment": "prod", "owner": "platform", "account": "111122223333", "sensitivity": "high"}
  ],
  "roles": [
    {
      "name": "prod-deploy",
      "arn": "arn:aws:iam::111122223333:role/prod-deploy",
      "account": "111122223333",
      "environment": "prod",
      "owner": "platform",
      "trust_policy": {
        "Version": "2012-10-17",
        "Statement": [
          {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:root"}, "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:PrincipalTag/repo": "acme/agent-platform"}}}
        ]
      },
      "policies": [
        {
          "name": "prod-deploy-policy",
          "document": {
            "Version": "2012-10-17",
            "Statement": [
              {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": ["arn:aws:s3:::prod-artifacts-bucket"]}
            ]
          }
        }
      ]
    }
  ]
}
```

### Resource fields

`name` required. `resource_type` (or `type`), `environment`, `owner`, `account`, `sensitivity` (`low|medium|high|critical`), `arn`. `account` defaults to the top-level `account_id`. Resource IDs are `resource:aws:<slug(name)>` regardless of ARN.

### Role and policy handling

- Node ID: `role:aws:<slug(name)>`, account from `account` → ARN account → top-level `account_id`.
- **Trust policy** (`trust_policy`): each `Allow` statement's `Principal` creates incoming `can_assume` edges to the role:
  - `Principal: "*"` or `{"AWS": "*"}`:
    - no `Condition` → `identity:public-unconstrained -[can_assume {public:true}]-> role`
    - with `Condition` → `identity:aws-public-constrained -[can_assume {conditions}]-> role` (not treated as unconstrained public by `AIG-006`)
  - `{"AWS": "arn:aws:iam::<acct>:root"}` or a 12-digit account → `identity:aws:account:<acct>`
  - `{"AWS": "arn:aws:iam::...:role/..."}` matching a role in the export (by ARN or name) → `role -[can_assume]-> role`; accounts may differ (`AIG-007`)
  - `{"Service": ...}` → `identity:aws:service:<slug>`; `{"Federated": ...}` → `identity:aws:federated:<slug>`
  - other ARNs → `identity:aws:principal:<slug>`
- **Permission policies** (`policies[]`): each statement's `Action` and `Resource` are read from `document.Statement` (object or array). `Effect: Deny` is ignored for allow edges. One `Policy` node per input policy aggregates all allow actions/resources.
  - `Action` containing `*`, `*:*` or `iam:*` marks the policy and role `admin=true`.
  - `Read`/`Write`/`Admin` flags come from action verbs (`get/list/describe/...` vs `put/create/update/delete/start/...`); unknown actions count as write.
  - Resource refs resolve by ID, ARN, name or ARN base to `resource:aws:<slug>` nodes. Unresolved refs become placeholder `resource:aws:<slug>` nodes (later importers can enrich them).
  - Resource ref `"*"` sets `wildcard_resources=true`; `Graph.Finalize()` expands it to `Policy -[allows {wildcard:true, admin/write flags}]-> Resource` for **every AWS resource in the graph** (provider match).
- `Condition` is preserved as sorted strings on the edge (e.g. `StringEquals:aws:PrincipalTag/repo=acme/agent-platform`) and shown in `aig explain` evidence.

### What is not modeled

`Deny`, `NotAction`, `NotResource`, permission boundaries, SCPs, resource-based policies, session policies, and policy variables are not evaluated. Conditions are recorded and displayed but not solved for satisfiability. Use this tool to find reachable-blast-radius paths and suspicious trust, not as an IAM policy simulator.

## `--k8s` — Kubernetes RBAC export

```json
{
  "cluster": "prod-us-east",
  "environment": "prod",
  "owner": "platform",
  "service_accounts": [
    {"namespace": "agents", "name": "release-agent", "workload": "agent:release-agent", "owner": "platform"}
  ],
  "roles": [
    {"kind": "Role", "namespace": "agents", "name": "secret-reader", "rules": [
      {"apiGroups": [""], "resources": ["secrets"], "resourceNames": ["prod-db-secret"], "verbs": ["get"]}
    ]}
  ],
  "bindings": [
    {"name": "release-agent-secret-reader", "namespace": "agents", "role_kind": "Role", "role_name": "secret-reader", "subjects": [
      {"kind": "ServiceAccount", "name": "release-agent", "namespace": "agents"}
    ]}
  ]
}
```

- Cluster node: `cluster:<slug(cluster)>`.
- Service accounts become Identity nodes `identity:k8s:<cluster>:<namespace>:<name>`. If `workload` is set (for example `agent:release-agent`), an edge `Workload -[uses_identity]-> Identity` is created; the workload node is merged with an Agent/Workflow node from another importer.
- Role node ID: `role:k8s:<cluster>:<scope>:<slug(name)>`, where scope is the namespace for `Role` and `cluster` for `ClusterRole`.
- Each role creates one Policy node and a `Role -[has_policy]-> Policy` edge.
- Rules:
  - `verbs` become actions and read/write/admin flags (`*` → admin; `get/list/watch` → read; mutation verbs → write; unknown → write).
  - `resources` + `resourceNames` produce `Policy -[allows]-> Resource` edges. Resource IDs are `resource:k8s:<cluster>:<resource>:<name-or-*>`. Resource type `secrets` gets `resource_type: "secret"` and sensitivity `critical`; `configmaps`, `pods`, `pods/exec`, `rbac`, etc. get their mapped types.
  - A rule with resource `*` and no `resourceNames` sets `wildcard_resources`; finalize expands it to every Kubernetes resource **in the same cluster**.
- Bindings: `Role` scope uses binding `namespace`; `ClusterRole` scope is `cluster`. ServiceAccount subjects create Identity nodes if missing; other kinds become `identity:k8s:<cluster>:<kind>:<slug(name)>`. Edge: `Identity -[bound_to]-> Role`.

`role_kind` defaults to `Role`. `resourceNames` is camelCase as in Kubernetes RBAC JSON.

## `--agent-preflight` — agent-preflight JSON report

Accepts the JSON report produced by `agent-preflight` (for example `agent-preflight check -path . -format json`):

```json
{
  "target": "/home/dev/agent-platform",
  "files": [".mcp.json", ".claude/settings.json"],
  "summary": {"errors": 1, "warnings": 1, "notes": 0},
  "findings": [
    {"rule_id": "mcp/plaintext-secret", "title": "Plaintext secret in MCP configuration", "severity": "error", "message": "...", "suggestion": "...", "file": ".mcp.json", "line": 8, "server": "docs"}
  ]
}
```

The importer creates:

- Agent `agent:<basename(target)>` (`.`/empty → `agent:workspace`) with attributes `preflight_target`, `preflight_files`, `preflight_findings`, `preflight_max_severity`, `discovered_mcp_servers`.
- One MCPServer `mcp:<slug(server)>` per unique `server` in findings (if not already defined).
- Edges `Agent -[uses]-> MCPServer` with evidence naming the preflight report.

The agent is merged with an Agent of the same ID from a GitHub/manifest export. No credentials are inferred from preflight findings.

## `--usage` — granted-vs-used events

Accepted shapes:

1. `{"events": [ ... ]}` (JSON document)
2. `[ ... ]` (JSON array)
3. One JSON event object
4. JSONL (one event object per line)

Event fields:

| Field | Required | Notes |
|---|---|---|
| `principal` | yes | Node ID, role/credential/agent name, role ARN, or `arn:aws:sts::<acct>:assumed-role/<Role>/<session>` |
| `action` | no | Observed action/verb (e.g. `s3:PutObject`, `rds:DescribeDBInstances`) |
| `resource` | no | Node ID, resource ARN or resource name |
| `timestamp` | no | RFC3339 or any string; sorted lexicographically in snapshots |
| `source` | no | Defaults to the importer source label |

Resolution:

- Principal: canonical ID if it exists; assumed-role ARN → role name; role ARN → matching `Role` by ARN or name; bare role name → matching Role; bare name → existing `credential:<name>`, `agent:<name>`, `workflow:<name>` or `identity:<name>`.
- Resource: canonical ID if it exists; role ARN/role name → Role; resource ARN/name → matching Resource.
- Exact duplicate events are ignored.

Usage powers:

- `AIG-008`: admin role with no usage event naming it as principal.
- `AIG-009`: sensitive credential with no usage event naming it as principal.
- `AIG-011`: granted actions on a `Credential -[grants]-> Resource` or `Policy -[allows]-> Resource` edge that no usage event exercises, matched per owning principal, target resource ID and action name. A policy's owning principals are its attached role(s) plus credentials that `maps_to` those roles (one-hop attribution). A wildcard action (`*`, `service:*`) is reported unused only when no matching action is observed for the owning principals on that resource.
- `aig least-privilege`: uses the same attribution to propose scoped wildcard policies (observed actions only), unused-action pruning and unused-grant removal.
- `snapshot.json` keeps the full usage event list so snapshots can be diffed and re-analyzed offline.

**Limitation:** multi-hop/transitive attribution is not modeled. Usage events for an agent, workflow or service-account identity do not mark a credential or role as used unless the event names the credential/role itself (or the credential `maps_to` the policy's role for `AIG-011`/least-privilege). Resource matching requires `resource` to resolve to the grant's target node; events with an empty `resource` or `action` do not exercise a grant. Export usage events per principal you want counted and cover a full observation window (30+ days recommended).

## Example export checklist

- [ ] No real secrets, tokens or customer data in manifest `url`, `description`, `scope` or ARN fields beyond what is necessary.
- [ ] `org`, `cluster`, `account` and environment values are consistent so wildcard expansion and cross-account checks behave correctly.
- [ ] Resource `sensitivity` is set (`critical` for secrets/customer databases, `high` for production stores, `medium`/`low` otherwise).
- [ ] Agent/MCP `internet_exposed` is set deliberately; it drives `AIG-003`.
- [ ] Usage export covers at least the last 30 days for dormant checks.
- [ ] Build with `--generated-at` when comparing snapshots in CI.

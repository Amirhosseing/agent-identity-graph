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
| AWS account | `identity:aws:account:<account_id>` | `identity:aws:account:111122223333` |
| AWS OIDC provider | `identity:aws:oidc:<slug(url)>` | `identity:aws:oidc:token-actions-githubusercontent-com` |
| GitHub team | `identity:github:<org>:team:<slug>` | `identity:github:acme:team:platform` |
| GitHub user/bot | `identity:github:user:<slug(login)>` | `identity:github:user:alice` |
| GitHub deploy key | `credential:github-deploy-key-<slug(org/repo)>-<id>` | `credential:github-deploy-key-acme-agent-platform-7` |
| GitHub repository | `resource:github:<org>/<repo>` (or merged `resource:<slug>` from `--github`) | `resource:github:acme/agent-platform` |
| K8s Role | `role:k8s:<cluster>:<scope>:<slug(name)>` | `role:k8s:prod-us-east:agents:agent-namespace-admin` |
| Policy | `policy:aws:<role>:<policy>` / `policy:k8s:<cluster>:<scope>:<role>` / `policy:vault:<policy>` / `policy:gcp:<project>:<slug(role)>` | `policy:aws:prod-deploy:prod-deploy-policy` |
| Resource | `resource:<provider>:<slug(name)>` | `resource:aws:prod-artifacts-bucket` |
| Vault policy role | `role:vault:<slug(policy)>` | `role:vault:ci-deploy` |
| Vault path resource | `resource:vault:<slug(path)>` | `resource:vault:secret-data-ci` |
| GCP service account | `identity:gcp:<slug(email)>` | `identity:gcp:ci-deploy-acme-prod-iam-gserviceaccount-com` |
| GCP project resource | `resource:gcp:<slug(project)>` | `resource:gcp:acme-prod` |
| GCP workload identity | `identity:gcp:workload:<slug(key)>` or the referenced node ID | `identity:gcp:workload:pool-a-prov-a-attribute-sub` |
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

## `--aws-iam` — AWS IAM collector export (`aws-iam-export/v1`)

Written by `aig collect aws` (see [README: live read-only collectors](../README.md#live-read-only-collectors)) and consumed by `aig build --aws-iam FILE`. A synthetic example is [`examples/fixtures/aws-iam-export.json`](../examples/fixtures/aws-iam-export.json).

```json
{
  "schema": "aws-iam-export/v1",
  "account_id": "111122223333",
  "region": "us-east-1",
  "roles": [
    {
      "name": "ci-deploy",
      "arn": "arn:aws:iam::111122223333:role/ci-deploy",
      "account": "111122223333",
      "path": "/",
      "environment": "prod",
      "owner": "platform",
      "trust_policy": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Federated": "token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity"}]},
      "inline_policies": [{"name": "ci-deploy-inline", "document": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["arn:aws:s3:::prod-artifacts-bucket"]}]}}],
      "attached_policies": [{"name": "ReadOnlyAccess", "arn": "arn:aws:iam::aws:policy/ReadOnlyAccess", "document": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "*"}]}}]
    }
  ],
  "oidc_providers": [
    {"arn": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com", "url": "token.actions.githubusercontent.com", "client_id_list": ["sts.amazonaws.com"], "thumbprint_list": ["6938..."], "account": "111122223333"}
  ]
}
```

Decoding is strict (`schema` must be `aws-iam-export/v1`; unknown fields are rejected). Mapping:

| Input | Node / edge |
|---|---|
| `account_id` (or the first role ARN account) | `Identity identity:aws:account:<account_id>` with `attributes.account_root: true` |
| `oidc_providers[]` | `Identity identity:aws:oidc:<slug(url)>` with `attributes.kind: "OIDCProvider"`, `oidc_provider: true`, `arn`, `url`, `client_ids` (sorted), `account` |
| `roles[]` | `Role role:aws:<slug(name)>` with `arn`, `account`, `path`, `description`, and the role's `environment`/`owner` when set |
| `roles[].trust_policy` | Identical semantics to `--aws`: public (`*`) → `identity:public-unconstrained` (no conditions) or `identity:aws-public-constrained`; `:root`/12-digit account → `identity:aws:account:<acct>`; role ARN/name → `Role -[can_assume]-> Role`; `Service` → `identity:aws:service:<slug>`; `Federated` matching an `oidc_providers[].url` → that OIDC Identity `-[can_assume]->` role; other `Federated`/ARN principals → `identity:aws:federated:<slug>` / `identity:aws:principal:<slug>`. All trust edges are `can_assume` with `conditions` preserved. |
| `roles[].inline_policies[]` and `roles[].attached_policies[]` | `Policy policy:aws:<slug(role)>:<slug(policy)>` with `attributes.actions`, `admin`, `wildcard_resources`, `role`, plus `inline: true` or `managed: true` + `arn`; `Role -[has_policy]-> Policy`; `Policy -[allows]-> Resource` per resolved resource |
| `attached_policies[].document.Statement[].Resource: "*"` | `wildcard_resources: true`, expanded by `Graph.Finalize()` to every AWS `Resource` in the graph (same as `--aws`) |

- `Effect: Deny` statements are skipped. `Action` lists are de-duplicated.
- Policy `Resource` references resolve by node ID, ARN, name or ARN base against resources already in the graph (for example from `--aws`); unresolved references become placeholder `resource:aws:<slug>` nodes so another importer can enrich them.
- The export never contains credentials. Trust policy documents are not secrets, but they can contain account IDs and principal ARNs — treat exports as confidential.
- The collector's `--environment`/`--owner` labels are copied onto imported roles and their policies.

## `--github-org` — GitHub organization collector export (`github-org-export/v1`)

Written by `aig collect github --org NAME` and consumed by `aig build --github-org FILE`. Synthetic example: [`examples/fixtures/github-org-export.json`](../examples/fixtures/github-org-export.json).

```json
{
  "schema": "github-org-export/v1",
  "org": "acme",
  "repos": [{"name": "agent-platform", "full_name": "acme/agent-platform", "private": true, "visibility": "private", "default_branch": "main", "html_url": "https://github.com/acme/agent-platform"}],
  "teams": [{"slug": "platform", "name": "Platform", "permission": "push", "repos": [{"repo": "acme/agent-platform", "permission": "admin"}]}],
  "deploy_keys": [{"repo": "acme/agent-platform", "id": 7, "title": "ci-deploy", "read_only": false, "key_type": "ssh-ed25519", "created_at": "2026-01-02T00:00:00Z"}],
  "collaborators": [{"repo": "acme/agent-platform", "login": "alice", "type": "User", "role_name": "admin"}]
}
```

Mapping (all nodes `provider: "github"`, `account: <org>`):

| Input | Node / edge |
|---|---|
| `repos[]` | `Resource resource:github:<org>/<repo>` with `resource_type: "repository"`, `org`, `repo`, `private`, `visibility`, `archived`, `fork`, `default_branch`, `url`. If a repository node already exists from `--github` (`resource:<slug(org/repo)>` or `resource:github:<org>/<repo>`), that node is reused and enriched. |
| `teams[]` | `Identity identity:github:<org>:team:<slug>` with `attributes.kind: "GitHubTeam"`, `team_slug`, `privacy`, `permission` |
| `teams[].repos[]` | `Identity (team) -[grants]-> Resource (repo)` with `actions` and `read`/`write`/`admin` flags from the permission: `pull`/`read` → `[repo:read]`; `triage` → `[repo:triage, repo:read]`; `push`/`write` → `[repo:write, repo:read]`; `maintain` → `[repo:maintain, repo:write, repo:read]`; `admin` → `[repo:admin, repo:write, repo:read]` |
| `deploy_keys[]` | `Credential credential:github-deploy-key-<slug(org/repo)>-<id>` (`kind: "deploy-key"`, `sensitive: true`, `sensitivity: "high"`, attributes `title`, `key_id`, `read_only`, `key_type`, `created_at`) `-[grants]->` repo with `[repo:read]` when `read_only`, else `[repo:write, repo:read]`. Key material is never part of the export. |
| `collaborators[]` | `Identity identity:github:user:<slug(login)>` (`kind: "GitHubUser"`, or `"GitHubBot"` when `type: "Bot"`) `-[grants]->` repo with the same permission→actions mapping (`role_name`) |

- Team, deploy-key and collaborator grants are ordinary `grants` edges, so `AIG-011` and `aig least-privilege` report unused GitHub access like any other grant. `repo:admin` / `repo:maintain` are classified as write, and `repo:admin` as admin (`model.ActionFlags` treats the verbs `admin` and `owner` as administrative).
- Because a grant is per identity (team, user or deploy key) and resource, a usage event from a **user** does not exercise a **team** grant for the same repository. Export usage at the principal granularity you want attributed (or use `--agent`/`--github` to express credentials that `maps_to` roles).
- Usage resource references can be `acme/agent-platform` (resolves by resource name) or the canonical node ID.
- Optional `repos[]` fields: `visibility` (defaults to `private`/`public` from `private`), `archived`, `fork`, `default_branch`, `html_url`.

## `--vault-policy` — HashiCorp Vault policy (HCL-ish text or JSON)

`aig build --vault-policy FILE` accepts three shapes:

1. Vault policy text (`vault policy read <name>` output), optionally with `#` or `//` comments:
   ```hcl
   path "secret/data/ci/*" {
     capabilities = ["read", "list"]
   }
   path "secret/data/ci/deploy-token" {
     capabilities = ["read", "create", "update", "delete"]
   }
   ```
   The policy name is `default` (use JSON to name it).
2. A JSON object `{"name": "ci-deploy", "policy": "path \"...\" { ... }"}`.
3. A JSON object `{"policies": [{"name": "...", "policy": "..."}, ...]}` or a JSON array of such objects.

Examples: [`examples/fixtures/vault-policy.hcl`](../examples/fixtures/vault-policy.hcl) and [`examples/fixtures/vault-policies.json`](../examples/fixtures/vault-policies.json).

Mapping:

| Input | Node / edge |
|---|---|
| each policy | `Role role:vault:<slug(name)>` (`attributes.kind: "VaultPolicy"`) and `Policy policy:vault:<slug(name)>`; `Role -[has_policy]-> Policy` carries all capabilities |
| each `path "<pattern>"` block | `Resource resource:vault:<slug(path)>` with `resource_type: "vault_path"`, `path`, `wildcard` (true when the path ends with `*`) |
| `capabilities = [...]` | `Policy -[allows]-> Resource` with `actions` = the sorted, de-duplicated capabilities (except `deny`) |

- Capability flags: `read`/`list` → read; `create`/`update`/`patch`/`delete` → write; `sudo` → admin + write. A path with only `deny` produces no grant edge and no resource node (deny overrides allow and is not a grant).
- Path prefixes `+` (prefix match) and `-` (exact match) are stripped; the leading `/` is removed. Matching is literal: a grant on `secret/data/ci/*` is a distinct resource from `secret/data/ci/deploy-token`; wildcard path patterns are not expanded to other paths. Usage events must name the path resource (for example `resource:vault:secret-data-ci`) or the path name.
- Paths under `secret/`, `kv/`, `transit/`, `database/` or containing `/secret` get `sensitivity: "high"` (other mount names are operator-defined and are not guessed).
- Supported syntax: `path "<pattern>" { capabilities = [...] }` with quoted or unquoted capability items. Other statements (for example `grant`, top-level assignments) are rejected with an error; unknown assignments inside a block (such as `allowed_parameters`) are ignored.
- No secrets are read or stored; the input is policy text only.

## `--gcp-iam` — GCP IAM export (`gcp-iam-export/v1`)

Synthetic example: [`examples/fixtures/gcp-iam.json`](../examples/fixtures/gcp-iam.json).

```json
{
  "schema": "gcp-iam-export/v1",
  "project": "acme-prod",
  "project_number": "123456789012",
  "service_accounts": [{"email": "ci-deploy@acme-prod.iam.gserviceaccount.com", "display_name": "CI deploy", "owner": "platform", "environment": "prod"}],
  "workload_identity_bindings": [
    {"principal": "workflow:acme/agent-platform:release.yml", "pool": "github-pool", "provider": "github-provider", "attribute": "attribute.repository/acme/agent-platform", "service_account": "ci-deploy@acme-prod.iam.gserviceaccount.com"}
  ],
  "bindings": [
    {"role": "roles/storage.objectAdmin", "members": ["serviceAccount:ci-deploy@acme-prod.iam.gserviceaccount.com"], "resources": ["//storage.googleapis.com/projects/_/buckets/prod-artifacts-bucket"]},
    {"role": "roles/owner", "members": ["serviceAccount:legacy-admin@acme-prod.iam.gserviceaccount.com"]}
  ],
  "grants": [
    {"principal": "credential:gcp-ci-key", "resource": "//storage.googleapis.com/projects/_/buckets/prod-artifacts-bucket", "actions": ["storage.objects.get", "storage.objects.create"]}
  ]
}
```

Mapping (nodes `provider: "gcp"`, `account: <project>`):

| Input | Node / edge |
|---|---|
| `project` | `Resource resource:gcp:<slug(project)>` with `resource_type: "project"`, `project`, `project_number` |
| `service_accounts[]` | `Identity identity:gcp:<slug(email)>` with `kind: "GCPServiceAccount"`, `email`, `display_name`, `disabled` |
| `workload_identity_bindings[]` | `Principal -[assumes]-> Identity (service account)` with `conditions: ["workloadIdentity:<pool>/<provider>/<attribute>"]` and evidence naming the attribute. `principal` may be an existing node ID, a canonical ID from another importer (`workflow:`, `agent:`, `credential:`, `role:` — linked directly so the path merges), or omitted (a synthetic `identity:gcp:workload:<slug>` node is created from pool/provider/attribute). |
| `bindings[]` | one `Policy policy:gcp:<slug(project)>:<slug(role)>` per role; each member `Identity -[has_policy]-> Policy`; `Policy -[allows]-> Resource` for each entry in `resources`, or for the project resource when `resources` is empty. Member prefixes: `serviceAccount:`, `user:`, `group:`, `domain:`, `principal:` (workload principal), or a bare canonical ID. |
| `grants[]` | `Principal -[grants]-> Resource` with the listed `actions` (principal may be a canonical ID from another importer such as `credential:` or `agent:`, or a GCP member string) |

- Role → action mapping: `roles/owner` → `[gcp:owner, *]` (admin); `roles/editor` → create/update/delete/get (write+read); `roles/viewer` → get/list (read); `roles/storage.objectViewer`/`objectAdmin`/`admin`; `roles/secretmanager.secretAccessor`/`admin`; `roles/iam.serviceAccountTokenCreator`/`serviceAccountUser`/`serviceAccountKeyAdmin`/`workloadIdentityUser`; `roles/run.invoker`; `roles/cloudfunctions.invoker`; `roles/container.developer`/`viewer`. Unknown/custom roles fall back to `[<role>]`, which `ActionFlags` classifies as write (not admin).
- Resource references resolve by existing node ID or `resource:gcp:<slug>`; unresolved references become placeholder resources whose `resource_type` is inferred from the reference (`//secretmanager.googleapis.com/...` or `.../secrets/...` → `secret`, `//storage.googleapis.com/...` or `gs://` → `bucket`, cloudsql → `database`, run/cloudfunctions → `service`, pubsub → `topic`, bigquery → `dataset`, else `resource`). `secret` and `database` resources get `sensitivity: "high"`.
- Not modeled: custom role definitions, IAM Conditions, deny policies, org/folder policy inheritance, service account keys, impersonation chains, GKE workload identity details.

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

- `AIG-008`: admin role with no in-window usage event naming it as principal.
- `AIG-009`: sensitive credential with no in-window usage event naming it as principal.
- `AIG-011`: granted actions on a `Credential -[grants]-> Resource` or `Policy -[allows]-> Resource` edge that no in-window usage event exercises, matched per attributed principal, target resource ID and action name. A wildcard action (`*`, `service:*`) is reported unused only when no matching action is observed for the attributed principals on that resource.
- `aig least-privilege`: uses the same attribution to propose scoped wildcard policies (observed actions only), unused-action pruning and unused-grant removal.
- `snapshot.json` keeps the full usage event list so snapshots can be diffed and re-analyzed offline.

### Transitive attribution and time windows

`aig analyze` and `aig least-privilege` accept `--since RFC3339`, `--until RFC3339` (both inclusive) and `--max-hops N` (default 3, valid 1–10; `--max-hops 1` = direct principal only). The same options exist in Go as `analyze.RunWithOptions`, `analyze.Options` and `leastpriv.BuildWithOptions(g, version, grants.Options{...})`.

**Attribution principals for a grant sourced at node S** = S itself plus every node that reaches S through at most `max-hops` attribution edges, traversed in reverse from S:

| Edge (from → to) | Meaning | Example |
|---|---|---|
| `maps_to` | credential → role | `credential:aws-prod-deploy -[maps_to]-> role:aws:prod-deploy` |
| `assumes` | workflow/identity → role or service account | `workflow:...:release.yml -[assumes]-> role:aws:partner-admin`; GCP workload identity → service account |
| `has_policy` | role → policy, or GCP member → role policy | `role:aws:prod-deploy -[has_policy]-> policy:aws:prod-deploy:prod-deploy-policy` |
| `has_credential` | agent / MCP server / workflow → credential | `agent:release-agent -[has_credential]-> credential:aws-prod-deploy` |
| `uses_identity` | workload → service-account identity | `agent:release-agent -[uses_identity]-> identity:k8s:...:release-agent` |
| `bound_to` | Kubernetes identity → role | `identity:k8s:... -[bound_to]-> role:k8s:...:config-reader` |
| `uses` | agent → MCP server / workflow | `agent:release-agent -[uses]-> workflow:...:release.yml` |

`can_assume` (trust) is **not** an attribution edge: a role that may assume another role has not exercised that role's permissions. Traversal is breadth-first, visits each node once (cycle-safe) and stops at `max-hops`.

Example: for `policy:aws:partner-admin:partner-admin` the attributed principals are the policy itself, `role:aws:partner-admin` (1 hop), `credential:legacy-admin-key` and `workflow:...:release.yml` (2 hops), and `agent:release-agent` (3 hops). A usage event from `agent:release-agent` with `action: s3:PutObject` and `resource: resource:aws:prod-artifacts-bucket` therefore exercises the policy's wildcard grant on that bucket. The multi-hop example lives in [`examples/fixtures/usage-multihop.json`](../examples/fixtures/usage-multihop.json) (the original demo usage remains direct-only, so demo counts are unchanged).

**Time window:** when `--since` and/or `--until` is set, usage events outside the inclusive bounds are dropped before evaluation. Events with an empty or non-RFC3339 timestamp are excluded when a window is set. A snapshot with no in-window events behaves like a snapshot without usage (`AIG-011` and least-privilege emit nothing; `AIG-008`/`AIG-009` report dormant nodes). Outputs record the options additively: `analyze --out json` adds `usage_since`/`usage_until` and non-default `max_hops`; `least-privilege --out json` adds `attribution: {since, until, max_hops}` and sets `usage_events` to the in-window count; Terraform output adds `# attribution: since=... until=... max_hops=...`. `aig diff` always evaluates both snapshots with default options.

**Limitations:** attribution follows only the edges above; resource matching requires `resource` to resolve to the grant's target node; events with an empty `resource` or `action` do not exercise a grant; wildcard Vault/GitHub paths are not expanded to other resources; `AIG-008`/`AIG-009` remain direct checks. Export usage events at the principal granularity you want counted and cover a full observation window (30+ days recommended).

## Example export checklist

- [ ] No real secrets, tokens or customer data in manifest `url`, `description`, `scope` or ARN fields beyond what is necessary.
- [ ] `org`, `cluster`, `account` and environment values are consistent so wildcard expansion and cross-account checks behave correctly.
- [ ] Resource `sensitivity` is set (`critical` for secrets/customer databases, `high` for production stores, `medium`/`low` otherwise).
- [ ] Agent/MCP `internet_exposed` is set deliberately; it drives `AIG-003`.
- [ ] Usage export covers at least the last 30 days for dormant checks.
- [ ] Build with `--generated-at` when comparing snapshots in CI.
- [ ] Collector exports (`aws-iam-export/v1`, `github-org-export/v1`) are stored with the same confidentiality as snapshots; they contain account IDs, role ARNs, repository names and trust-policy principals (never credentials or deploy-key material).
- [ ] When using `--since`/`--until`, record the window alongside the report (`analyze --out json` embeds `usage_since`/`usage_until`).

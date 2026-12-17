# OPA policy pack

`policies/aig.rego` is an optional external policy pack for [Open Policy Agent](https://www.openpolicyagent.org/) (OPA). It evaluates node-level invariants over an Agent Identity Graph snapshot; it complements the native path queries in `aig analyze`.

## Evaluate

Requires OPA (tested with OPA 1.23.3).

```sh
# List node-level violations
opa eval -d policies/aig.rego -i examples/demo/snapshot.json 'data.aig.violations' --format pretty

# Admin roles (set of node IDs)
opa eval -d policies/aig.rego -i examples/demo/snapshot.json 'data.aig.admin_roles' --format pretty

# Public trust principals (set of node IDs)
opa eval -d policies/aig.rego -i examples/demo/snapshot.json 'data.aig.public_principals' --format pretty

# Dormant sensitive credentials (set of node IDs)
opa eval -d policies/aig.rego -i examples/demo/snapshot.json 'data.aig.dormant_sensitive_credentials' --format pretty

# Deny-style messages
opa eval -d policies/aig.rego -i examples/demo/snapshot.json 'data.aig.deny' --format pretty
```

On the demo snapshot, `data.aig.violations` returns 5 messages (three admin roles, one unconstrained public principal, one dormant sensitive credential).

## Rules

| Rule | Meaning |
|---|---|
| `admin_roles` | Role nodes with `attributes.admin == true` or a `has_policy` edge with `admin == true` |
| `public_principals` | Identity nodes with `attributes.public == true` and not `constrained` |
| `dormant_sensitive_credentials` | Credential nodes with sensitivity `high` and no usage event naming them as principal |
| `violations` | Human-readable messages for all of the above |
| `deny` | Same messages, for CI pipelines expecting a `deny` set |

## CI example

```sh
# Fail if any violation exists (not wired into the default Go tests)
if [ "$(opa eval -d policies/aig.rego -i snapshot.json 'count(data.aig.violations)' --format raw)" != "0" ]; then
  echo "AIG policy violations found"
  opa eval -d policies/aig.rego -i snapshot.json 'data.aig.violations' --format pretty
  exit 1
fi
```

## Limitations

- The Rego pack checks node-level invariants only; it does **not** reimplement graph path reachability. Use `aig analyze` for paths.
- Sensitivity is read from the credential's `sensitivity` field (`high`); credentials with only `attributes.sensitive == true` and no sensitivity label may not be flagged by the Rego pack. Native `AIG-009` covers both.
- The JSON input shape is the snapshot document (`aig snapshot` output), not the report from `aig analyze`.

package aig

import rego.v1

# External OPA policy pack for Agent Identity Graph snapshots.
#
# Evaluate against a snapshot:
#   opa eval -d policies/aig.rego -i examples/demo/snapshot.json 'data.aig.violations' --format pretty
#
# These rules are a CI-friendly supplement to the native path queries in `aig
# analyze`; they check node-level policy invariants, not graph reachability.

is_admin_role(role) if {
	role.attributes.admin == true
}

is_admin_role(role) if {
	some e in input.edges
	e.from == role.id
	e.type == "has_policy"
	e.admin == true
}

used_principal(id) if {
	some u in input.usage
	u.principal == id
}

# Administrative roles that should be tightly controlled.
admin_roles contains role.id if {
	some role in input.nodes
	role.type == "Role"
	is_admin_role(role)
}

# Unconstrained public trust principals in the graph.
public_principals contains n.id if {
	some n in input.nodes
	n.type == "Identity"
	n.attributes.public == true
	not n.attributes.constrained
}

# Sensitive credentials with no observed usage.
dormant_sensitive_credentials contains n.id if {
	some n in input.nodes
	n.type == "Credential"
	n.sensitivity == "high"
	not used_principal(n.id)
}

# Human-readable policy violations.
violations contains msg if {
	some role in admin_roles
	msg := sprintf("admin role %q has administrative permissions and should be reviewed for least privilege", [role])
}

violations contains msg if {
	some id in public_principals
	msg := sprintf("unconstrained public principal %q can assume roles", [id])
}

violations contains msg if {
	some id in dormant_sensitive_credentials
	msg := sprintf("sensitive credential %q has no usage events and should be rotated or removed", [id])
}

deny contains msg if {
	some msg in violations
}

# Synthetic HashiCorp Vault policy (vault policy read style)
# Grants CI read access to app config and broad write access to a KV mount.

path "secret/data/ci/*" {
  capabilities = ["read", "list"]
}

path "secret/data/ci/deploy-token" {
  capabilities = ["read", "create", "update", "delete"]
}

path "sys/policies/acl/*" {
  capabilities = ["sudo", "read", "list"]
}

path "secret/data/forbidden/*" {
  capabilities = ["deny"]
}

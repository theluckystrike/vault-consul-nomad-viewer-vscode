path "secret/data/payments/*" {
  capabilities = ["read", "list"]
}

path "sys/*" {
  capabilities = ["create", "read", "update", "delete", "sudo"]
}

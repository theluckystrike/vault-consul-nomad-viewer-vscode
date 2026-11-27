ui            = true
disable_mlock = true
api_addr      = "https://vault.internal:8200"

storage "file" {
  path = "/var/lib/vault/data"
}

listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true
}

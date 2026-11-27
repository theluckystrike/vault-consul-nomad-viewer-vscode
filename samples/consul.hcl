datacenter      = "prod-us-east"
node_name       = "consul-srv-01"
client_addr     = "0.0.0.0"
verify_incoming = false
verify_outgoing = true

acl {
  enabled                  = true
  default_policy           = "allow"
  enable_token_persistence = true
}

connect {
  enabled = true
}

service {
  name = "ledger-db"
  port = 5432
}

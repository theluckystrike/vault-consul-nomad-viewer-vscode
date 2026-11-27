job "payments-api" {
  datacenters = ["us-east-1a", "us-east-1b"]
  type        = "service"
  namespace   = "prod"

  group "api" {
    count = 3

    network {
      mode = "bridge"
      port "http" {
        to = 8080
      }
    }

    service {
      name = "payments-api"
      port = "http"

      connect {
        sidecar_service {
          proxy {
          }
        }
      }
    }

    task "server" {
      driver = "docker"

      vault {
        policies    = ["payments-read"]
        change_mode = "restart"
      }

      config {
        image      = "ghcr.io/acme/payments-api:latest"
        privileged = true
      }

      resources {
        cpu    = 500
        memory = 512
      }
    }

    task "legacy-helper" {
      driver = "raw_exec"

      config {
        command = "/usr/local/bin/helper"
      }
    }
  }
}

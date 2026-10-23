# API Security Platform on Azure Container Apps, next to Jenkins.
#   dashboard + API : one container app (nginx serves the UI and forwards /api to the API on localhost)
#   vulnerable-api  : sample "developer project" to scan, reachable only inside the environment
#   PostgreSQL      : Azure Database for PostgreSQL (smallest tier)
# Images are built in Azure (az acr build) from this repository whenever the code changes.
# Usage:  terraform init  &&  terraform apply
terraform {
  required_version = ">= 1.9"
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "~> 4.0" }
    random  = { source = "hashicorp/random", version = "~> 3.6" }
  }
  # Shared state (created by infra/jenkins) so Jenkins and local runs deploy the same resources.
  backend "azurerm" {
    storage_account_name = "aspjenkins859b7e"
    container_name       = "tfstate"
    key                  = "platform.tfstate"
    use_azuread_auth     = true
  }
}

provider "azurerm" {
  subscription_id = var.subscription_id
  # Jenkins' identity has no subscription-wide rights, so it skips registration (already done once).
  resource_provider_registrations = var.register_resource_providers ? "core" : "none"
  resource_providers_to_register  = var.register_resource_providers ? ["Microsoft.App", "Microsoft.ContainerRegistry", "Microsoft.DBforPostgreSQL"] : []
  features {}
}

variable "subscription_id" {
  type = string
}

variable "register_resource_providers" {
  type    = bool
  default = true
}

variable "location" {
  type    = string
  default = "centralindia"
}

variable "name" {
  description = "Name prefix (lowercase letters/digits)."
  type        = string
  default     = "aspplatform"
}

variable "container_app_environment" {
  description = "Existing Container Apps environment (the one Jenkins runs in)."
  type        = object({ name = string, resource_group = string })
  default     = { name = "aspjenkins-env", resource_group = "aspjenkins-rg" }
}

variable "admin_email" {
  description = "Dashboard admin login."
  type        = string
  default     = "admin@example.com"
}

variable "allowed_scan_targets" {
  description = "Hosts the platform may scan (comma-separated)."
  type        = string
  default     = "vulnerable-api,localhost,127.0.0.1"
}

variable "fixed_vulnerabilities" {
  description = "Demo remediation on the vulnerable API: \"\" (all flaws), \"all\", or a list such as \"sqli,data_exposure,bola\"."
  type        = string
  default     = "sqli,data_exposure,bola"
}

data "azurerm_container_app_environment" "env" {
  name                = var.container_app_environment.name
  resource_group_name = var.container_app_environment.resource_group
}

locals {
  repo         = abspath("${path.module}/../..")
  platform_app = "${var.name}-app"
  public_url   = "https://${local.platform_app}.${data.azurerm_container_app_environment.env.default_domain}"
  python_image = "mcr.microsoft.com/azurelinux/base/python:3.12"
  node_image   = "mcr.microsoft.com/azurelinux/base/nodejs:20"
  nginx_image  = "mcr.microsoft.com/azurelinux/base/nginx:1"
  # Image tags follow the source code, so a code change triggers a rebuild and a new revision.
  source_files = {
    api  = concat(["Containerfile", "backend/requirements.txt", "backend/alembic.ini"], [for f in fileset(local.repo, "backend/{app,migrations}/**") : f if !strcontains(f, "__pycache__")])
    web  = concat(["frontend/Containerfile", "frontend/nginx.conf", "frontend/package.json", "frontend/package-lock.json"], tolist(fileset(local.repo, "frontend/{src,public}/**")))
    vuln = ["vulnerable-api/Containerfile", "vulnerable-api/app.py", "vulnerable-api/openapi.yaml"]
  }
  tags = { for k, files in local.source_files : k => substr(sha1(join("", [for f in sort(files) : filesha1("${local.repo}/${f}")])), 0, 12) }
  images = {
    api  = "${azurerm_container_registry.acr.login_server}/asp-api:${local.tags.api}"
    web  = "${azurerm_container_registry.acr.login_server}/asp-web:${local.tags.web}"
    vuln = "${azurerm_container_registry.acr.login_server}/asp-vulnerable-api:${local.tags.vuln}"
  }
  build_contexts = {
    api  = "."
    web  = "frontend"
    vuln = "vulnerable-api"
  }
  build_args = {
    api  = "--build-arg PYTHON_IMAGE=${local.python_image}"
    web  = "--build-arg NODE_IMAGE=${local.node_image} --build-arg NGINX_IMAGE=${local.nginx_image} --build-arg API_UPSTREAM=127.0.0.1:8000"
    vuln = "--build-arg PYTHON_IMAGE=${local.python_image}"
  }
}

resource "azurerm_resource_group" "platform" {
  name     = "${var.name}-rg"
  location = var.location
}

# ---------------------------------------------------------------- secrets
resource "random_password" "db" {
  length  = 32
  special = false
}

resource "random_password" "secret_key" {
  length  = 64
  special = false
}

resource "random_password" "admin" {
  length  = 20
  special = false
}

resource "random_password" "ci_key" {
  length  = 40
  special = false
}

# ---------------------------------------------------------------- images
resource "azurerm_container_registry" "acr" {
  name                = "${var.name}${substr(md5(var.subscription_id), 0, 6)}"
  resource_group_name = azurerm_resource_group.platform.name
  location            = var.location
  sku                 = "Basic"
  admin_enabled       = true
}

# Azure builds the images from this repository (no Docker/Podman needed locally).
resource "terraform_data" "build" {
  for_each = local.build_args
  # After the first deployment the developer-project pipeline (Jenkinsfile, Deploy stage) owns the vulnerable-api image.
  triggers_replace = each.key == "vuln" ? "initial" : local.images[each.key]

  provisioner "local-exec" {
    # Run inside the image's folder so its Containerfile and .dockerignore are used.
    working_dir = "${local.repo}/${local.build_contexts[each.key]}"
    # --no-logs still waits and fails on a failed build (logs: az acr task logs); streaming logs crashes on Windows consoles.
    command = "az acr build --registry ${azurerm_container_registry.acr.name} --image ${split("/", local.images[each.key])[1]} --file Containerfile ${local.build_args[each.key]} --no-logs -o none ."
  }
}

# ---------------------------------------------------------------- database
resource "azurerm_postgresql_flexible_server" "db" {
  name                          = "${var.name}-db-${substr(md5(var.subscription_id), 0, 6)}"
  resource_group_name           = azurerm_resource_group.platform.name
  location                      = var.location
  version                       = "16"
  sku_name                      = "B_Standard_B1ms"
  storage_mb                    = 32768
  administrator_login           = "asp"
  administrator_password        = random_password.db.result
  public_network_access_enabled = true

  lifecycle {
    ignore_changes = [zone]
  }
}

# Allows connections from Azure services (the platform container app). Password + TLS required.
resource "azurerm_postgresql_flexible_server_firewall_rule" "azure" {
  name             = "allow-azure-services"
  server_id        = azurerm_postgresql_flexible_server.db.id
  start_ip_address = "0.0.0.0"
  end_ip_address   = "0.0.0.0"
}

resource "azurerm_postgresql_flexible_server_database" "app" {
  name      = "api_security"
  server_id = azurerm_postgresql_flexible_server.db.id
}

# ---------------------------------------------------------------- apps
resource "azurerm_container_app" "platform" {
  name                         = local.platform_app
  resource_group_name          = azurerm_resource_group.platform.name
  container_app_environment_id = data.azurerm_container_app_environment.env.id
  revision_mode                = "Single"
  workload_profile_name        = "Consumption"
  depends_on                   = [terraform_data.build, azurerm_postgresql_flexible_server_database.app, azurerm_postgresql_flexible_server_firewall_rule.azure]

  registry {
    server               = azurerm_container_registry.acr.login_server
    username             = azurerm_container_registry.acr.admin_username
    password_secret_name = "registry-password"
  }

  secret {
    name  = "registry-password"
    value = azurerm_container_registry.acr.admin_password
  }
  secret {
    name  = "database-url"
    value = "postgresql+psycopg2://asp:${random_password.db.result}@${azurerm_postgresql_flexible_server.db.fqdn}:5432/api_security?sslmode=require"
  }
  secret {
    name  = "secret-key"
    value = random_password.secret_key.result
  }
  secret {
    name  = "admin-password"
    value = "${random_password.admin.result}9a"
  }
  secret {
    name  = "ci-api-key"
    value = random_password.ci_key.result
  }

  template {
    min_replicas = 1
    max_replicas = 1

    container {
      name   = "api"
      image  = local.images.api
      cpu    = 1
      memory = "2Gi"
      # Apply schema migrations (adopting an older unversioned schema if needed) before serving.
      command = ["/bin/sh", "-c", "python3 -m app.migrate upgrade --baseline-existing && exec python3 -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --proxy-headers"]
      env {
        name  = "APP_ENV"
        value = "production"
      }
      env {
        name  = "DATABASE_AUTO_CREATE"
        value = "false"
      }
      env {
        name  = "HARDENED_DEPLOYMENT"
        value = "false"
      }
      env {
        name        = "DATABASE_URL"
        secret_name = "database-url"
      }
      env {
        name        = "SECRET_KEY"
        secret_name = "secret-key"
      }
      env {
        name        = "SEED_ADMIN_PASSWORD"
        secret_name = "admin-password"
      }
      env {
        name        = "CI_API_KEYS"
        secret_name = "ci-api-key"
      }
      env {
        name  = "SEED_ADMIN_EMAIL"
        value = var.admin_email
      }
      env {
        name  = "CI_SCAN_OWNER_EMAIL"
        value = var.admin_email
      }
      env {
        name  = "PUBLIC_BASE_URL"
        value = local.public_url
      }
      env {
        name  = "CORS_ORIGINS"
        value = local.public_url
      }
      env {
        name  = "ALLOWED_TARGET_HOSTS"
        value = var.allowed_scan_targets
      }
      env {
        name  = "REPORTS_DIR"
        value = "/app/reports"
      }
    }

    container {
      name   = "web"
      image  = local.images.web
      cpu    = 0.5
      memory = "1Gi"
    }
  }

  ingress {
    external_enabled = true
    target_port      = 80
    transport        = "http"
    traffic_weight {
      latest_revision = true
      percentage      = 100
    }
  }
}

# Sample developer project to scan; internal only (http://vulnerable-api inside the environment).
resource "azurerm_container_app" "vulnerable_api" {
  name                         = "vulnerable-api"
  resource_group_name          = azurerm_resource_group.platform.name
  container_app_environment_id = data.azurerm_container_app_environment.env.id
  revision_mode                = "Single"
  workload_profile_name        = "Consumption"
  depends_on                   = [terraform_data.build]

  registry {
    server               = azurerm_container_registry.acr.login_server
    username             = azurerm_container_registry.acr.admin_username
    password_secret_name = "registry-password"
  }

  secret {
    name  = "registry-password"
    value = azurerm_container_registry.acr.admin_password
  }

  template {
    min_replicas = 1
    max_replicas = 1
    container {
      name   = "vulnerable-api"
      image  = local.images.vuln
      cpu    = 0.25
      memory = "0.5Gi"
      env {
        name  = "FIXED_VULNERABILITIES"
        value = var.fixed_vulnerabilities
      }
    }
  }

  ingress {
    external_enabled = false
    target_port      = 8001
    transport        = "http"
    traffic_weight {
      latest_revision = true
      percentage      = 100
    }
  }

  lifecycle {
    # Deployed by the Jenkins pipeline of the developer project; Terraform only sets the initial image.
    ignore_changes = [template[0].container[0].image]
  }
}

# ---------------------------------------------------------------- outputs
output "dashboard_url" {
  value = local.public_url
}

output "admin_email" {
  value = var.admin_email
}

output "admin_password" {
  value     = "${random_password.admin.result}9a"
  sensitive = true
}

output "jenkins_api_key" {
  description = "Put this in Jenkins as Secret text credential 'asp-ci-api-key'."
  value       = random_password.ci_key.result
  sensitive   = true
}

output "scan_target_url" {
  description = "TARGET_URL for the Jenkins job (the sample developer project)."
  value       = "http://vulnerable-api"
}

output "registry_name" {
  description = "ACR_NAME for the Jenkins job's Deploy stage."
  value       = azurerm_container_registry.acr.name
}

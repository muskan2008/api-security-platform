# Jenkins on Azure Container Apps — Jenkins image with Azure CLI + Terraform (./image/Containerfile), HTTPS URL
# from Azure, Jenkins login required, Jenkins data kept on an Azure file share. Jenkins signs in to Azure
# with its managed identity to deploy infra/platform and the developer project.
# Usage:  terraform init  &&  terraform apply   (apply infra/platform before the first apply that grants rights)
terraform {
  required_version = ">= 1.9"
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "~> 4.0" }
  }
}

provider "azurerm" {
  subscription_id = var.subscription_id
  # New subscriptions are not registered for Container Apps by default.
  resource_providers_to_register = ["Microsoft.App", "Microsoft.ContainerRegistry"]
  features {}
}

variable "subscription_id" {
  description = "Azure subscription to deploy into."
  type        = string
}

variable "location" {
  description = "Azure region, e.g. centralindia, eastus."
  type        = string
  default     = "centralindia"
}

variable "name" {
  description = "Name prefix for the resources (lowercase letters and digits)."
  type        = string
  default     = "aspjenkins"
  validation {
    condition     = can(regex("^[a-z][a-z0-9]{2,15}$", var.name))
    error_message = "Use 3-16 lowercase letters/digits, starting with a letter."
  }
}

variable "allowed_ip_ranges" {
  description = "Optional IP ranges (CIDR, e.g. 203.0.113.0/24) allowed to open Jenkins. Empty = reachable from anywhere, protected by Jenkins login."
  type        = list(string)
  default     = []
}

variable "platform_resource_group" {
  description = "Resource group of the platform (infra/platform) that Jenkins deploys. Apply infra/platform once before granting."
  type        = string
  default     = "aspplatform-rg"
}

data "azurerm_client_config" "current" {}

data "azurerm_resource_group" "platform" {
  name = var.platform_resource_group
}

locals {
  # The image tag follows the Containerfile, so changing it rebuilds Jenkins.
  jenkins_image = "${azurerm_container_registry.jenkins.login_server}/jenkins:${substr(filesha1("${path.module}/image/Containerfile"), 0, 12)}"
}

resource "azurerm_resource_group" "jenkins" {
  name     = "${var.name}-rg"
  location = var.location
}

# Persistent JENKINS_HOME (jobs, plugins, users, build history).
resource "azurerm_storage_account" "jenkins" {
  name                     = "${var.name}${substr(md5(var.subscription_id), 0, 6)}"
  resource_group_name      = azurerm_resource_group.jenkins.name
  location                 = var.location
  account_tier             = "Standard"
  account_replication_type = "LRS"
  min_tls_version          = "TLS1_2"
}

resource "azurerm_storage_share" "jenkins_home" {
  name               = "jenkins-home"
  storage_account_id = azurerm_storage_account.jenkins.id
  quota              = 50
}

# Terraform state of infra/platform, shared by Jenkins and local runs (Azure AD auth, no keys).
resource "azurerm_storage_container" "tfstate" {
  name                  = "tfstate"
  storage_account_id    = azurerm_storage_account.jenkins.id
  container_access_type = "private"
}

# Custom Jenkins image (Jenkins + Azure CLI + Terraform), built in Azure.
resource "azurerm_container_registry" "jenkins" {
  name                = "${var.name}acr${substr(md5(var.subscription_id), 0, 6)}"
  resource_group_name = azurerm_resource_group.jenkins.name
  location            = var.location
  sku                 = "Basic"
  admin_enabled       = true
}

resource "terraform_data" "jenkins_image" {
  triggers_replace = local.jenkins_image

  provisioner "local-exec" {
    working_dir = "${path.module}/image"
    command     = "az acr build --registry ${azurerm_container_registry.jenkins.name} --image ${split("/", local.jenkins_image)[1]} --file Containerfile --no-logs -o none ."
  }
}

resource "azurerm_container_app_environment" "jenkins" {
  name                = "${var.name}-env"
  location            = var.location
  resource_group_name = azurerm_resource_group.jenkins.name

  # Azure adds this default profile; declaring it keeps Terraform from trying to remove it.
  workload_profile {
    name                  = "Consumption"
    workload_profile_type = "Consumption"
  }
}

resource "azurerm_container_app_environment_storage" "jenkins_home" {
  name                         = "jenkins-home"
  container_app_environment_id = azurerm_container_app_environment.jenkins.id
  account_name                 = azurerm_storage_account.jenkins.name
  access_key                   = azurerm_storage_account.jenkins.primary_access_key
  share_name                   = azurerm_storage_share.jenkins_home.name
  access_mode                  = "ReadWrite"
}

# Identity of the Jenkins pipelines in Azure.
resource "azurerm_user_assigned_identity" "jenkins" {
  name                = "${var.name}-identity"
  resource_group_name = azurerm_resource_group.jenkins.name
  location            = var.location
}

resource "azurerm_container_app" "jenkins" {
  name                         = "${var.name}-app"
  resource_group_name          = azurerm_resource_group.jenkins.name
  container_app_environment_id = azurerm_container_app_environment.jenkins.id
  revision_mode                = "Single"
  workload_profile_name        = "Consumption"
  depends_on                   = [terraform_data.jenkins_image]

  # Pipelines sign in to Azure as this identity (az login --identity); no stored cloud secrets.
  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.jenkins.id]
  }

  registry {
    server               = azurerm_container_registry.jenkins.login_server
    username             = azurerm_container_registry.jenkins.admin_username
    password_secret_name = "registry-password"
  }

  secret {
    name  = "registry-password"
    value = azurerm_container_registry.jenkins.admin_password
  }

  template {
    min_replicas = 1 # Jenkins must keep running
    max_replicas = 1 # and must never run twice on the same JENKINS_HOME

    container {
      name   = "jenkins"
      image  = local.jenkins_image
      cpu    = 2
      memory = "4Gi"
      env {
        name  = "AZURE_CLIENT_ID" # az login --identity --client-id "$AZURE_CLIENT_ID"
        value = azurerm_user_assigned_identity.jenkins.client_id
      }
      volume_mounts {
        name = "jenkins-home"
        path = "/var/jenkins_home"
      }
    }

    volume {
      name         = "jenkins-home"
      storage_type = "AzureFile"
      storage_name = azurerm_container_app_environment_storage.jenkins_home.name
      # Owner-only and executable: Jenkins/git run helper scripts from JENKINS_HOME, and ssh rejects
      # private-key files readable by group/others (SMB shares ignore chmod, so the mount sets the mode).
      mount_options = "uid=1000,gid=1000,dir_mode=0700,file_mode=0700,mfsymlinks,nobrl"
    }
  }

  ingress {
    external_enabled = true
    target_port      = 8080
    transport        = "http"
    traffic_weight {
      latest_revision = true
      percentage      = 100
    }
    dynamic "ip_security_restriction" {
      for_each = var.allowed_ip_ranges
      content {
        name             = "allowed-${ip_security_restriction.key}"
        action           = "Allow"
        ip_address_range = ip_security_restriction.value
      }
    }
  }
}

output "jenkins_url" {
  value = "https://${azurerm_container_app.jenkins.ingress[0].fqdn}"
}

# ---------------------------------------------------------------- deploy permissions (least privilege)
# Deploy the platform and the developer project (build images, update container apps, database).
resource "azurerm_role_assignment" "jenkins_platform" {
  scope                = data.azurerm_resource_group.platform.id
  role_definition_name = "Contributor"
  principal_id         = azurerm_user_assigned_identity.jenkins.principal_id
}

# Platform apps run in this environment; creating/updating them needs access to it.
resource "azurerm_role_assignment" "jenkins_environment" {
  scope                = azurerm_container_app_environment.jenkins.id
  role_definition_name = "Contributor"
  principal_id         = azurerm_user_assigned_identity.jenkins.principal_id
}

# Read/write the platform's Terraform state: Jenkins and whoever runs this configuration.
resource "azurerm_role_assignment" "tfstate" {
  for_each = {
    jenkins = azurerm_user_assigned_identity.jenkins.principal_id
    admin   = data.azurerm_client_config.current.object_id
  }
  scope                = azurerm_storage_container.tfstate.id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = each.value
}

output "terraform_state" {
  description = "Backend used by infra/platform."
  value       = "storage account ${azurerm_storage_account.jenkins.name}, container ${azurerm_storage_container.tfstate.name}"
}

output "initial_admin_password_location" {
  value = "Azure Portal > Storage account ${azurerm_storage_account.jenkins.name} > File shares > jenkins-home > secrets > initialAdminPassword (download and open)"
}

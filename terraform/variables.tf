variable "project_id" {
  description = "Target GCP project ID."
  type        = string
}

variable "github_repository" {
  description = "GitHub repository in 'owner/repo' format allowed to authenticate via OIDC."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", var.github_repository))
    error_message = "github_repository must use 'owner/repo' format."
  }
}

variable "allowed_branch" {
  description = "Optional branch name restriction (e.g., 'main') enforced in the OIDC attribute condition."
  type        = string
  default     = null
}

variable "allowed_environment" {
  description = "Optional GitHub Actions deployment environment restriction enforced in the OIDC attribute condition."
  type        = string
  default     = null
}

variable "pool_id" {
  description = "Workload Identity Pool ID."
  type        = string
  default     = "github-actions-pool"
}

variable "provider_id" {
  description = "Workload Identity Provider ID."
  type        = string
  default     = "github-oidc-provider"
}

variable "service_account_id" {
  description = "ID for the dedicated least-privilege GCP Service Account."
  type        = string
  default     = "gh-actions-deployer"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.service_account_id))
    error_message = "service_account_id must be 6-30 lowercase letters, digits, or hyphens."
  }
}

variable "iam_roles" {
  description = "Explicit least-privilege GCP IAM roles granted to the CI/CD Service Account."
  type        = set(string)
  default     = ["roles/artifactregistry.writer"]

  validation {
    condition     = length(var.iam_roles) > 0
    error_message = "At least one least-privilege IAM role must be specified."
  }

  validation {
    condition = length(setintersection(var.iam_roles, toset([
      "roles/owner",
      "roles/editor",
      "roles/iam.securityAdmin",
    ]))) == 0
    error_message = "Broad primitive roles (roles/owner, roles/editor, roles/iam.securityAdmin) are disallowed. Use least-privilege roles."
  }
}

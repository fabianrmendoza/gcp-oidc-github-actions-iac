locals {
  oidc_condition_clauses = compact([
    "assertion.repository == '${var.github_repository}'",
    var.allowed_branch != null ? "assertion.ref == 'refs/heads/${var.allowed_branch}'" : "",
    var.allowed_environment != null ? "assertion.environment == '${var.allowed_environment}'" : "",
  ])

  attribute_condition = join(" && ", local.oidc_condition_clauses)
}

resource "google_iam_workload_identity_pool" "github" {
  project                   = var.project_id
  workload_identity_pool_id = var.pool_id
  display_name              = "GitHub Actions Pool"
  description               = "Keyless OIDC Workload Identity Pool for GitHub Actions"
}

resource "google_iam_workload_identity_pool_provider" "github_oidc" {
  project                            = var.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.github.workload_identity_pool_id
  workload_identity_pool_provider_id = var.provider_id
  display_name                       = "GitHub OIDC Provider"
  description                        = "Scoped OIDC provider for ${var.github_repository}"

  attribute_mapping = {
    "google.subject"             = "assertion.sub"
    "attribute.actor"            = "assertion.actor"
    "attribute.repository"       = "assertion.repository"
    "attribute.repository_owner" = "assertion.repository_owner"
    "attribute.ref"              = "assertion.ref"
  }

  attribute_condition = local.attribute_condition

  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}

resource "google_service_account" "cicd" {
  project      = var.project_id
  account_id   = var.service_account_id
  display_name = "GitHub Actions (${var.github_repository})"
  description  = "Least-privilege Service Account impersonated via GitHub OIDC"
}

resource "google_service_account_iam_member" "wif_impersonation" {
  service_account_id = google_service_account.cicd.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.repository/${var.github_repository}"
}

resource "google_project_iam_member" "cicd_roles" {
  for_each = var.iam_roles

  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.cicd.email}"
}

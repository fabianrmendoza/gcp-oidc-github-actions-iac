output "workload_identity_pool_name" {
  description = "Full resource name of the Workload Identity Pool."
  value       = google_iam_workload_identity_pool.github.name
}

output "workload_identity_provider_name" {
  description = "Full resource name of the Workload Identity Provider (use as GCP_WIF_PROVIDER)."
  value       = google_iam_workload_identity_pool_provider.github_oidc.name
}

output "service_account_email" {
  description = "Email of the dedicated least-privilege Service Account (use as GCP_SERVICE_ACCOUNT)."
  value       = google_service_account.cicd.email
}

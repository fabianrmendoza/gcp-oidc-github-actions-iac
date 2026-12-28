# GCP Keyless CI/CD with GitHub Actions (OIDC) — Pulumi & Terraform

[![CI](https://github.com/fabianrmendoza/gcp-oidc-github-actions-iac/actions/workflows/ci.yml/badge.svg)](https://github.com/fabianrmendoza/gcp-oidc-github-actions-iac/actions/workflows/ci.yml)

Reusable Infrastructure-as-Code reference implementations (**Pulumi in TypeScript** and **Terraform**) for replacing long-lived static GCP service-account JSON keys in GitHub Actions with **keyless OpenID Connect (OIDC) authentication** via **GCP Workload Identity Federation** and **least-privilege IAM**.

Includes a zero-dependency **Python IAM audit CLI** (`scripts/audit_iam.py`) to detect existing user-managed static service-account keys and overly broad primitive IAM roles (`roles/owner`, `roles/editor`) before and after migration.

---

## Why Keyless OIDC?

Static GCP service-account keys stored as CI/CD secrets introduce long-lived credential exposure, manual key rotation overhead, and audit friction. Workload Identity Federation exchanges a short-lived GitHub OIDC JWT for a scoped GCP access token without storing any static secrets.

```text
GitHub Actions Workflow (id-token: write)
  │
  │ 1. Requests signed OIDC JWT (scoped to repo / ref / env)
  ▼
GCP Workload Identity Pool & OIDC Provider
  │
  │ 2. Verifies issuer + strict attribute_condition (repo + optional branch/env)
  ▼
Dedicated Least-Privilege Service Account
  │
  │ 3. Impersonates SA via roles/iam.workloadIdentityUser
  ▼
Short-Lived GCP Access Token (zero static keys stored)
```

---

## Security Guardrails Built Into This Repo

1. **Strict OIDC `attribute_condition`:** Every OIDC provider enforces an explicit CEL expression restricting token exchange to a single `owner/repo` (plus optional `allowed_branch` or `allowed_environment`), preventing cross-repository token impersonation.
2. **Primitive Role Rejection in IaC:** Both Pulumi (`pulumi/src/config.ts`) and Terraform (`terraform/variables.tf`) validate IAM inputs and reject broad primitive roles (`roles/owner`, `roles/editor`, `roles/iam.securityAdmin`).
3. **Scoped Principal Binding:** Grants `roles/iam.workloadIdentityUser` strictly to `principalSet://iam.googleapis.com/<pool>/attribute.repository/<owner>/<repo>`.
4. **Minimal Workflow Permissions:** The example workflow (`examples/workflows/keyless-deploy.yml`) requests only `contents: read` and `id-token: write`.
5. **Audit Script for Legacy Debt:** `scripts/audit_iam.py` flags user-managed static keys and primitive IAM bindings so teams can systematically retire legacy credentials.

---

## Repository Layout

```text
.
├── .github/workflows/ci.yml              # CI: Pulumi typecheck, Terraform fmt/validate, Python tests
├── examples/workflows/keyless-deploy.yml # Copy-pasteable keyless GitHub Actions workflow
├── pulumi/                               # Reusable Pulumi (TypeScript) ComponentResource
│   ├── Pulumi.yaml
│   ├── package.json
│   ├── tsconfig.json
│   ├── index.ts
│   └── src/
│       ├── config.ts                     # Validated stack config & role guardrails
│       └── oidc.ts                       # WorkloadIdentityGithubOidc ComponentResource
├── terraform/                            # Equivalent Terraform module
│   ├── versions.tf
│   ├── variables.tf                      # Input validation blocking broad primitive roles
│   ├── main.tf
│   ├── outputs.tf
│   └── terraform.tfvars.example
└── scripts/                              # Python CLI to audit static SA keys & broad IAM roles
    ├── audit_iam.py
    ├── sample_data/
    └── tests/test_audit_iam.py
```

---

## Quickstart

### Option A: Pulumi (TypeScript)

```bash
cd pulumi
npm ci
pulumi stack init dev

pulumi config set gcp:project my-gcp-project-id
pulumi config set githubRepository "my-org/my-service"
pulumi config set allowedBranch "main"          # optional extra guardrail
pulumi config set serviceAccountId "gh-actions-deployer"
pulumi config set --path 'iamRoles[0]' "roles/artifactregistry.writer"
pulumi config set --path 'iamRoles[1]' "roles/run.developer"

pulumi preview
pulumi up
```

### Option B: Terraform

```bash
cd terraform
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars with your GCP project, GitHub repo, and least-privilege roles

terraform init
terraform plan
terraform apply
```

### Wire Outputs Into GitHub Actions

Set the two stack outputs as GitHub repository variables (`Settings -> Secrets and variables -> Actions -> Variables`):
- `GCP_WIF_PROVIDER` — full Workload Identity Provider resource name
- `GCP_SERVICE_ACCOUNT` — dedicated service-account email

Then adapt `examples/workflows/keyless-deploy.yml` in your application repository.

---

## Auditing Legacy Static Keys & Broad IAM Roles (Python CLI)

Export current keys and project IAM policy with `gcloud` and scan them locally:

```bash
gcloud iam service-accounts keys list \
  --iam-account="ci-deployer@my-project.iam.gserviceaccount.com" \
  --format=json > keys.json

gcloud projects get-iam-policy my-project --format=json > iam_policy.json

python3 scripts/audit_iam.py --keys-file keys.json --policy-file iam_policy.json
```

Run against the included sample fixtures (or run the test suite):

```bash
python3 scripts/audit_iam.py \
  --keys-file scripts/sample_data/keys.json \
  --policy-file scripts/sample_data/iam_policy.json \
  --allow-findings

python3 -m unittest discover -s scripts/tests -v
```

---

## License

MIT — see [LICENSE](LICENSE).

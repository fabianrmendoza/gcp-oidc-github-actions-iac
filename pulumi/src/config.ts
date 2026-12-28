import * as pulumi from "@pulumi/pulumi";

const DISALLOWED_ROLES = new Set([
  "roles/owner",
  "roles/editor",
  "roles/iam.securityAdmin",
]);

const GITHUB_REPO_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const SA_ID_PATTERN = /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/;

export interface OidcStackConfig {
  gcpProject: string;
  githubRepository: string;
  allowedBranch?: string;
  allowedEnvironment?: string;
  poolId: string;
  providerId: string;
  serviceAccountId: string;
  iamRoles: string[];
}

export function validateConfig(cfg: OidcStackConfig): OidcStackConfig {
  if (!GITHUB_REPO_PATTERN.test(cfg.githubRepository)) {
    throw new Error(
      `Invalid githubRepository "${cfg.githubRepository}". Expected "owner/repo".`,
    );
  }

  if (!SA_ID_PATTERN.test(cfg.serviceAccountId)) {
    throw new Error(
      `Invalid serviceAccountId "${cfg.serviceAccountId}". Must be 6-30 lowercase letters, digits, or hyphens.`,
    );
  }

  if (cfg.iamRoles.length === 0) {
    throw new Error("At least one least-privilege IAM role must be configured.");
  }

  for (const role of cfg.iamRoles) {
    if (DISALLOWED_ROLES.has(role)) {
      throw new Error(
        `Disallowed broad IAM role "${role}". Use least-privilege roles instead.`,
      );
    }
  }

  return cfg;
}

export function loadStackConfig(): OidcStackConfig {
  const gcpConfig = new pulumi.Config("gcp");
  const config = new pulumi.Config();

  return validateConfig({
    gcpProject: gcpConfig.require("project"),
    githubRepository: config.require("githubRepository"),
    allowedBranch: config.get("allowedBranch"),
    allowedEnvironment: config.get("allowedEnvironment"),
    poolId: config.get("poolId") ?? "github-actions-pool",
    providerId: config.get("providerId") ?? "github-oidc-provider",
    serviceAccountId: config.get("serviceAccountId") ?? "gh-actions-deployer",
    iamRoles: config.getObject<string[]>("iamRoles") ?? [
      "roles/artifactregistry.writer",
    ],
  });
}

import { loadStackConfig } from "./src/config";
import { GithubWorkloadIdentityOidc } from "./src/oidc";

const cfg = loadStackConfig();

const oidc = new GithubWorkloadIdentityOidc("github-cicd", {
  project: cfg.gcpProject,
  githubRepository: cfg.githubRepository,
  allowedBranch: cfg.allowedBranch,
  allowedEnvironment: cfg.allowedEnvironment,
  poolId: cfg.poolId,
  providerId: cfg.providerId,
  serviceAccountId: cfg.serviceAccountId,
  iamRoles: cfg.iamRoles,
});

export const workloadIdentityPoolName = oidc.workloadIdentityPoolName;
export const workloadIdentityProviderName = oidc.workloadIdentityProviderName;
export const serviceAccountEmail = oidc.serviceAccountEmail;

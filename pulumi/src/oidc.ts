import * as gcp from "@pulumi/gcp";
import * as pulumi from "@pulumi/pulumi";

export interface GithubOidcArgs {
  project: pulumi.Input<string>;
  githubRepository: string;
  allowedBranch?: string;
  allowedEnvironment?: string;
  poolId: string;
  providerId: string;
  serviceAccountId: string;
  iamRoles: string[];
}

function buildAttributeCondition(args: GithubOidcArgs): string {
  const clauses = [`assertion.repository == '${args.githubRepository}'`];

  if (args.allowedBranch) {
    clauses.push(`assertion.ref == 'refs/heads/${args.allowedBranch}'`);
  }

  if (args.allowedEnvironment) {
    clauses.push(`assertion.environment == '${args.allowedEnvironment}'`);
  }

  return clauses.join(" && ");
}

/**
 * Reusable Pulumi ComponentResource that provisions keyless GitHub Actions
 * authentication to GCP via Workload Identity Federation (OIDC) and binds
 * explicit least-privilege roles to a dedicated Service Account.
 */
export class GithubWorkloadIdentityOidc extends pulumi.ComponentResource {
  public readonly workloadIdentityPoolName: pulumi.Output<string>;
  public readonly workloadIdentityProviderName: pulumi.Output<string>;
  public readonly serviceAccountEmail: pulumi.Output<string>;

  constructor(
    name: string,
    args: GithubOidcArgs,
    opts?: pulumi.ComponentResourceOptions,
  ) {
    super("custom:security:GithubWorkloadIdentityOidc", name, {}, opts);

    const childOpts: pulumi.CustomResourceOptions = { parent: this };

    // 1. Workload Identity Pool for external CI/CD identities
    const pool = new gcp.iam.WorkloadIdentityPool(
      `${name}-pool`,
      {
        project: args.project,
        workloadIdentityPoolId: args.poolId,
        displayName: "GitHub Actions Pool",
        description: "Keyless OIDC Workload Identity Pool for GitHub Actions",
      },
      childOpts,
    );

    // 2. GitHub OIDC Provider with strict CEL attribute_condition guardrail
    const provider = new gcp.iam.WorkloadIdentityPoolProvider(
      `${name}-provider`,
      {
        project: args.project,
        workloadIdentityPoolId: pool.workloadIdentityPoolId,
        workloadIdentityPoolProviderId: args.providerId,
        displayName: "GitHub OIDC Provider",
        description: `Scoped OIDC provider for ${args.githubRepository}`,
        attributeMapping: {
          "google.subject": "assertion.sub",
          "attribute.actor": "assertion.actor",
          "attribute.repository": "assertion.repository",
          "attribute.repository_owner": "assertion.repository_owner",
          "attribute.ref": "assertion.ref",
        },
        attributeCondition: buildAttributeCondition(args),
        oidc: {
          issuerUri: "https://token.actions.githubusercontent.com",
        },
      },
      childOpts,
    );

    // 3. Dedicated CI/CD Service Account (no static JSON keys created)
    const serviceAccount = new gcp.serviceaccount.Account(
      `${name}-sa`,
      {
        project: args.project,
        accountId: args.serviceAccountId,
        displayName: `GitHub Actions (${args.githubRepository})`,
        description:
          "Least-privilege Service Account impersonated via GitHub OIDC",
      },
      childOpts,
    );

    // 4. Bind only the configured GitHub repository to impersonate the SA
    new gcp.serviceaccount.IAMMember(
      `${name}-wif-binding`,
      {
        serviceAccountId: serviceAccount.name,
        role: "roles/iam.workloadIdentityUser",
        member: pulumi.interpolate`principalSet://iam.googleapis.com/${pool.name}/attribute.repository/${args.githubRepository}`,
      },
      childOpts,
    );

    // 5. Grant explicit least-privilege project IAM roles
    for (const [idx, role] of args.iamRoles.entries()) {
      new gcp.projects.IAMMember(
        `${name}-role-${idx}`,
        {
          project: args.project,
          role,
          member: pulumi.interpolate`serviceAccount:${serviceAccount.email}`,
        },
        childOpts,
      );
    }

    this.workloadIdentityPoolName = pool.name;
    this.workloadIdentityProviderName = provider.name;
    this.serviceAccountEmail = serviceAccount.email;

    this.registerOutputs({
      workloadIdentityPoolName: this.workloadIdentityPoolName,
      workloadIdentityProviderName: this.workloadIdentityProviderName,
      serviceAccountEmail: this.serviceAccountEmail,
    });
  }
}

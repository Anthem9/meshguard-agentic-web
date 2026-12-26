import {
  auditSupplyChainPolicy,
  checkSpdxLicenses,
  auditGithubActions
} from "./js/policy-engine.js";

const enforcedPolicies = [];

export function getEnforcedPolicies() {
  return enforcedPolicies.slice();
}

export function registerActions(actions) {
  actions.register({
    name: "audit_supply_chain_policy",
    description:
      "Run complete SPDX license compatibility, dependency pinning, CycloneDX SBOM summary, and GitHub Actions supply-chain hygiene checks.",
    effect: "read",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["dependencies"],
      properties: {
        projectLicense: { type: "string", description: "SPDX identifier of the target project (e.g. MIT, Apache-2.0)." },
        dependencies: {
          type: "array",
          items: {
            type: "object",
            required: ["name", "version"],
            properties: {
              name: { type: "string" },
              version: { type: "string" },
              license: { type: "string" },
              ecosystem: { type: "string" }
            }
          }
        },
        workflowYaml: { type: "string", description: "Optional GitHub Actions YAML workflow text to audit." },
        hasLockfile: { type: "boolean", description: "Whether the repository commits a deterministic lockfile." }
      }
    },
    execute: (args) => auditSupplyChainPolicy(args)
  });

  actions.register({
    name: "check_spdx_licenses",
    description:
      "Evaluate SPDX license compatibility between the repository's target license and all declared dependencies.",
    effect: "read",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["dependencies"],
      properties: {
        projectLicense: { type: "string" },
        dependencies: {
          type: "array",
          items: {
            type: "object",
            required: ["name", "version"],
            properties: {
              name: { type: "string" },
              version: { type: "string" },
              license: { type: "string" }
            }
          }
        }
      }
    },
    execute: (args) => checkSpdxLicenses(args)
  });

  actions.register({
    name: "audit_github_actions",
    description:
      "Audit a GitHub Actions workflow YAML for unpinned action refs, pull_request_target pwn-request risks, write-all permissions, and shell script injection.",
    effect: "read",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["workflowYaml"],
      properties: {
        workflowYaml: { type: "string", minLength: 1 }
      }
    },
    execute: (args) => auditGithubActions(args.workflowYaml)
  });

  actions.register({
    name: "enforce_license_block_policy",
    description:
      "Record an irreversible CI merge-gate policy blocking denied SPDX licenses and enforcing SHA pinning. Requires explicit user confirmation.",
    effect: "irreversible",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["repoName", "deniedLicenses"],
      properties: {
        repoName: { type: "string", minLength: 1, description: "Repository slug (owner/repo)." },
        deniedLicenses: {
          type: "array",
          minItems: 1,
          items: { type: "string" },
          description: "SPDX license IDs to block in CI."
        },
        enforceStrictShaPinning: { type: "boolean" }
      }
    },
    execute: (args) => {
      const rule = {
        policyId: `POL-${Math.random().toString(36).slice(2, 8).toUpperCase()}`,
        repoName: args.repoName,
        deniedLicenses: args.deniedLicenses,
        enforceStrictShaPinning: Boolean(args.enforceStrictShaPinning),
        enforcedAt: new Date().toISOString(),
        status: "confirmed"
      };
      enforcedPolicies.push(rule);
      return { ok: true, status: "confirmed", rule };
    }
  });
}

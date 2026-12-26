import { PRESET_AUDITS, parseRepositoryManifest } from "./js/presets.js";

const quarantineLog = [];

export function getQuarantineLog() {
  return quarantineLog.slice();
}

export function computeScorecardData({
  repoName = "unknown/repo",
  cveScore = 100,
  policyScore = 100,
  findings = [],
  sbom = null
} = {}) {
  const overallScore = Math.round(cveScore * 0.55 + policyScore * 0.45);
  let grade = "A+";
  let verdict = "PASS";
  if (overallScore < 40) {
    grade = "F";
    verdict = "BLOCK RELEASE";
  } else if (overallScore < 55) {
    grade = "D";
    verdict = "HIGH RISK";
  } else if (overallScore < 72) {
    grade = "C";
    verdict = "REMEDIATION REQUIRED";
  } else if (overallScore < 88) {
    grade = "B";
    verdict = "WARN";
  } else if (overallScore < 97) {
    grade = "A";
    verdict = "PASS";
  }

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of Array.isArray(findings) ? findings : []) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
  }

  return {
    ok: true,
    repoName,
    overallScore,
    cveScore,
    policyScore,
    grade,
    verdict,
    totalFindings: Array.isArray(findings) ? findings.length : 0,
    counts,
    sbom,
    generatedAt: new Date().toISOString()
  };
}

export function registerActions(actions) {
  actions.register({
    name: "list_presets",
    description:
      "Return the 3 built-in supply-chain repository audit presets available in MeshGuard (Legacy Node/Express Billing API, Python ML Inference Gateway, Hardened TypeScript Edge Verifier).",
    effect: "read",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {}
    },
    execute: () => ({
      ok: true,
      presets: PRESET_AUDITS.map((p) => ({
        id: p.id,
        label: p.label,
        repoName: p.repoName,
        ecosystem: p.ecosystem,
        projectLicense: p.projectLicense,
        badge: p.badge
      }))
    })
  });

  actions.register({
    name: "parse_manifest",
    description:
      "Parse a package.json or requirements.txt string into normalized dependency entries, ecosystem metadata, and project SPDX license.",
    effect: "read",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["manifestText"],
      properties: {
        manifestText: { type: "string", minLength: 1 },
        repoName: { type: "string" },
        projectLicense: { type: "string" }
      }
    },
    execute: (args) =>
      parseRepositoryManifest(args.manifestText, args.repoName || "custom/repository", args.projectLicense || "MIT")
  });

  actions.register({
    name: "compute_scorecard",
    description:
      "Compute the weighted Security & License Scorecard (0-100 score, A+..F letter grade, release verdict) from CVE and Policy findings.",
    effect: "read",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["repoName", "cveScore", "policyScore"],
      properties: {
        repoName: { type: "string", minLength: 1 },
        cveScore: { type: "number", minimum: 0, maximum: 100 },
        policyScore: { type: "number", minimum: 0, maximum: 100 },
        findings: { type: "array" }
      }
    },
    execute: (args) => computeScorecardData(args)
  });

  actions.register({
    name: "publish_quarantine_advisory",
    description:
      "Irreversible governance action: emit a signed repository quarantine advisory freezing deployment until blocking CVE or SPDX license conflicts are resolved. Requires explicit user confirmation.",
    effect: "irreversible",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["repoName", "severity", "reason"],
      properties: {
        repoName: { type: "string", minLength: 1, description: "Repository name (owner/repo)." },
        severity: { type: "string", enum: ["CRITICAL", "HIGH"], description: "Blocking severity tier." },
        reason: { type: "string", minLength: 3, description: "Summary of blocking findings." },
        blockingIds: {
          type: "array",
          items: { type: "string" },
          description: "List of CVE/LIC/GHA IDs triggering quarantine."
        }
      }
    },
    execute: (args) => {
      const advisory = {
        advisoryId: `MGQ-${Math.random().toString(36).slice(2, 8).toUpperCase()}`,
        repoName: args.repoName,
        severity: args.severity,
        reason: args.reason,
        blockingIds: Array.isArray(args.blockingIds) ? args.blockingIds : [],
        issuedAt: new Date().toISOString(),
        origin: typeof window !== "undefined" ? window.location.origin : "local",
        status: "confirmed"
      };
      quarantineLog.push(advisory);
      return { ok: true, status: "confirmed", advisory };
    }
  });
}

/**
 * MeshGuard License, SBOM & Supply-Chain Policy Engine
 * Deterministic, zero-key analyzer running in the policy-agent origin.
 */

export const KNOWN_PACKAGE_LICENSES = {
  lodash: "MIT",
  axios: "MIT",
  express: "MIT",
  jsonwebtoken: "MIT",
  tar: "ISC",
  minimist: "MIT",
  semver: "ISC",
  "serialize-javascript": "BSD-3-Clause",
  "follow-redirects": "MIT",
  qs: "BSD-3-Clause",
  react: "MIT",
  vite: "MIT",
  typescript: "Apache-2.0",
  zod: "MIT",
  "pdfkit-gpl-bridge": "GPL-3.0-only",
  "agpl-analytics-sdk": "AGPL-3.0-only",
  "sspl-mongo-connector": "SSPL-1.0",
  pyyaml: "MIT",
  urllib3: "MIT",
  requests: "Apache-2.0",
  cryptography: "Apache-2.0 OR BSD-3-Clause",
  jinja2: "BSD-3-Clause",
  pillow: "HPND",
  werkzeug: "BSD-3-Clause",
  django: "BSD-3-Clause",
  certifi: "MPL-2.0",
  numpy: "BSD-3-Clause",
  fastapi: "MIT",
  pydantic: "MIT",
  "gpl-vision-codec": "GPL-3.0-only"
};

const LICENSE_CLASS = {
  MIT: "permissive",
  "Apache-2.0": "permissive",
  "BSD-2-Clause": "permissive",
  "BSD-3-Clause": "permissive",
  ISC: "permissive",
  "0BSD": "permissive",
  HPND: "permissive",
  "Apache-2.0 OR BSD-3-Clause": "permissive",
  "MPL-2.0": "weak-copyleft",
  "LGPL-2.1": "weak-copyleft",
  "LGPL-3.0": "weak-copyleft",
  "GPL-2.0-only": "strong-copyleft",
  "GPL-3.0-only": "strong-copyleft",
  "AGPL-3.0-only": "network-copyleft",
  "SSPL-1.0": "non-osi-restrictive",
  UNLICENSED: "proprietary",
  UNKNOWN: "unknown"
};

export function checkSpdxLicenses({ projectLicense = "MIT", dependencies = [] } = {}) {
  const projClass = LICENSE_CLASS[projectLicense] || "permissive";
  const findings = [];
  const licenseDistribution = {};

  for (const dep of Array.isArray(dependencies) ? dependencies : []) {
    const pkgKey = String(dep.name || "").trim().toLowerCase();
    const resolvedLicense = dep.license || KNOWN_PACKAGE_LICENSES[pkgKey] || "UNKNOWN";
    licenseDistribution[resolvedLicense] = (licenseDistribution[resolvedLicense] || 0) + 1;
    const depClass = LICENSE_CLASS[resolvedLicense] || "unknown";

    if (depClass === "network-copyleft" || depClass === "non-osi-restrictive") {
      findings.push({
        id: `LIC-${resolvedLicense.replace(/[^A-Z0-9]/gi, "")}`,
        category: "license",
        severity: "CRITICAL",
        package: dep.name,
        license: resolvedLicense,
        title: `Incompatible ${resolvedLicense} dependency in ${projectLicense} repository`,
        summary: `${dep.name}@${dep.version} uses ${resolvedLicense} (${depClass}), which triggers viral network-copyleft or non-OSI obligations incompatible with ${projectLicense}.`,
        remediation: `Replace ${dep.name} with a permissive (MIT / Apache-2.0 / BSD) alternative or obtain a commercial exception.`
      });
    } else if (depClass === "strong-copyleft" && (projClass === "permissive" || projClass === "proprietary")) {
      findings.push({
        id: "LIC-GPL-CONFLICT",
        category: "license",
        severity: "HIGH",
        package: dep.name,
        license: resolvedLicense,
        title: `Strong copyleft (${resolvedLicense}) conflict with ${projectLicense}`,
        summary: `Linking ${dep.name}@${dep.version} (${resolvedLicense}) into a ${projectLicense} project creates a derivative-work license conflict.`,
        remediation: `Replace ${dep.name} with a permissively licensed library or re-license the project under ${resolvedLicense}.`
      });
    } else if (depClass === "weak-copyleft") {
      findings.push({
        id: "LIC-WEAK-COPYLEFT-NOTICE",
        category: "license",
        severity: "LOW",
        package: dep.name,
        license: resolvedLicense,
        title: `Weak copyleft (${resolvedLicense}) attribution obligation`,
        summary: `${dep.name}@${dep.version} uses ${resolvedLicense}; retain license notices and publish modifications to covered files.`,
        remediation: `Include ${dep.name} (${resolvedLicense}) in THIRD_PARTY_NOTICES.md.`
      });
    } else if (depClass === "unknown") {
      findings.push({
        id: "LIC-SPDX-UNKNOWN",
        category: "license",
        severity: "MEDIUM",
        package: dep.name,
        license: "UNKNOWN",
        title: `Unverified SPDX license for ${dep.name}`,
        summary: `No explicit SPDX identifier was declared or matched for ${dep.name}@${dep.version}.`,
        remediation: `Verify upstream LICENSE file and record SPDX metadata in SBOM.`
      });
    }
  }

  return {
    ok: true,
    projectLicense,
    licenseDistribution,
    findingCount: findings.length,
    findings
  };
}

export function auditDependencyPinning({ dependencies = [], hasLockfile = true } = {}) {
  const findings = [];
  let pinnedCount = 0;
  const deps = Array.isArray(dependencies) ? dependencies : [];

  if (!hasLockfile) {
    findings.push({
      id: "PIN-NO-LOCKFILE",
      category: "pinning",
      severity: "HIGH",
      package: "(repository)",
      title: "Missing deterministic lockfile (package-lock.json / poetry.lock / uv.lock)",
      summary: "Without a committed cryptographic lockfile, transitive dependency resolution is non-reproducible and susceptible to silent supply-chain drift.",
      remediation: "Commit package-lock.json, pnpm-lock.yaml, or uv.lock and use frozen installs (npm ci / uv sync --frozen)."
    });
  }

  for (const dep of deps) {
    const ver = String(dep.version || "").trim();
    if (!ver || ver === "*" || ver.toLowerCase() === "latest") {
      findings.push({
        id: "PIN-WILDCARD",
        category: "pinning",
        severity: "HIGH",
        package: dep.name,
        title: `Unpinned wildcard dependency ${dep.name}@${ver || "(empty)"}`,
        summary: `Using "${ver || "*"}" permits arbitrary major-version upgrades and makes builds vulnerable to compromised releases.`,
        remediation: `Pin ${dep.name} to an exact audited version (e.g. "1.2.3" or "==1.2.3").`
      });
    } else if (/^(git\+|https?:\/\/|github:)/i.test(ver) && !/#[0-9a-f]{40}$/i.test(ver)) {
      findings.push({
        id: "PIN-UNPINNED-GIT",
        category: "pinning",
        severity: "HIGH",
        package: dep.name,
        title: `Unpinned remote git/tarball dependency for ${dep.name}`,
        summary: `Fetching ${dep.name} from a mutable branch or remote URL (${ver}) bypasses registry checksums.`,
        remediation: `Pin the dependency to an immutable 40-character commit SHA or published registry release.`
      });
    } else if (/^[\^~>=<]/.test(ver)) {
      findings.push({
        id: "PIN-FLOATING-RANGE",
        category: "pinning",
        severity: "LOW",
        package: dep.name,
        title: `Floating version range on ${dep.name} (${ver})`,
        summary: `Version specifier "${ver}" allows minor/patch drift unless strictly governed by a hash-verified lockfile.`,
        remediation: `Use exact pins or enforce lockfile integrity hashes in CI.`
      });
    } else {
      pinnedCount += 1;
    }
  }

  return {
    ok: true,
    totalDependencies: deps.length,
    strictlyPinnedCount: pinnedCount,
    hasLockfile: Boolean(hasLockfile),
    findingCount: findings.length,
    findings
  };
}

export function auditGithubActions(workflowYaml = "") {
  const yaml = String(workflowYaml || "");
  if (!yaml.trim()) {
    return { ok: true, analyzed: false, findingCount: 0, findings: [] };
  }

  const findings = [];

  // 1. pull_request_target + checkout of untrusted PR head
  if (/pull_request_target\b/.test(yaml) && /actions\/checkout/.test(yaml) && /(github\.event\.pull_request\.head|head\.sha|head\.ref)/.test(yaml)) {
    findings.push({
      id: "GHA-PWN-REQUEST",
      category: "github-actions",
      severity: "CRITICAL",
      package: ".github/workflows",
      title: "Critical pull_request_target + untrusted PR head checkout (Pwn Request)",
      summary: "Workflow triggers on pull_request_target (with write token & secrets access) and checks out untrusted fork code.",
      remediation: "Switch trigger to pull_request or never execute untrusted PR code inside pull_request_target jobs."
    });
  }

  // 2. Expression injection in run: blocks
  const injectionMatch = yaml.match(/\$\{\{\s*github\.event\.(issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|head_commit\.message)\s*\}\}/);
  if (injectionMatch) {
    findings.push({
      id: "GHA-SCRIPT-INJECTION",
      category: "github-actions",
      severity: "CRITICAL",
      package: ".github/workflows",
      title: `Shell script injection via untrusted context (${injectionMatch[0]})`,
      summary: "Interpolating attacker-controlled GitHub event metadata directly in a shell run step permits arbitrary command execution.",
      remediation: "Pass untrusted fields through an intermediate env: variable and quote \"$VAR\" in bash."
    });
  }

  // 3. Overly broad token permissions
  if (/permissions:\s*write-all/i.test(yaml)) {
    findings.push({
      id: "GHA-WRITE-ALL",
      category: "github-actions",
      severity: "HIGH",
      package: ".github/workflows",
      title: "Overly broad GITHUB_TOKEN permissions (write-all)",
      summary: "Granting write-all violates least privilege and allows compromised actions to push commits or publish releases.",
      remediation: "Declare top-level `permissions: { contents: read }` and scope write permissions per job."
    });
  } else if (!/^\s*permissions\s*:/m.test(yaml)) {
    findings.push({
      id: "GHA-MISSING-PERMISSIONS",
      category: "github-actions",
      severity: "MEDIUM",
      package: ".github/workflows",
      title: "Missing explicit top-level permissions block in workflow",
      summary: "Workflow relies on repository default GITHUB_TOKEN permissions instead of explicit read-only least privilege.",
      remediation: "Add `permissions: { contents: read }` at workflow top level."
    });
  }

  // 4. Unpinned third-party actions (not 40-char hex SHA)
  const usesRegex = /uses:\s*([A-Za-z0-9_.-]+\/[A-Za-z0-9_./-]+)@([^\s#]+)/g;
  let m;
  const unpinnedActions = [];
  while ((m = usesRegex.exec(yaml)) !== null) {
    const actionRef = `${m[1]}@${m[2]}`;
    const refTag = m[2].trim();
    if (!/^[0-9a-f]{40}$/i.test(refTag)) {
      unpinnedActions.push(actionRef);
    }
  }
  if (unpinnedActions.length) {
    const hasMutableBranch = unpinnedActions.some((a) => /@(main|master|latest)$/i.test(a));
    findings.push({
      id: "GHA-UNPINNED-ACTIONS",
      category: "github-actions",
      severity: hasMutableBranch ? "HIGH" : "MEDIUM",
      package: ".github/workflows",
      title: `${unpinnedActions.length} GitHub Action(s) not pinned to immutable commit SHA`,
      summary: `Mutable refs detected: ${unpinnedActions.slice(0, 4).join(", ")}${unpinnedActions.length > 4 ? "…" : ""}. Compromised tags or branches can inject malicious code into CI.`,
      remediation: "Pin every `uses:` entry to a full 40-character commit SHA with a version comment (e.g. actions/checkout@<40-hex-sha> # v4)."
    });
  }

  return {
    ok: true,
    analyzed: true,
    findingCount: findings.length,
    findings
  };
}

export function auditSupplyChainPolicy({
  projectLicense = "MIT",
  dependencies = [],
  workflowYaml = "",
  hasLockfile = true
} = {}) {
  const startedAt = performance.now();
  const lic = checkSpdxLicenses({ projectLicense, dependencies });
  const pin = auditDependencyPinning({ dependencies, hasLockfile });
  const gha = auditGithubActions(workflowYaml);

  const findings = [...lic.findings, ...pin.findings, ...gha.findings];
  const severityRank = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
  findings.sort((a, b) => (severityRank[b.severity] || 0) - (severityRank[a.severity] || 0));

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
  }

  const penalty = counts.CRITICAL * 28 + counts.HIGH * 16 + counts.MEDIUM * 8 + counts.LOW * 3;
  const policyScore = Math.max(0, 100 - penalty);

  const sbom = {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    componentCount: Array.isArray(dependencies) ? dependencies.length : 0,
    projectLicense,
    licenseDistribution: lic.licenseDistribution,
    strictlyPinnedCount: pin.strictlyPinnedCount,
    hasLockfile: Boolean(hasLockfile)
  };

  return {
    ok: true,
    agent: "policy_guard_lead",
    subAgent: "workflow_hygiene_auditor",
    network: "policy_guard_network",
    findingCount: findings.length,
    counts,
    policyScore,
    sbom,
    workflowAnalyzed: gha.analyzed,
    durationMs: Math.round((performance.now() - startedAt) * 10) / 10,
    findings
  };
}

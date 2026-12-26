/**
 * Built-in real-world repository audit presets & manifest parser for MeshGuard.
 */

export const PRESET_AUDITS = [
  {
    id: "legacy-node-saas",
    label: "Legacy Node/Express Billing API",
    badge: "HIGH RISK · npm + GHA",
    repoName: "acme-fintech/billing-api",
    ecosystem: "npm",
    projectLicense: "MIT",
    hasLockfile: false,
    description:
      "Production Express billing microservice with outdated transitive parsers, AGPL/GPL license contamination, wildcard pins, and a vulnerable pull_request_target workflow.",
    manifestText: JSON.stringify(
      {
        name: "acme-billing-api",
        version: "2.4.1",
        license: "MIT",
        dependencies: {
          express: "^4.18.2",
          lodash: "4.17.15",
          axios: "1.5.0",
          jsonwebtoken: "8.5.1",
          minimist: "1.2.5",
          tar: "6.1.15",
          "agpl-analytics-sdk": "*",
          "pdfkit-gpl-bridge": "1.2.0"
        }
      },
      null,
      2
    ),
    workflowYaml: `name: PR Preview & Billing Tests
on:
  pull_request_target:
    types: [opened, synchronize]
permissions: write-all
jobs:
  preview:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@main
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - uses: actions/setup-node@v4
      - name: Announce PR
        run: echo "Auditing PR: \${{ github.event.pull_request.title }}"
      - run: npm install && npm test`
  },
  {
    id: "python-ml-service",
    label: "Python ML Inference Gateway",
    badge: "CRITICAL · PyPI + CI",
    repoName: "nebula-ml/inference-gateway",
    ecosystem: "PyPI",
    projectLicense: "Apache-2.0",
    hasLockfile: false,
    description:
      "FastAPI ML serving container using vulnerable PyYAML, Cryptography, Pillow, and Requests releases alongside a GPL-3.0 codec and unpinned CI actions.",
    manifestText: `# requirements.txt — nebula-ml/inference-gateway (Apache-2.0)
fastapi==0.115.0
pydantic==2.9.2
PyYAML==5.3.1
urllib3==1.26.15
requests==2.28.1
cryptography==41.0.3
Jinja2==3.1.2
Pillow==10.1.0
gpl-vision-codec>=1.0.0`,
    workflowYaml: `name: Build ML Container
on: [push, pull_request]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
      - run: pip install -r requirements.txt && pytest`
  },
  {
    id: "hardened-edge-ts",
    label: "Hardened TypeScript Edge Verifier",
    badge: "CLEAN · GRADE A+",
    repoName: "meshguard/edge-verifier",
    ecosystem: "npm",
    projectLicense: "Apache-2.0",
    hasLockfile: true,
    description:
      "Reference zero-vulnerability repository with patched exact-pinned dependencies, permissive SPDX licenses, committed lockfile, and SHA-pinned least-privilege CI.",
    manifestText: JSON.stringify(
      {
        name: "meshguard-edge-verifier",
        version: "1.0.0",
        license: "Apache-2.0",
        dependencies: {
          lodash: "4.17.21",
          axios: "1.7.7",
          express: "4.21.1",
          zod: "3.23.8",
          typescript: "5.6.3"
        }
      },
      null,
      2
    ),
    workflowYaml: `name: Hardened CI
on:
  pull_request:
    branches: [main]
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1
      - uses: actions/setup-node@60edb5dd545a775178f52524783378180af0d1f8 # v4.0.2
      - run: npm ci && npm test`
  }
];

export function parseRepositoryManifest(manifestText, fallbackRepoName = "custom/repository", fallbackLicense = "MIT") {
  const raw = String(manifestText || "").trim();
  if (!raw) {
    return {
      ok: false,
      reason: "Manifest input is empty. Paste package.json, requirements.txt, or select a preset."
    };
  }

  // 1. Try JSON (package.json)
  if (raw.startsWith("{")) {
    try {
      const pkg = JSON.parse(raw);
      const deps = [];
      const addMap = (obj) => {
        if (!obj || typeof obj !== "object") return;
        for (const [name, version] of Object.entries(obj)) {
          deps.push({ name, version: String(version), ecosystem: "npm" });
        }
      };
      addMap(pkg.dependencies);
      addMap(pkg.devDependencies);
      return {
        ok: true,
        repoName: pkg.name || fallbackRepoName,
        ecosystem: "npm",
        projectLicense: pkg.license || fallbackLicense,
        dependencyCount: deps.length,
        dependencies: deps
      };
    } catch (err) {
      return { ok: false, reason: `Invalid JSON in package.json: ${err.message}` };
    }
  }

  // 2. Parse requirements.txt or pkg@version lines
  const deps = [];
  let sawPyPi = false;
  let sawNpm = false;
  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (!line || line.startsWith("-")) continue;

    // PyPI format: name==1.2.3 or name>=1.0.0
    const pyMatch = line.match(/^([A-Za-z0-9_.\-]+)\s*(==|>=|<=|~=|!=|>|<)\s*([^\s;,]+)/);
    if (pyMatch) {
      sawPyPi = true;
      const op = pyMatch[2];
      const ver = op === "==" ? pyMatch[3] : `${op}${pyMatch[3]}`;
      deps.push({ name: pyMatch[1], version: ver, ecosystem: "PyPI" });
      continue;
    }

    // npm format: @scope/pkg@1.2.3 or pkg@4.17.15
    const npmMatch = line.match(/^(@?[A-Za-z0-9_.\-/]+)@([^\s,]+)$/);
    if (npmMatch) {
      sawNpm = true;
      deps.push({ name: npmMatch[1], version: npmMatch[2], ecosystem: "npm" });
      continue;
    }

    // Bare package name (unpinned!)
    const bareMatch = line.match(/^([A-Za-z0-9_.\-]+)$/);
    if (bareMatch) {
      sawPyPi = true;
      deps.push({ name: bareMatch[1], version: "*", ecosystem: "PyPI" });
    }
  }

  if (!deps.length) {
    return {
      ok: false,
      reason: "Could not extract any dependencies. Provide valid package.json JSON or requirements.txt lines."
    };
  }

  const ecosystem = sawPyPi && sawNpm ? "mixed" : sawPyPi ? "PyPI" : "npm";
  return {
    ok: true,
    repoName: fallbackRepoName,
    ecosystem,
    projectLicense: fallbackLicense,
    dependencyCount: deps.length,
    dependencies: deps
  };
}

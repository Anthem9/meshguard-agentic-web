# MeshGuard — Federated Open Agentic Web for Autonomous Supply-Chain & Repo Security

**Live Interactive Demo (GitHub Pages — Zero Backend, Zero API Key Required)**: [https://anthem9.github.io/meshguard-agentic-web/](https://anthem9.github.io/meshguard-agentic-web/)

- **Coordinator Manifest**: `https://anthem9.github.io/meshguard-agentic-web/agent-manifest.json` (`/.well-known/agent-manifest.json`)
- **CVE Intelligence Peer Agent**: `https://anthem9.github.io/meshguard-agentic-web/cve-agent/agent-manifest.json`
- **Policy & SBOM Peer Agent**: `https://anthem9.github.io/meshguard-agentic-web/policy-agent/agent-manifest.json`

**MeshGuard** is a 100% browser-native, zero-backend federated multi-agent system built strictly to the **Open Agentic Web MVP Profile 0.3** specification (`cognizant-ai-labs/agentic-web`).

Instead of funneling proprietary dependency manifests or user API keys into a single centralized SaaS backend, MeshGuard composes **three independent static agent sites** across distinct origins directly inside the visitor's browser:

| Independent Static Site | Local Origin | Published Network | Agents | Grounded Capabilities |
| --- | --- | --- | --- | --- |
| **MeshGuard Coordinator** (`sites/coordinator/`) | `http://127.0.0.1:4171` | `meshguard_orchestrator` | `meshguard_coordinator`, `scorecard_synthesizer` | `list_presets`, `parse_manifest`, `compute_scorecard`, `publish_quarantine_advisory` *(irreversible)* |
| **CVE Intelligence Agent** (`sites/cve-agent/`) | `http://127.0.0.1:4172` | `cve_intel_network` | `cve_intel_lead`, `advisory_matcher` | `scan_dependencies` (curated offline CVE/GHSA + optional live OSV.dev), `lookup_advisory`, `get_cve_catalog_summary`, `emit_blocking_cve_waiver` *(irreversible)* |
| **Policy & SBOM Agent** (`sites/policy-agent/`) | `http://127.0.0.1:4173` | `policy_guard_network` | `policy_guard_lead`, `workflow_hygiene_auditor` | `audit_supply_chain_policy`, `check_spdx_licenses`, `audit_github_actions`, `enforce_license_block_policy` *(irreversible)* |

---

## Screenshots (Real Cross-Origin Execution)

### 1. Live Federated Agent Topology, CORS Handshakes & Protocol Artifact Inspector
![MeshGuard Dashboard and Federated Topology](docs/screenshots/01-dashboard-topology.png)

### 2. Security & License Scorecard, Prioritized Findings & Cross-Origin Trace Waterfall
![MeshGuard Audit Scorecard and Waterfall](docs/screenshots/02-audit-waterfall.png)

### 3. Explicit Cross-Origin Consent Gate (`§3.2 & §5`) & BYOK Key Isolation (`§4`)
![MeshGuard Explicit Cross-Origin Consent Dialog](docs/screenshots/03-consent-security.png)

---

## Key Features

- **100% MVP Profile 0.3 Faithful**: Every site publishes CORS-enabled `/agent-manifest.json`, `/.well-known/agent-manifest.json`, `/.well-known/nsdeploy.json`, `/.well-known/nsdeploy-agent.json`, `/agent-mcp.json`, `/links.json`, and a fully resolved Neuro SAN `<network>.network.json` with zero unresolved `${...}` substitutions, explicit named `sly_data` allow-lists, and 2 agents per network.
- **Zero-Friction Deterministic Mode + Optional BYOK**: Works immediately in any browser with zero API keys (3 realistic one-click presets + paste any `package.json`, `requirements.txt`, and GitHub Actions YAML + optional live `api.osv.dev` enrichment). Optionally enter a BYOK key (OpenAI, Otari, OpenRouter, Gemini, or Anthropic) kept strictly in browser session memory and routed **only** to the selected LLM router — never sent to peer origins.
- **Strict Trust Boundaries**:
  - **Fail-Closed Cross-Origin Consent**: Zero requests are sent to peer origins (`cve-agent`, `policy-agent`) until the visitor explicitly approves the destination origin, target network, and allowed `sly_data` fields.
  - **Deny-by-Default `sly_data` Filtering**: Only explicitly named fields (`audit_session_id`, `ecosystem`, `target_license`) cross origin boundaries; private session secrets and API keys are stripped.
  - **User-Owned Irreversible Actions**: High-impact governance actions (`publish_quarantine_advisory`, `emit_blocking_cve_waiver`, `enforce_license_block_policy`) always trigger a native `<dialog>` confirmation showing the exact origin and JSON payload before execution.
- **Downloadable Audit Artifacts**: Export full JSON or Markdown Security & License Scorecards with CycloneDX SBOM summaries, severity breakdowns, copyable remediation commands, and the full cross-origin message-trace waterfall.

---

## Quickstart (Local 3-Origin Federated Mesh)

Requires Node.js 22+.

```bash
# 1. Install dev dependencies (playwright-core only; uses local Chrome/Chromium)
PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm install

# 2. Launch all 3 independent static origins simultaneously with CORS headers
npm run dev
#   Coordinator : http://127.0.0.1:4171/
#   CVE Agent   : http://127.0.0.1:4172/
#   Policy Agent: http://127.0.0.1:4173/
```

Open `http://127.0.0.1:4171/`, choose any preset (or paste your own `package.json` / `requirements.txt`), and click **Run Federated Audit**.

---

## Automated Verification

```bash
# Run MVP Profile 0.3 Schema & Spec Conformance Suite (all 3 sites + negative boundary checks)
npm run test:conformance

# Run Real Cross-Origin Playwright E2E Suite (3 live origins, consent gate, BYOK key isolation, exports, screenshots)
npm run test:e2e

# Run full test suite
npm test
```

---

## Zero-Cost Production Deployment (GitHub Pages / Cloudflare Pages)

MeshGuard requires **zero servers, zero databases, and zero paid infrastructure**. Use the included deployment bundler to rewrite local loopback origins to your public HTTPS origins and generate production `_headers` files:

```bash
node scripts/build-deploy.mjs \
  --coordinator https://meshguard.pages.dev \
  --cve https://meshguard-cve.pages.dev \
  --policy https://meshguard-policy.pages.dev \
  --out ./dist
```

Deploy each generated folder (`dist/coordinator`, `dist/cve-agent`, `dist/policy-agent`) independently to:
- **Cloudflare Pages** (recommended — automatically honors `_headers` for `Access-Control-Allow-Origin: *` on all agent artifacts), or
- **GitHub Pages** (GitHub Pages serves `Access-Control-Allow-Origin: *` automatically on public static JSON files!).

---

## Project Structure

```text
open_agentic_web_meshguard/
├── sites/
│   ├── coordinator/     # Origin 1: Orchestrator UI, SVG Topology Graph, Waterfall, Runtime, Site Actions
│   ├── cve-agent/       # Origin 2: Independent CVE/GHSA + OSV.dev Federated Agent Site & Action Bridge
│   └── policy-agent/    # Origin 3: Independent SPDX License, SBOM & GitHub Actions Policy Agent Site & Bridge
├── scripts/
│   ├── serve-mesh.mjs   # Multi-origin local HTTP dev/test server with strict CORS headers
│   └── build-deploy.mjs # Static HTTPS deployment bundler for Cloudflare Pages / GitHub Pages
├── tests/
│   ├── conformance.test.mjs  # MVP Profile 0.3 Schema, CORS, Neuro SAN & Security Boundary Conformance Suite
│   └── e2e.spec.mjs          # Cross-origin Playwright E2E Suite + High-Res Screenshot Generator
└── docs/
    ├── DEVPOST_SUBMISSION.md # Complete Devpost submission copy, checklist & 90s demo video script
    └── screenshots/          # Real captured screenshots from Playwright E2E runs
```

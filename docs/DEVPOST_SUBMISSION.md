# MeshGuard — Devpost Submission Package (Open Agentic Web Challenge)

## Project Title
**MeshGuard: Federated Open Agentic Web for Autonomous Supply-Chain & Repo Security**

## Tagline (≤ 120 chars)
Zero-backend federated browser agents (MVP Profile 0.3) that audit CVEs, SPDX licenses, SBOMs, and GitHub Actions across origins.

---

## Inspiration
Modern open-source supply-chain auditing tools force developers into an uncomfortable trade-off: either upload private dependency graphs, internal workflow YAML, and API keys to a centralized third-party SaaS scanner, or stitch together fragile local CLIs that don't compose across domain specialists.

The **Open Agentic Web (MVP Profile 0.3)** makes a radically better architecture possible: independent domain experts can publish declarative, portable multi-agent networks as ordinary static HTTPS sites, and the user's own browser becomes the zero-trust orchestrator—discovering remote agents via CORS manifests, enforcing explicit consent before every cross-origin contact, keeping private context (`sly_data`) deny-by-default, and isolating BYOK inference credentials strictly to the user's chosen LLM router.

**MeshGuard** proves this vision end-to-end on a real, high-stakes engineering workflow: autonomous open-source supply-chain & repository security verification.

---

## What It Does
MeshGuard is a **3-site federated Open Agentic Web system** where every site is independently hosted as pure static files (zero backend, zero database, zero paid infrastructure):

1. **MeshGuard Coordinator (`meshguard_orchestrator`)**: An interactive dark-mode web app where any engineer or judge selects one of 3 realistic real-world repository presets—or pastes any `package.json`, `requirements.txt`, and `.github/workflows/*.yml`—and watches the browser dynamically discover remote agents across origins via `agent-manifest.json`, `.well-known/agent-manifest.json`, `agent-mcp.json`, and resolved Neuro SAN `<network>.network.json` graphs.
2. **Federated CVE Intelligence Agent (`cve_intel_network`)**: An independent static agent site hosting two Neuro SAN agents (`cve_intel_lead` + `advisory_matcher`) and a deterministic npm/PyPI CVE & GHSA ruleset (22 curated real-world advisories with CVSS v3.1 scores, CWEs, semver/PEP-440 version range matching, and upgrade commands) plus an optional live `api.osv.dev` enrichment toggle.
3. **Federated Policy, License & SBOM Agent (`policy_guard_network`)**: An independent static agent site hosting two Neuro SAN agents (`policy_guard_lead` + `workflow_hygiene_auditor`) that audits SPDX license compatibility (catching AGPL-3.0, GPL-3.0, and SSPL-1.0 contamination in permissive projects), dependency pinning & lockfile hygiene, CycloneDX 1.5 SBOM summaries, and critical GitHub Actions CI vulnerabilities (`pull_request_target` pwn-requests, shell script injection via `${{ github.event.* }}`, `permissions: write-all`, and unpinned `@main`/`@v4` actions).

**Dual Execution Mode**:
- **Deterministic Zero-API-Key Mode**: Works instantaneously in any browser with zero API keys—ideal for judges and air-gapped security reviews.
- **Pluggable Inference (BYOK) Mode**: Visitors can optionally enter their own OpenAI, Otari, OpenRouter, Gemini, or Anthropic key in browser session memory to run live LLM tool-calling over the published Neuro SAN graphs and generate natural-language executive remediation briefs.

**Observable Trust & Export**:
- Interactive **SVG Federated Agent Topology Graph** with live status transitions (`IDLE -> CONSENT GATE -> DISCOVERING -> CORS VERIFIED -> EXECUTING -> COMPLETE`) and click-to-inspect live protocol artifacts.
- **Protocol Handshake Cards** verifying origin, CORS headers, agent/tool counts, and `BYOK Sent: NEVER`.
- **Live Cross-Origin Message-Trace Waterfall** recording every consent decision, CORS fetch, schema validation, `sly_data` filter boundary (showing exactly which fields passed vs. stripped), peer bridge invocation, and irreversible action confirmation.
- One-click **JSON & Markdown Security & License Scorecard** downloads, plus a user-confirmed irreversible **Publish Quarantine Advisory** action.

---

## How We Built It
- **Strict Conformance to Live MVP Profile 0.3**: We studied the official `cognizant-ai-labs/agentic-web` MVP Profile 0.3 specification, Neuro SAN network schema, `links.json` peer-binding rules, and the official Stage 1 conformance checker (`conformance/check_site.mjs`) before writing a single line of code.
- **Portable Neuro SAN Networks**: Every site publishes a fully resolved, data-only JSON network (`meshguard_orchestrator.network.json`, `cve_intel_network.network.json`, `policy_guard_network.network.json`) with 2 agents per network, grounded `website_*` site actions declared in `actions.agentTools`, and explicit named `sly_data` allow-lists.
- **Cross-Origin Discovery + Origin-Checked Action Bridges**: After explicit visitor consent via a native HTML `<dialog>`, the coordinator fetches remote manifests and network files with `credentials: "omit"` over CORS, validates each remote network before instantiation, and executes deterministic peer analyzers inside each peer's own origin via origin-validated `bridge/action-bridge.html` iframes (`window.postMessage`), forwarding only allow-listed `sly_data` fields.
- **Zero-Dependency Vanilla ES Modules + Automated Testing**: Built with clean modern ES modules, crisp dark-mode CSS, interactive inline SVG, a Node `node:test` conformance suite (`tests/conformance.test.mjs`), and a real multi-origin Chromium Playwright E2E suite (`tests/e2e.spec.mjs`).

---

## Challenges We Ran Into
- **True Cross-Origin Verification Without Mock Shortcuts**: Ensuring zero requests leak to peer origins before visitor consent—and verifying that a visitor's BYOK key never appears in any header, query parameter, or payload sent to peer origins—required testing against three live HTTP origins simultaneously rather than mocking fetches in-memory.
- **Balancing Zero-Friction Judging with Real Pluggable LLM Execution**: Judges shouldn't hit an API-key wall just to evaluate a demo, yet the Open Agentic Web spec requires real pluggable inference (`§4`). Supporting seamless zero-key deterministic federated execution *alongside* a full BYOK OpenAI-compatible Neuro SAN agent loop (with `data-agent-check` accessibility/conformance marks) solved both cleanly.
- **Grid Overflow & Sticky Header Capture**: Visual inspection of initial Playwright screenshots caught a CSS grid `min-width: auto` expansion from unwrapped JSON in the live artifact inspector and sticky-header artifacts during full-page capture; enforcing `minmax(0, ...)` tracks and responsive viewport framing fixed both completely.

---

## Accomplishments That We're Proud Of
- **100% Pass Across All 3 Sites on Official MVP Profile 0.3 Conformance Rules**: Every site (`coordinator`, `cve-agent`, `policy-agent`) passes all file/manifest/CORS/Neuro SAN/reference-runtime criteria (`S1, M1–M5, L1, N1–N12, F1, R1`) and Stage 1 page checks (`page.runs`, `page.grounded`, `page.asks`, `page.partner`, `page.key`).
- **Provable Security Guarantees via Real Playwright E2E**: Our E2E test suite boots 3 distinct HTTP origins (`4171`, `4172`, `4173`), asserts **0 console errors and 0 page errors**, proves **0 packets cross origins before user consent**, proves **BYOK key isolation across every captured peer network request**, verifies both Decline and Confirm paths on native `<dialog>` irreversible actions, and verifies real JSON & Markdown scorecard downloads.
- **Zero-Cost Static Portability**: The entire 3-site federated mesh deploys free on Cloudflare Pages or GitHub Pages via `scripts/build-deploy.mjs` with zero backend servers.

---

## What We Learned
- Declarative Neuro SAN network definitions + static CORS manifests + browser-native consent dialogs are genuinely sufficient to compose specialized multi-agent systems across independent web origins—no centralized agent registry or proxy server required.
- Making protocol security boundaries *visible* (live SVG topology, explicit `sly_data` stripped-key logs, and router-only key shields) turns abstract security guarantees into immediate user trust.

---

## What's Next
- **WebMCP & Authenticated Enterprise MCP Bridges**: Plug into private GitHub Enterprise / internal artifact registries via browser-mediated OAuth MCP (`§3.2 step 8`) while keeping public CVE/Policy agents federated.
- **Additional Federated Security Peers**: Add independent static sites for `secrets-agent` (entropy & leaked credential scanner) and `container-agent` (Dockerfile / base image CIS benchmark auditor) discoverable via `links.json` without changing the coordinator code.
- **In-Browser WebGPU Local Inference (`WebLLM`)**: Add a zero-network local WebGPU router option alongside BYOK cloud routers.

---

## Exact MVP Profile 0.3 Compliance Checklist

| Spec Section | Requirement | MeshGuard Verification |
| --- | --- | --- |
| **§2, §2.1, §2.2** | Resolved data-only Neuro SAN network JSON, unique agents, `function.description`, `instructions`, zero `${...}` substitutions, zero local paths | Verified on all 3 sites (`meshguard_orchestrator`, `cve_intel_network`, `policy_guard_network`) by `tests/conformance.test.mjs` and official `conformance/check_site.mjs` (`N3–N7`, `R1`) |
| **§2.1, §3.2, §5** | Deny-by-default `sly_data` private context with explicit named allow-lists (no `true` or `"*"`) | Verified statically (`N11`) + runtime strips `caller_internal_session_secret` & `byok_api_key_ref` and logs forwarded vs. stripped keys in waterfall |
| **§3.1** | Grounded local site actions (`website_*`), schema validation, bounded execution, user confirmation before irreversible writes | 4 grounded actions per site registered in `site-actions.js` & `actions.agentTools`; native `<dialog>` confirmation tested for both Decline & Confirm |
| **§3.2** | Direct peer-network URL (`<base>/<network>`), exact network match in peer `agent-manifest.json`, CORS fetch, explicit user consent before contact | Verified in real 3-origin Chromium E2E: 0 requests sent before consent, exact network lookup, full CORS discovery |
| **§3.3** | Public `/agent-manifest.json`, `<network>.network.json`, `/links.json` (plus `/.well-known/agent-manifest.json`, `/.well-known/nsdeploy.json`, `/agent-mcp.json`, `_headers`) with `Access-Control-Allow-Origin: *` | Verified over live HTTP with cross-origin `Origin: https://caller.example` header (`M1–M5`, `L1`, `N1–N2`) |
| **§3.3** | Browser-local link overrides stored in origin-scoped `localStorage` without mutating publisher `links.json` | Implemented in `MeshGuardRuntime.setBrowserLinkOverride()` + Coordinator UI |
| **§4** | Pluggable inference (BYOK) with strict router-only key disclosure (never in manifests, URLs, prompts, or peer requests) | Verified via Playwright network interception (`F1`, `page.key`, E2E test 7) |
| **§6** | Two-agent networks, grounded capabilities, cross-origin loading after approval, invalid network & denied-origin fail-closed handling | 2 agents on all 3 sites + negative unit tests & live Playwright E2E assertions |

---

## 90-Second Demo Video Storyboard Script

| Time | Scene & Visual | Voiceover |
| --- | --- | --- |
| **0:00 – 0:15** | Open MeshGuard Coordinator (`http://127.0.0.1:4171/`). Pan across the 3-node SVG Federated Topology showing three independent origins (`:4171`, `:4172`, `:4173`) and clickable `agent-manifest.json` / `links.json` pills. | *"Meet MeshGuard — a zero-backend, Open Agentic Web MVP Profile 0.3 system that audits open-source repositories across three independent static agent sites right inside your browser."* |
| **0:15 – 0:30** | Select the **Legacy Node/Express Billing API** preset and click **Run Federated Audit**. The glassmorphic **Cross-Origin Consent Dialog** appears for `http://127.0.0.1:4172` (`cve_intel_network`), highlighting allowed `sly_data` fields and `BYOK Key Isolation: ENFORCED`. | *"Before a single packet leaves your browser to a peer origin, MeshGuard enforces MVP Profile 0.3 consent—showing the exact destination origin, network name, and allow-listed `sly_data` fields, while guaranteeing your API keys never touch peer sites."* |
| **0:30 – 0:50** | Click **Approve Origin for Session** for CVE Intelligence and Policy Guard. Watch the SVG edges pulse live, Protocol Handshake Cards flip to `COMPLETE` (`CORS-verified · 2 Agents · BYOK Sent: NEVER`), and the Grade **F (0/100)** Scorecard appear with 17 findings across CVEs, AGPL/GPL conflicts, and GitHub Actions pwn-requests. | *"Once approved, the browser fetches each peer's CORS manifest and Neuro SAN graph, validates them locally, and runs grounded CVE and SPDX/CI policy analyzers across origins—catching critical CVEs, AGPL contamination, and a GitHub Actions pwn-request with zero API keys."* |
| **0:50 – 1:10** | Scroll to the **Message-Trace Waterfall** showing all 10 timestamped protocol steps (`consent`, `discovery`, `validate`, `peer-call` with stripped secrets, `sub-agent`), then click **Publish Quarantine Advisory (Irreversible)** to show the native `<dialog>` confirmation and issued `MGQ-` receipt. | *"Every handshake, schema check, and stripped private context key is visible in the live waterfall. And irreversible governance actions always require explicit user confirmation."* |
| **1:10 – 1:30** | Switch to the **Hardened TypeScript Edge Verifier** preset -> instant **100/100 Grade A+ (PASS)**. Briefly click **Export Markdown** and point to the optional BYOK router panel & `build-deploy.mjs` static deployment. | *"Switch to a hardened repo and MeshGuard verifies a clean 100/100 Grade A+ scorecard, exportable to JSON or Markdown—with optional BYOK LLM synthesis and free static hosting on Cloudflare or GitHub Pages. That's the Open Agentic Web in action."* |

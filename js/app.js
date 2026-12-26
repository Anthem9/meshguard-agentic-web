import { PRESET_AUDITS } from "./presets.js";
import { MeshGuardRuntime, parsePeerNetworkUrl } from "./runtime.js";
import { FederatedGraphView } from "./graph-view.js";

const els = {
  presetGrid: document.getElementById("preset-grid"),
  repoName: document.getElementById("repo-name-input"),
  projectLicense: document.getElementById("project-license-select"),
  hasLockfile: document.getElementById("has-lockfile-toggle"),
  liveOsv: document.getElementById("live-osv-toggle"),
  manifestText: document.getElementById("manifest-input"),
  workflowYaml: document.getElementById("workflow-input"),
  runAuditBtn: document.getElementById("run-audit-btn"),
  resetConsentBtn: document.getElementById("reset-consent-btn"),
  auditStatusBanner: document.getElementById("audit-status-banner"),
  graphContainer: document.getElementById("topology-container"),
  handshakeContainer: document.getElementById("handshake-cards"),
  waterfallContainer: document.getElementById("waterfall-container"),
  inspectorContainer: document.getElementById("artifact-inspector"),
  scorecardSection: document.getElementById("scorecard-section"),
  findingsContainer: document.getElementById("findings-container"),
  severityFilters: document.getElementById("severity-filters"),
  exportJsonBtn: document.getElementById("export-json-btn"),
  exportMdBtn: document.getElementById("export-md-btn"),
  quarantineBtn: document.getElementById("quarantine-btn"),
  quarantineReceipt: document.getElementById("quarantine-receipt"),
  llmSynthesisBox: document.getElementById("llm-synthesis-box"),
  // Consent modal
  consentDialog: document.getElementById("consent-dialog"),
  consentOrigin: document.getElementById("consent-origin"),
  consentNetwork: document.getElementById("consent-network"),
  consentPurpose: document.getElementById("consent-purpose"),
  consentSlyList: document.getElementById("consent-sly-list"),
  consentAllowOnce: document.getElementById("consent-allow-once"),
  consentAllowSession: document.getElementById("consent-allow-session"),
  consentDecline: document.getElementById("consent-decline"),
  // BYOK & Agent Chat
  providerSelect: document.getElementById("byok-provider-select"),
  byokModelInput: document.getElementById("byok-model-input"),
  byokKeyInput: document.getElementById("byok-key-input"),
  byokSaveBtn: document.getElementById("byok-save-btn"),
  byokClearBtn: document.getElementById("byok-clear-btn"),
  byokBadge: document.getElementById("byok-status-badge"),
  chatMessages: document.getElementById("chat-messages"),
  chatInput: document.getElementById("chat-input"),
  chatSendBtn: document.getElementById("chat-send-btn"),
  // Peer link editors
  cveLinkInput: document.getElementById("cve-link-input"),
  policyLinkInput: document.getElementById("policy-link-input"),
  saveLinksBtn: document.getElementById("save-links-btn")
};

let latestReport = null;
let activeSeverityFilter = "ALL";
let currentPresetId = PRESET_AUDITS[0].id;

function showConsentModal({ origin, networkName, purpose, allowedSlyFields }) {
  return new Promise((resolve) => {
    els.consentOrigin.textContent = origin;
    els.consentNetwork.textContent = networkName;
    els.consentPurpose.textContent = purpose;
    els.consentSlyList.textContent = allowedSlyFields.length ? allowedSlyFields.join(", ") : "(none)";

    const onKey = (e) => {
      if (e.key === "Escape" && els.consentDialog.open) {
        e.preventDefault();
        decision = "decline";
        els.consentDialog.close("decline");
      }
    };
    const cleanup = () => {
      window.removeEventListener("keydown", onKey, true);
      els.consentAllowOnce.removeEventListener("click", onOnce);
      els.consentAllowSession.removeEventListener("click", onSession);
      els.consentDecline.removeEventListener("click", onDecline);
      els.consentDialog.removeEventListener("close", onClose);
    };
    let decision = "decline";
    const onOnce = () => {
      decision = "allow";
      els.consentDialog.close("allow");
    };
    const onSession = () => {
      decision = "session";
      els.consentDialog.close("session");
    };
    const onDecline = () => {
      decision = "decline";
      els.consentDialog.close("decline");
    };
    const onClose = () => {
      cleanup();
      resolve(decision);
    };

    window.addEventListener("keydown", onKey, true);
    els.consentAllowOnce.addEventListener("click", onOnce);
    els.consentAllowSession.addEventListener("click", onSession);
    els.consentDecline.addEventListener("click", onDecline);
    els.consentDialog.addEventListener("close", onClose);
    els.consentDialog.showModal();
  });
}

const graphView = new FederatedGraphView(
  els.graphContainer,
  els.handshakeContainer,
  els.waterfallContainer,
  els.inspectorContainer,
  (nodeId) => inspectNode(nodeId)
);

const runtime = new MeshGuardRuntime({
  onConsentRequest: showConsentModal,
  onEvent: ({ type, payload }) => {
    if (type === "node:status") {
      graphView.setNodeStatus(payload.nodeId, payload.status);
    } else if (type === "edge:pulse") {
      graphView.pulseEdge(payload.from, payload.to, payload.label);
    } else if (type === "peer:discovered") {
      graphView.setDiscoveredPeer(payload);
    } else if (type === "trace:step") {
      graphView.renderWaterfall(runtime.trace);
    } else if (type === "byok:updated") {
      updateByokBadge(payload);
    }
  }
});

function inspectNode(nodeId) {
  if (nodeId === "coordinator") {
    graphView.renderInspector("Coordinator — agent-manifest.json & links.json", {
      origin: window.location.origin,
      manifest: runtime.manifest,
      links: runtime.links
    });
  } else if (nodeId === "router") {
    graphView.renderInspector("Pluggable Inference Policy (MVP Profile 0.3 §4)", {
      activeMode: runtime.byok.apiKey ? "BYOK Session Active" : "Deterministic Zero-Key Mode",
      provider: runtime.byok.provider,
      routerUrl: runtime.byok.routerUrl,
      model: runtime.byok.model,
      keyIsolatedFromPeers: true,
      keyStoredInManifestOrUrls: false
    });
  } else {
    const peer = runtime.discoveredPeers.get(nodeId);
    if (peer) {
      graphView.renderInspector(`${peer.manifest.brand} (${peer.origin})`, {
        origin: peer.origin,
        corsHeader: peer.corsHeader,
        networkName: peer.networkName,
        frontMan: peer.frontMan,
        agents: peer.networkDef.tools.filter((t) => !t.toolbox).map((a) => ({
          name: a.name,
          description: a.function?.description,
          allowSlyData: a.allow || "deny-by-default"
        })),
        mcpTools: peer.mcpDoc?.tools?.map((t) => ({ name: t.name, effect: t.effect })) || []
      });
    } else {
      graphView.renderInspector(`${nodeId} (Not Yet Discovered)`, {
        boundUrl: runtime.links[nodeId] || "unbound",
        status: "Awaiting explicit user consent before cross-origin fetch (§3.2)"
      });
    }
  }
}

function updateByokBadge(info) {
  if (info.active) {
    els.byokBadge.textContent = `BYOK ACTIVE · ${info.routerHost} (Key Router-Only)`;
    els.byokBadge.className = "pill pill-amber";
    graphView.setOrigins({ router: `${info.routerHost} (${info.model})` });
    graphView.setNodeStatus("router", "done");
  } else {
    els.byokBadge.textContent = "DETERMINISTIC ZERO-KEY MODE";
    els.byokBadge.className = "pill pill-emerald";
    graphView.setOrigins({ router: "Zero-key deterministic (BYOK optional)" });
    graphView.setNodeStatus("router", "idle");
  }
}

function loadPreset(presetId) {
  const preset = PRESET_AUDITS.find((p) => p.id === presetId) || PRESET_AUDITS[0];
  currentPresetId = preset.id;
  els.repoName.value = preset.repoName;
  els.projectLicense.value = preset.projectLicense;
  els.hasLockfile.checked = preset.hasLockfile;
  els.manifestText.value = preset.manifestText;
  els.workflowYaml.value = preset.workflowYaml;
  renderPresets();
}

function renderPresets() {
  els.presetGrid.innerHTML = PRESET_AUDITS.map((p) => {
    const active = p.id === currentPresetId ? "active" : "";
    return `
      <button type="button" class="preset-card ${active}" data-preset-id="${p.id}">
        <div class="preset-top">
          <strong>${p.label}</strong>
          <span class="preset-badge">${p.badge}</span>
        </div>
        <div class="muted" style="font-size:12px;margin-top:4px;text-align:left;">${p.description}</div>
      </button>
    `;
  }).join("");

  els.presetGrid.querySelectorAll(".preset-card").forEach((btn) => {
    btn.addEventListener("click", () => {
      loadPreset(btn.dataset.presetId);
    });
  });
}

function renderScorecard(report) {
  const { scorecard, cveResult, policyResult, cveError, policyError, llmSynthesis } = report;
  const gradeClass =
    scorecard.overallScore >= 88
      ? "grade-good"
      : scorecard.overallScore >= 60
      ? "grade-warn"
      : "grade-bad";

  els.scorecardSection.innerHTML = `
    <div class="scorecard-grid">
      <div class="grade-box ${gradeClass}">
        <div class="grade-letter" data-testid="scorecard-grade">${scorecard.grade}</div>
        <div class="grade-num" data-testid="scorecard-overall">${scorecard.overallScore}/100</div>
        <div class="grade-verdict">${scorecard.verdict}</div>
      </div>

      <div class="score-metrics">
        <div class="metric-tile">
          <div class="metric-label">CVE Intelligence Score</div>
          <div class="metric-val">${cveResult ? `${cveResult.cveScore}/100` : "DECLINED"}</div>
          <div class="muted" style="font-size:11.5px;">${cveResult ? `${cveResult.findingCount} CVEs across ${cveResult.scannedCount} pkgs` : cveError || "Not executed"}</div>
        </div>
        <div class="metric-tile">
          <div class="metric-label">SPDX &amp; CI Policy Score</div>
          <div class="metric-val">${policyResult ? `${policyResult.policyScore}/100` : "DECLINED"}</div>
          <div class="muted" style="font-size:11.5px;">${policyResult ? `${policyResult.findingCount} policy/CI issues` : policyError || "Not executed"}</div>
        </div>
        <div class="metric-tile">
          <div class="metric-label">CycloneDX SBOM</div>
          <div class="metric-val">${scorecard.sbom ? `${scorecard.sbom.componentCount} comps` : `${report.parsed.dependencyCount} deps`}</div>
          <div class="muted" style="font-size:11.5px;">License: ${report.parsed.projectLicense} · ${report.parsed.ecosystem}</div>
        </div>
        <div class="metric-tile">
          <div class="metric-label">Severity Breakdown</div>
          <div class="sev-row">
            <span class="sev-chip sev-CRITICAL">C:${scorecard.counts.CRITICAL}</span>
            <span class="sev-chip sev-HIGH">H:${scorecard.counts.HIGH}</span>
            <span class="sev-chip sev-MEDIUM">M:${scorecard.counts.MEDIUM}</span>
            <span class="sev-chip sev-LOW">L:${scorecard.counts.LOW}</span>
          </div>
          <div class="muted" style="font-size:11.5px;">Session: ${report.auditSessionId}</div>
        </div>
      </div>
    </div>
  `;

  if (llmSynthesis) {
    els.llmSynthesisBox.hidden = false;
    els.llmSynthesisBox.innerHTML = `<strong>BYOK Executive Synthesis (${runtime.byok.model}):</strong><div style="margin-top:6px;white-space:pre-wrap;">${escapeHtml(llmSynthesis)}</div>`;
  } else {
    els.llmSynthesisBox.hidden = true;
  }

  els.exportJsonBtn.disabled = false;
  els.exportMdBtn.disabled = false;
  els.quarantineBtn.disabled = false;
  renderFindings(report.findings);
}

function renderFindings(findings) {
  const counts = { ALL: findings.length, CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;

  els.severityFilters.innerHTML = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"]
    .map(
      (sev) => `
      <button type="button" class="filter-chip ${activeSeverityFilter === sev ? "active" : ""}" data-sev="${sev}">
        ${sev} (${counts[sev] || 0})
      </button>
    `
    )
    .join("");

  els.severityFilters.querySelectorAll(".filter-chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeSeverityFilter = btn.dataset.sev;
      renderFindings(findings);
    });
  });

  const filtered =
    activeSeverityFilter === "ALL"
      ? findings
      : findings.filter((f) => f.severity === activeSeverityFilter);

  if (!filtered.length) {
    els.findingsContainer.innerHTML = `<div class="empty-state" style="color:#86efac;">Zero findings match filter "${activeSeverityFilter}". Supply chain checks clean!</div>`;
    return;
  }

  els.findingsContainer.innerHTML = filtered
    .map(
      (f) => `
      <article class="finding-card sev-border-${f.severity}">
        <div class="finding-head">
          <div class="row">
            <span class="sev-chip sev-${f.severity}">${f.severity}</span>
            <strong class="mono">${escapeHtml(f.id)}</strong>
            <span class="pkg-pill mono">${escapeHtml(f.package)}${f.installedVersion ? `@${escapeHtml(f.installedVersion)}` : ""}</span>
            ${f.cvss ? `<span class="muted mono" style="font-size:11.5px;">CVSS ${f.cvss} · ${escapeHtml(f.cwe || "")}</span>` : ""}
          </div>
          <span class="node-origin-tag mono">${escapeHtml(f.sourceNode || "federated")}</span>
        </div>
        <div class="finding-title">${escapeHtml(f.title)}</div>
        <div class="muted" style="font-size:12.5px;margin-top:3px;">${escapeHtml(f.summary)}</div>
        <div class="remediation-line mono">Remediation: ${escapeHtml(f.remediation)}</div>
      </article>
    `
    )
    .join("");
}

function buildMarkdownReport(report) {
  const sc = report.scorecard;
  const lines = [
    `# MeshGuard Federated Security & License Scorecard`,
    ``,
    `- **Repository**: \`${sc.repoName}\``,
    `- **Audit Session**: \`${report.auditSessionId}\``,
    `- **Overall Score**: **${sc.overallScore}/100 (Grade ${sc.grade} — ${sc.verdict})**`,
    `- **CVE Intelligence Score** (\`cve_intel_network\`): ${report.cveResult ? `${report.cveResult.cveScore}/100` : "Skipped"}`,
    `- **SPDX & CI Policy Score** (\`policy_guard_network\`): ${report.policyResult ? `${report.policyResult.policyScore}/100` : "Skipped"}`,
    `- **Generated**: ${sc.generatedAt}`,
    ``,
    `## Findings (${report.findings.length})`,
    ``
  ];
  if (!report.findings.length) {
    lines.push(`No vulnerabilities or policy violations detected.`);
  } else {
    lines.push(`| Severity | ID | Package | Source Node | Summary | Remediation |`);
    lines.push(`| --- | --- | --- | --- | --- | --- |`);
    for (const f of report.findings) {
      lines.push(
        `| ${f.severity} | \`${f.id}\` | \`${f.package}\` | \`${f.sourceNode}\` | ${f.title} | \`${f.remediation}\` |`
      );
    }
  }
  lines.push(``, `## Cross-Origin Protocol Trace (${report.trace.length} steps)`, ``);
  for (const t of report.trace) {
    lines.push(`${t.index}. **[${t.stage}]** \`${t.from} -> ${t.to}\` (${t.protocol}, ${t.durationMs}ms): ${t.summary}`);
  }
  return lines.join("\n");
}

function triggerDownload(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function escapeHtml(str) {
  return String(str || "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function appendChatMessage(role, text) {
  const div = document.createElement("div");
  div.className = `chat-msg ${role}`;
  div.textContent = text;
  els.chatMessages.append(div);
  els.chatMessages.scrollTop = els.chatMessages.scrollHeight;
}

function syncOriginDisplays() {
  let cveOrigin = runtime.links.cve_intel;
  let policyOrigin = runtime.links.policy_guard;
  try {
    cveOrigin = parsePeerNetworkUrl(runtime.links.cve_intel).origin;
  } catch {
    // keep raw
  }
  try {
    policyOrigin = parsePeerNetworkUrl(runtime.links.policy_guard).origin;
  } catch {
    // keep raw
  }
  els.cveLinkInput.value = runtime.links.cve_intel || "";
  els.policyLinkInput.value = runtime.links.policy_guard || "";
  graphView.setOrigins({
    coordinator: window.location.origin,
    cve_intel: cveOrigin,
    policy_guard: policyOrigin
  });
}

// --- Boot Application ---
await runtime.init();
renderPresets();
loadPreset(PRESET_AUDITS[0].id);
syncOriginDisplays();
inspectNode("coordinator");
updateByokBadge({ active: false, provider: "openai", routerHost: "api.openai.com", model: runtime.byok.model });
appendChatMessage(
  "bot",
  "MeshGuard Coordinator initialized under Open Agentic Web MVP Profile 0.3. Run any federated audit above with zero API keys, or configure an optional BYOK router key below for natural-language orchestration."
);

// Expose runtime & last report for Playwright assertions / debugging
window.__meshguard = {
  runtime,
  getLatestReport: () => latestReport
};

// --- Event Listeners ---
els.runAuditBtn.addEventListener("click", async () => {
  els.runAuditBtn.disabled = true;
  els.quarantineReceipt.hidden = true;
  els.auditStatusBanner.textContent = "Running federated cross-origin discovery & supply-chain audit…";
  els.auditStatusBanner.className = "status-banner running";

  try {
    const report = await runtime.runFederatedAudit({
      repoName: els.repoName.value.trim() || "custom/repository",
      manifestText: els.manifestText.value,
      workflowYaml: els.workflowYaml.value,
      projectLicense: els.projectLicense.value,
      hasLockfile: els.hasLockfile.checked,
      useLiveOsv: els.liveOsv.checked
    });
    latestReport = report;
    activeSeverityFilter = "ALL";
    renderScorecard(report);
    graphView.renderWaterfall(report.trace);
    inspectNode("cve_intel");
    els.auditStatusBanner.textContent = `Audit complete · ${report.scorecard.repoName} scored ${report.scorecard.overallScore}/100 (Grade ${report.scorecard.grade}) · ${report.trace.length} protocol trace steps verified across origins.`;
    els.auditStatusBanner.className = "status-banner done";
  } catch (err) {
    els.auditStatusBanner.textContent = `Audit halted: ${err.message}`;
    els.auditStatusBanner.className = "status-banner error";
  } finally {
    els.runAuditBtn.disabled = false;
  }
});

els.resetConsentBtn.addEventListener("click", () => {
  runtime.sessionApprovedOrigins.clear();
  runtime.discoveredPeers.clear();
  graphView.resetPeers();
  els.auditStatusBanner.textContent = "Session peer consents cleared. Next audit will re-prompt before contacting any peer origin.";
  els.auditStatusBanner.className = "status-banner";
});

els.saveLinksBtn.addEventListener("click", () => {
  runtime.setBrowserLinkOverride("cve_intel", els.cveLinkInput.value);
  runtime.setBrowserLinkOverride("policy_guard", els.policyLinkInput.value);
  runtime.sessionApprovedOrigins.clear();
  runtime.discoveredPeers.clear();
  graphView.resetPeers();
  syncOriginDisplays();
  els.auditStatusBanner.textContent = "Saved browser-local peer bindings (origin-scoped localStorage; publisher links.json untouched per §3.3).";
  els.auditStatusBanner.className = "status-banner";
});

els.exportJsonBtn.addEventListener("click", () => {
  if (!latestReport) return;
  const slug = latestReport.scorecard.repoName.replace(/[^a-z0-9_-]+/gi, "-");
  triggerDownload(`meshguard-scorecard-${slug}.json`, JSON.stringify(latestReport, null, 2), "application/json");
});

els.exportMdBtn.addEventListener("click", () => {
  if (!latestReport) return;
  const slug = latestReport.scorecard.repoName.replace(/[^a-z0-9_-]+/gi, "-");
  const md = buildMarkdownReport(latestReport);
  triggerDownload(`meshguard-scorecard-${slug}.md`, md, "text/markdown");
});

els.quarantineBtn.addEventListener("click", async () => {
  if (!latestReport) return;
  const blocking = latestReport.findings
    .filter((f) => f.severity === "CRITICAL" || f.severity === "HIGH")
    .map((f) => f.id);
  const res = await runtime.executeLocalAction("publish_quarantine_advisory", {
    repoName: latestReport.scorecard.repoName,
    severity: latestReport.scorecard.counts.CRITICAL > 0 ? "CRITICAL" : "HIGH",
    reason: `Score ${latestReport.scorecard.overallScore}/100 (Grade ${latestReport.scorecard.grade}) with ${blocking.length} critical/high findings.`,
    blockingIds: blocking.slice(0, 6)
  });
  els.quarantineReceipt.hidden = false;
  if (res.status === "succeeded") {
    els.quarantineReceipt.className = "receipt-box confirmed";
    els.quarantineReceipt.textContent = `Confirmed Quarantine Advisory ${res.result.advisory.advisoryId} for ${res.result.advisory.repoName} at ${res.result.advisory.issuedAt}`;
  } else {
    els.quarantineReceipt.className = "receipt-box cancelled";
    els.quarantineReceipt.textContent = `Irreversible action cancelled by visitor — zero state changed.`;
  }
});

// BYOK Controls
els.providerSelect.addEventListener("change", () => {
  const p = els.providerSelect.value;
  const defaults = {
    openai: { url: "https://api.openai.com/v1", model: "gpt-4o-mini" },
    otari: { url: "https://api.otari.ai/api/v1", model: "alibaba/qwen3.8-flash" },
    openrouter: { url: "https://openrouter.ai/api/v1", model: "openai/gpt-4o-mini" },
    gemini: { url: "https://generativelanguage.googleapis.com/v1beta", model: "gemini-2.0-flash" },
    anthropic: { url: "https://api.anthropic.com/v1", model: "claude-3-5-haiku-latest" }
  };
  const cfg = defaults[p] || defaults.openai;
  els.byokModelInput.value = cfg.model;
  runtime.byok.routerUrl = cfg.url;
});

els.byokSaveBtn.addEventListener("click", () => {
  const providerUrls = {
    openai: "https://api.openai.com/v1",
    otari: "https://api.otari.ai/api/v1",
    openrouter: "https://openrouter.ai/api/v1",
    gemini: "https://generativelanguage.googleapis.com/v1beta",
    anthropic: "https://api.anthropic.com/v1"
  };
  const key = els.byokKeyInput.value.trim();
  const provider = els.providerSelect.value;
  runtime.setByokConfig({
    provider,
    routerUrl: key.startsWith("otk_")
      ? providerUrls.otari
      : key.startsWith("sk-or-")
      ? providerUrls.openrouter
      : providerUrls[provider],
    model: els.byokModelInput.value.trim(),
    apiKey: key
  });
});

els.byokClearBtn.addEventListener("click", () => {
  els.byokKeyInput.value = "";
  runtime.clearByokKey();
});

async function handleChatSend() {
  const text = els.chatInput.value.trim();
  if (!text) return;
  els.chatInput.value = "";
  appendChatMessage("user", text);
  try {
    const reply = await runtime.runAgentChatTurn(text);
    appendChatMessage("bot", reply);
  } catch (err) {
    appendChatMessage("bot", `Runtime notice: ${err.message}`);
  }
}

els.chatSendBtn.addEventListener("click", handleChatSend);
els.chatInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey) {
    e.preventDefault();
    handleChatSend();
  }
});

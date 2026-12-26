/**
 * Interactive SVG Federated Agent Topology Graph + Protocol Handshake Cards + Message-Trace Waterfall
 */

const STATUS_META = {
  idle: { label: "IDLE", stroke: "#334155", glow: "none", pillBg: "#1e293b", pillText: "#94a3b8" },
  consent: { label: "CONSENT GATE", stroke: "#f59e0b", glow: "rgba(245,158,11,0.35)", pillBg: "rgba(245,158,11,0.18)", pillText: "#fcd34d" },
  discovering: { label: "DISCOVERING", stroke: "#38bdf8", glow: "rgba(56,189,248,0.4)", pillBg: "rgba(56,189,248,0.18)", pillText: "#7dd3fc" },
  verified: { label: "CORS VERIFIED", stroke: "#22d3ee", glow: "rgba(34,211,238,0.35)", pillBg: "rgba(34,211,238,0.16)", pillText: "#67e8f9" },
  running: { label: "EXECUTING", stroke: "#a78bfa", glow: "rgba(167,139,250,0.45)", pillBg: "rgba(167,139,250,0.2)", pillText: "#ddd6fe" },
  done: { label: "COMPLETE", stroke: "#22c55e", glow: "rgba(34,197,94,0.35)", pillBg: "rgba(34,197,94,0.18)", pillText: "#86efac" },
  denied: { label: "DENIED (CLOSED)", stroke: "#ef4444", glow: "rgba(239,68,68,0.35)", pillBg: "rgba(239,68,68,0.18)", pillText: "#fca5a5" }
};

export class FederatedGraphView {
  constructor(svgContainer, handshakeContainer, waterfallContainer, inspectorContainer, onNodeSelect = () => {}) {
    this.svgContainer = svgContainer;
    this.handshakeContainer = handshakeContainer;
    this.waterfallContainer = waterfallContainer;
    this.inspectorContainer = inspectorContainer;
    this.onNodeSelect = onNodeSelect;

    this.nodeStates = {
      coordinator: "idle",
      cve_intel: "idle",
      policy_guard: "idle",
      router: "idle"
    };
    this.origins = {
      coordinator: window.location.origin,
      cve_intel: "https://anthem9.github.io/meshguard-agentic-web/cve-agent",
      policy_guard: "https://anthem9.github.io/meshguard-agentic-web/policy-agent",
      router: "api.openai.com (optional)"
    };
    this.discovered = {};
    this.selectedNode = "coordinator";
    this.renderGraph();
  }

  setOrigins(origins) {
    this.origins = { ...this.origins, ...origins };
    this.renderGraph();
    this.renderHandshakeCards();
  }

  setNodeStatus(nodeId, status) {
    if (!Object.prototype.hasOwnProperty.call(this.nodeStates, nodeId)) return;
    this.nodeStates[nodeId] = status;
    this.renderGraph();
    this.renderHandshakeCards();
  }

  setDiscoveredPeer(peerRecord) {
    this.discovered[peerRecord.linkName] = peerRecord;
    this.renderGraph();
    this.renderHandshakeCards();
    if (this.selectedNode === peerRecord.linkName) {
      this.onNodeSelect(peerRecord.linkName);
    }
  }

  resetPeers() {
    this.discovered = {};
    this.nodeStates.cve_intel = "idle";
    this.nodeStates.policy_guard = "idle";
    this.nodeStates.coordinator = "idle";
    this.renderGraph();
    this.renderHandshakeCards();
  }

  pulseEdge(from, to, label = "") {
    const edgeEl = this.svgContainer.querySelector(`[data-edge="${from}-${to}"], [data-edge="${to}-${from}"]`);
    if (edgeEl) {
      edgeEl.classList.remove("edge-active");
      void edgeEl.offsetWidth;
      edgeEl.classList.add("edge-active");
    }
    const statusBanner = this.svgContainer.querySelector("#svg-live-packet");
    if (statusBanner && label) {
      statusBanner.textContent = `LIVE WIRE · ${from} → ${to} · ${label}`;
    }
  }

  renderGraph() {
    const cState = STATUS_META[this.nodeStates.coordinator] || STATUS_META.idle;
    const vState = STATUS_META[this.nodeStates.cve_intel] || STATUS_META.idle;
    const pState = STATUS_META[this.nodeStates.policy_guard] || STATUS_META.idle;
    const rState = STATUS_META[this.nodeStates.router] || STATUS_META.idle;

    const cveVerified = Boolean(this.discovered.cve_intel);
    const polVerified = Boolean(this.discovered.policy_guard);

    this.svgContainer.innerHTML = `
      <svg viewBox="0 0 760 310" class="topology-svg" role="img" aria-label="MeshGuard Federated Agent Topology Graph">
        <defs>
          <marker id="arrow-cyan" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8" />
          </marker>
          <marker id="arrow-emerald" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#10b981" />
          </marker>
          <marker id="arrow-amber" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#f59e0b" />
          </marker>
        </defs>

        <!-- Cross-Origin Security Boundary Box -->
        <rect x="14" y="14" width="265" height="282" rx="14" fill="rgba(56,189,248,0.04)" stroke="#1e3a5f" stroke-dasharray="5 5" />
        <text x="28" y="34" fill="#7dd3fc" font-size="10" font-weight="700" letter-spacing="0.08em">CALLER BROWSER ORIGIN</text>

        <rect x="448" y="14" width="298" height="282" rx="14" fill="rgba(16,185,129,0.03)" stroke="#1e3a3a" stroke-dasharray="5 5" />
        <text x="464" y="34" fill="#6ee7b7" font-size="10" font-weight="700" letter-spacing="0.08em">FEDERATED PEER ORIGINS (CORS + CONSENT)</text>

        <!-- Edges -->
        <path data-edge="coordinator-cve_intel" d="M 264 112 C 345 112, 375 86, 464 86" fill="none" stroke="${cveVerified ? "#ef4444" : "#334155"}" stroke-width="2.2" marker-end="url(#arrow-cyan)" class="topo-edge" />
        <text x="362" y="76" text-anchor="middle" fill="#94a3b8" font-size="10" font-family="ui-monospace, monospace">CORS + sly_data filter</text>

        <path data-edge="coordinator-policy_guard" d="M 264 148 C 345 148, 375 212, 464 212" fill="none" stroke="${polVerified ? "#10b981" : "#334155"}" stroke-width="2.2" marker-end="url(#arrow-emerald)" class="topo-edge" />
        <text x="362" y="196" text-anchor="middle" fill="#94a3b8" font-size="10" font-family="ui-monospace, monospace">CORS + Origin Bridge</text>

        <path data-edge="coordinator-router" d="M 146 184 L 146 220" fill="none" stroke="#f59e0b" stroke-width="1.8" stroke-dasharray="4 3" marker-end="url(#arrow-amber)" class="topo-edge" />
        <text x="155" y="207" fill="#fcd34d" font-size="9.5" font-family="ui-monospace, monospace">Router-only key</text>

        <!-- Node 1: Coordinator -->
        <g class="topo-node ${this.selectedNode === "coordinator" ? "selected" : ""}" data-node="coordinator" transform="translate(28, 52)" style="cursor:pointer;">
          <rect width="236" height="130" rx="12" fill="#0f172a" stroke="${cState.stroke}" stroke-width="2" />
          <rect x="12" y="12" width="84" height="18" rx="9" fill="${cState.pillBg}" />
          <text x="54" y="24" text-anchor="middle" fill="${cState.pillText}" font-size="9.5" font-weight="700">${cState.label}</text>
          <text x="12" y="50" fill="#f8fafc" font-size="14" font-weight="700">MeshGuard Coordinator</text>
          <text x="12" y="68" fill="#7dd3fc" font-size="11" font-family="ui-monospace, monospace">${this.truncate(this.origins.coordinator, 28)}</text>
          <text x="12" y="88" fill="#94a3b8" font-size="10.5">Front: meshguard_coordinator</text>
          <text x="12" y="104" fill="#94a3b8" font-size="10.5">Sub: scorecard_synthesizer</text>
          <text x="12" y="120" fill="#64748b" font-size="9.5">4 local actions · 1 irreversible</text>
        </g>

        <!-- Node 4: Pluggable BYOK Router -->
        <g class="topo-node ${this.selectedNode === "router" ? "selected" : ""}" data-node="router" transform="translate(28, 222)" style="cursor:pointer;">
          <rect width="236" height="60" rx="10" fill="#111827" stroke="${rState.stroke}" stroke-width="1.5" />
          <text x="12" y="22" fill="#fde68a" font-size="11.5" font-weight="700">Pluggable Inference (Optional BYOK)</text>
          <text x="12" y="39" fill="#94a3b8" font-size="10.5" font-family="ui-monospace, monospace">${this.truncate(this.origins.router, 29)}</text>
          <text x="12" y="53" fill="#64748b" font-size="9.5">Key isolated from peers (§4)</text>
        </g>

        <!-- Node 2: CVE Intelligence Peer -->
        <g class="topo-node ${this.selectedNode === "cve_intel" ? "selected" : ""}" data-node="cve_intel" transform="translate(464, 46)" style="cursor:pointer;">
          <rect width="268" height="106" rx="12" fill="#0f172a" stroke="${vState.stroke}" stroke-width="2" />
          <rect x="12" y="11" width="96" height="18" rx="9" fill="${vState.pillBg}" />
          <text x="60" y="23" text-anchor="middle" fill="${vState.pillText}" font-size="9.5" font-weight="700">${vState.label}</text>
          <text x="12" y="47" fill="#f8fafc" font-size="13.5" font-weight="700">CVE Intelligence Agent</text>
          <text x="12" y="64" fill="#fca5a5" font-size="11" font-family="ui-monospace, monospace">${this.truncate(this.origins.cve_intel, 32)}</text>
          <text x="12" y="81" fill="#94a3b8" font-size="10.5">Net: cve_intel_network (2 agents)</text>
          <text x="12" y="96" fill="#64748b" font-size="9.5">CVE/GHSA offline + optional OSV.dev</text>
        </g>

        <!-- Node 3: Policy Guard Peer -->
        <g class="topo-node ${this.selectedNode === "policy_guard" ? "selected" : ""}" data-node="policy_guard" transform="translate(464, 174)" style="cursor:pointer;">
          <rect width="268" height="106" rx="12" fill="#0f172a" stroke="${pState.stroke}" stroke-width="2" />
          <rect x="12" y="11" width="96" height="18" rx="9" fill="${pState.pillBg}" />
          <text x="60" y="23" text-anchor="middle" fill="${pState.pillText}" font-size="9.5" font-weight="700">${pState.label}</text>
          <text x="12" y="47" fill="#f8fafc" font-size="13.5" font-weight="700">Policy &amp; SBOM Agent</text>
          <text x="12" y="64" fill="#6ee7b7" font-size="11" font-family="ui-monospace, monospace">${this.truncate(this.origins.policy_guard, 32)}</text>
          <text x="12" y="81" fill="#94a3b8" font-size="10.5">Net: policy_guard_network (2 agents)</text>
          <text x="12" y="96" fill="#64748b" font-size="9.5">SPDX · Pinning · CycloneDX · GHA CI</text>
        </g>

        <text id="svg-live-packet" x="380" y="298" text-anchor="middle" fill="#64748b" font-size="10" font-family="ui-monospace, monospace">Click any node to inspect its live MVP Profile 0.3 manifest &amp; network schema</text>
      </svg>
    `;

    this.svgContainer.querySelectorAll(".topo-node").forEach((el) => {
      el.addEventListener("click", () => {
        this.selectedNode = el.dataset.node;
        this.renderGraph();
        this.onNodeSelect(this.selectedNode);
      });
    });
  }

  renderHandshakeCards() {
    const peers = [
      { key: "cve_intel", title: "CVE Intelligence Peer", accent: "#ef4444" },
      { key: "policy_guard", title: "Policy & SBOM Peer", accent: "#10b981" }
    ];

    this.handshakeContainer.innerHTML = peers
      .map(({ key, title, accent }) => {
        const rec = this.discovered[key];
        const st = STATUS_META[this.nodeStates[key]] || STATUS_META.idle;
        if (!rec) {
          return `
            <div class="handshake-card" style="border-top: 2px solid ${accent};">
              <div class="hs-head">
                <strong>${title}</strong>
                <span class="pill" style="background:${st.pillBg};color:${st.pillText};">${st.label}</span>
              </div>
              <div class="mono muted" style="font-size:11.5px;margin-top:4px;">${this.origins[key]}</div>
              <div class="muted" style="font-size:12px;margin-top:8px;">
                Awaiting explicit user consent before cross-origin <code>/agent-manifest.json</code> fetch (§3.2).
              </div>
            </div>
          `;
        }
        return `
          <div class="handshake-card verified" style="border-top: 2px solid ${accent};">
            <div class="hs-head">
              <strong>${rec.manifest.brand}</strong>
              <span class="pill" style="background:${st.pillBg};color:${st.pillText};">${st.label}</span>
            </div>
            <div class="mono" style="font-size:11.5px;color:#cbd5e1;margin-top:4px;">${rec.origin}/${rec.networkName}</div>
            <div class="hs-meta">
              <span>CORS: <strong>${rec.corsHeader}</strong></span>
              <span>Agents: <strong>${rec.validation.agentCount}</strong></span>
              <span>Tools: <strong>${rec.mcpDoc?.tools?.length || rec.validation.toolCount}</strong></span>
              <span>BYOK Sent: <strong style="color:#86efac;">NEVER</strong></span>
            </div>
          </div>
        `;
      })
      .join("");
  }

  renderWaterfall(trace) {
    if (!trace || !trace.length) {
      this.waterfallContainer.innerHTML = `<div class="empty-state">Run any preset or custom repository audit to capture live cross-origin MVP Profile 0.3 discovery, consent, sly_data filtering, and peer execution traces.</div>`;
      return;
    }

    const totalMs = Math.max(
      10,
      ...trace.map((t) => t.offsetMs + t.durationMs)
    );

    const stageColor = {
      consent: "#f59e0b",
      discovery: "#38bdf8",
      validate: "#22d3ee",
      "peer-call": "#a78bfa",
      "local-action": "#60a5fa",
      "sub-agent": "#34d399",
      "confirm-write": "#f43f5e",
      "byok-llm": "#fbbf24",
      "policy-block": "#ef4444"
    };

    this.waterfallContainer.innerHTML = trace
      .map((item) => {
        const leftPct = Math.min(92, (item.offsetMs / totalMs) * 100);
        const widthPct = Math.max(3, Math.min(100 - leftPct, (item.durationMs / totalMs) * 100));
        const color = stageColor[item.stage] || "#64748b";
        const statusClass = item.status === "denied" ? "status-denied" : item.status === "warn" ? "status-warn" : "status-ok";
        return `
          <div class="wf-row ${statusClass}">
            <div class="wf-meta">
              <span class="wf-idx">#${item.index}</span>
              <span class="wf-stage" style="background:${color}22;color:${color};border:1px solid ${color}55;">${item.stage}</span>
              <span class="wf-route mono">${item.from} → ${item.to}</span>
              <span class="wf-proto muted">${item.protocol}</span>
              <span class="wf-ms mono">${item.durationMs}ms</span>
            </div>
            <div class="wf-bar-track">
              <div class="wf-bar" style="left:${leftPct}%;width:${widthPct}%;background:${color};"></div>
            </div>
            <div class="wf-summary">${this.escapeHtml(item.summary)}</div>
          </div>
        `;
      })
      .join("");
  }

  renderInspector(title, dataObj) {
    if (!this.inspectorContainer) return;
    this.inspectorContainer.innerHTML = `
      <div class="inspector-head">
        <strong>${this.escapeHtml(title)}</strong>
        <span class="muted" style="font-size:11px;">Live Protocol Artifact</span>
      </div>
      <pre class="inspector-pre">${this.escapeHtml(JSON.stringify(dataObj, null, 2))}</pre>
    `;
  }

  truncate(str, max) {
    const s = String(str || "");
    return s.length > max ? `${s.slice(0, max - 1)}…` : s;
  }

  escapeHtml(str) {
    return String(str || "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;");
  }
}

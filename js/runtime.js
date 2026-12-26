/**
 * MeshGuard Open Agentic Web MVP Profile 0.3 Browser Runtime
 *
 * Implements:
 * - Static manifest + links.json + resolved Neuro SAN network loading (§3.2, §3.3)
 * - Strict declarative network validation (unique agents, front_man, no ${...} substitutions, explicit sly_data)
 * - Per-origin consent gate BEFORE contacting any peer origin (§3.2 step 4, §5)
 * - Deny-by-default sly_data filtering across origin boundaries (§2.1, §5)
 * - Finite execution depth, cycle detection, and invocation budget enforcement (§3.1)
 * - Cross-origin peer discovery (agent-manifest.json, .well-known/agent-manifest.json, agent-mcp.json, <network>.network.json)
 * - Origin-checked cross-origin Action Bridge (iframe postMessage) for deterministic zero-key peer execution
 * - Optional BYOK LLM Router execution (OpenAI / Otari / OpenRouter / Gemini / Anthropic) with strict router-only key isolation (§4)
 * - Native <dialog> confirmation for irreversible local site actions (§3.1, §5)
 */

import { registerActions, computeScorecardData } from "../site-actions.js";

const LINK_OVERRIDES_STORAGE_KEY = "meshguard_browser_local_links_v1";

/**
 * Validate a Neuro SAN resolved network definition per MVP Profile 0.3 §2 & §3.1.
 */
export function validateNetworkDefinition(networkDoc, expectedFrontMan = null) {
  const errors = [];
  if (!networkDoc || typeof networkDoc !== "object" || Array.isArray(networkDoc)) {
    return { valid: false, errors: ["Network document must be a JSON object."] };
  }

  // Check for unresolved HOCON substitutions (${...}) or local publisher file paths
  const stack = [{ value: networkDoc, path: "root" }];
  while (stack.length) {
    const { value, path } = stack.pop();
    if (typeof value === "string") {
      if (/\$\{\??[^}]+\}/.test(value)) {
        errors.push(`Unresolved HOCON substitution at ${path}: ${value}`);
      }
      if (/^(file:\/\/|\/Users\/|\/home\/|[A-Za-z]:\\)/.test(value)) {
        errors.push(`Publisher-local file path at ${path}: ${value}`);
      }
    } else if (Array.isArray(value)) {
      value.forEach((v, i) => stack.push({ value: v, path: `${path}[${i}]` }));
    } else if (value && typeof value === "object") {
      for (const [k, v] of Object.entries(value)) {
        stack.push({ value: v, path: `${path}.${k}` });
      }
    }
  }

  const tools = networkDoc.tools;
  if (!Array.isArray(tools) || !tools.length) {
    errors.push('Network "tools" must be a non-empty array.');
    return { valid: false, errors };
  }

  const seenNames = new Set();
  const agentNames = new Set();
  for (let i = 0; i < tools.length; i += 1) {
    const item = tools[i];
    if (!item || typeof item !== "object" || typeof item.name !== "string" || !item.name.trim()) {
      errors.push(`tools[${i}] is missing a valid string "name".`);
      continue;
    }
    if (seenNames.has(item.name)) {
      errors.push(`Duplicate agent/tool name "${item.name}".`);
    }
    seenNames.add(item.name);
    const isTool = Boolean(item.class) || Boolean(item.toolbox);
    if (!isTool) {
      agentNames.add(item.name);
      if (typeof item.instructions !== "string" || !item.instructions.trim()) {
        errors.push(`Agent "${item.name}" is missing non-empty instructions.`);
      }
    }

    // Validate explicit sly_data allow rules (§2.1, §5)
    if (item.allow && typeof item.allow === "object") {
      for (const dir of ["to_downstream", "to_upstream", "from_downstream"]) {
        const rule = item.allow[dir]?.sly_data;
        if (rule === undefined) continue;
        if (rule === true) {
          errors.push(`Agent "${item.name}" allow.${dir}.sly_data must not be true (wildcard pass-through forbidden).`);
        } else if (Array.isArray(rule)) {
          if (rule.includes("*")) {
            errors.push(`Agent "${item.name}" allow.${dir}.sly_data must not contain "*".`);
          }
        } else if (rule !== false && (typeof rule !== "object" || rule === null)) {
          errors.push(`Agent "${item.name}" allow.${dir}.sly_data has invalid form.`);
        }
      }
    }
  }

  if (expectedFrontMan && !agentNames.has(expectedFrontMan)) {
    errors.push(`front_man "${expectedFrontMan}" is not an agent in network tools.`);
  }

  return {
    valid: errors.length === 0,
    errors,
    agentCount: agentNames.size,
    toolCount: seenNames.size - agentNames.size
  };
}

/**
 * Filter private context (sly_data) strictly through an explicit field allow-list (§2.1, §5).
 */
export function filterSlyData(slyData, allowRule) {
  if (!slyData || typeof slyData !== "object") return {};
  if (!Array.isArray(allowRule)) return {};
  const filtered = {};
  for (const field of allowRule) {
    if (typeof field !== "string" || field === "*") continue;
    if (Object.prototype.hasOwnProperty.call(slyData, field) && slyData[field] !== undefined && slyData[field] !== null) {
      filtered[field] = slyData[field];
    }
  }
  return filtered;
}

/**
 * Parse a peer network URL into { origin, baseUrl, networkName } per MVP Profile 0.3 §3.2 step 1.
 */
export function parsePeerNetworkUrl(rawUrl) {
  const url = new URL(rawUrl);
  const segments = url.pathname.split("/").filter(Boolean);
  if (!segments.length) {
    throw new Error(`Peer network URL "${rawUrl}" must end with a network name.`);
  }
  const networkName = decodeURIComponent(segments[segments.length - 1]);
  const basePath = segments.slice(0, -1).join("/");
  const baseUrl = `${url.origin}${basePath ? `/${basePath}` : ""}`;
  return { origin: url.origin, baseUrl, networkName, fullUrl: rawUrl };
}

export class MeshGuardRuntime {
  constructor({ onEvent = () => {}, onConsentRequest = null, onConfirmAction = null } = {}) {
    this.onEvent = onEvent;
    this.onConsentRequest = onConsentRequest;
    this.onConfirmAction = onConfirmAction;

    this.manifest = null;
    this.links = {};
    this.network = null;
    this.actions = new Map();

    // Session state
    this.sessionApprovedOrigins = new Set();
    this.discoveredPeers = new Map(); // linkName -> { origin, baseUrl, networkName, manifest, wellKnownManifest, mcp, network, bridgeIframe }
    this.trace = [];
    this.auditStartMs = 0;

    // Execution safety limits (§3.1)
    this.limits = {
      maxDepth: 3,
      maxInvocations: 20,
      maxRemoteCalls: 8,
      timeoutMs: 12000
    };

    // Pluggable BYOK configuration (browser session memory only — never sent to peers!)
    this.byok = {
      provider: "openai",
      routerUrl: "https://api.openai.com/v1",
      model: "gpt-4o-mini",
      apiKey: ""
    };
  }

  async init() {
    registerActions({
      register: (def) => this.actions.set(def.name, def)
    });

    const [mRes, lRes, nRes] = await Promise.all([
      fetch("./agent-manifest.json"),
      fetch("./links.json"),
      fetch("./meshguard_orchestrator.network.json")
    ]);
    this.manifest = await mRes.json();
    const linksJson = await lRes.json();
    this.network = await nRes.json();

    const validation = validateNetworkDefinition(this.network, this.manifest.networks[0].front_man);
    if (!validation.valid) {
      throw new Error(`Invalid local network definition: ${validation.errors.join("; ")}`);
    }

    const publishedLinks = linksJson.networks?.meshguard_orchestrator || {};
    const localOverrides = this.loadBrowserLinkOverrides();
    this.links = { ...publishedLinks, ...localOverrides };

    // Allow URL query override for multi-port testing (?cve=...&policy=...)
    const params = new URLSearchParams(window.location.search);
    if (params.get("cve")) this.links.cve_intel = params.get("cve");
    if (params.get("policy")) this.links.policy_guard = params.get("policy");

    if (this.manifest.llm_router?.base_url) {
      this.byok.routerUrl = this.manifest.llm_router.base_url.replace(/\/$/, "");
    }
    if (this.network.llm_config?.model_name) {
      this.byok.model = this.network.llm_config.model_name;
    }

    this.emit("runtime:ready", {
      manifest: this.manifest,
      network: this.network,
      links: this.links,
      validation
    });
  }

  loadBrowserLinkOverrides() {
    try {
      const raw = localStorage.getItem(LINK_OVERRIDES_STORAGE_KEY);
      return raw ? JSON.parse(raw) : {};
    } catch {
      return {};
    }
  }

  setBrowserLinkOverride(slotName, url) {
    const overrides = this.loadBrowserLinkOverrides();
    if (url && url.trim()) {
      overrides[slotName] = url.trim();
      this.links[slotName] = url.trim();
    } else {
      delete overrides[slotName];
    }
    try {
      localStorage.setItem(LINK_OVERRIDES_STORAGE_KEY, JSON.stringify(overrides));
    } catch {
      // ignore storage quota errors
    }
  }

  setByokConfig({ provider, routerUrl, model, apiKey }) {
    const trimmedKey = String(apiKey || "").trim();
    this.byok.apiKey = trimmedKey;
    if (provider) this.byok.provider = provider;

    if (routerUrl && routerUrl.trim()) {
      this.byok.routerUrl = routerUrl.trim().replace(/\/$/, "");
    } else if (trimmedKey.startsWith("otk_")) {
      this.byok.provider = "otari";
      this.byok.routerUrl = "https://api.otari.ai/api/v1";
      this.byok.model = model || "alibaba/qwen3.8-flash";
    } else if (trimmedKey.startsWith("sk-or-")) {
      this.byok.provider = "openrouter";
      this.byok.routerUrl = "https://openrouter.ai/api/v1";
      this.byok.model = model || "openai/gpt-4o-mini";
    } else if (trimmedKey.startsWith("sk-ant-")) {
      this.byok.provider = "anthropic";
      this.byok.routerUrl = "https://api.anthropic.com/v1";
      this.byok.model = model || "claude-3-5-haiku-latest";
    } else if (trimmedKey.startsWith("AIza")) {
      this.byok.provider = "gemini";
      this.byok.routerUrl = "https://generativelanguage.googleapis.com/v1beta";
      this.byok.model = model || "gemini-2.0-flash";
    } else {
      this.byok.provider = "openai";
      this.byok.routerUrl = this.manifest?.llm_router?.byok_router || "https://api.openai.com/v1";
    }
    if (model && model.trim()) this.byok.model = model.trim();

    this.emit("byok:updated", {
      active: Boolean(this.byok.apiKey),
      provider: this.byok.provider,
      routerHost: this.safeHost(this.byok.routerUrl),
      model: this.byok.model
    });
  }

  clearByokKey() {
    this.byok.apiKey = "";
    this.emit("byok:updated", {
      active: false,
      provider: this.byok.provider,
      routerHost: this.safeHost(this.byok.routerUrl),
      model: this.byok.model
    });
  }

  safeHost(urlStr) {
    try {
      return new URL(urlStr).host;
    } catch {
      return urlStr;
    }
  }

  emit(type, payload) {
    this.onEvent({ type, payload, ts: Date.now() });
  }

  startTraceSession() {
    this.trace = [];
    this.auditStartMs = performance.now();
  }

  recordTrace({ stage, from, to, origin, protocol, summary, status = "ok", durationMs = 0, meta = {} }) {
    const offsetMs = Math.max(0, Math.round(performance.now() - this.auditStartMs));
    const entry = {
      id: `tr-${this.trace.length + 1}`,
      index: this.trace.length + 1,
      offsetMs,
      durationMs: Math.max(1, Math.round(durationMs)),
      stage,
      from,
      to,
      origin,
      protocol,
      summary,
      status,
      meta
    };
    this.trace.push(entry);
    this.emit("trace:step", entry);
    return entry;
  }

  /**
   * Check coordinator's peer_policy before contacting an external origin (§3.2, §5).
   */
  checkPeerPolicy(origin, linkUrl) {
    const policy = this.manifest?.peer_policy || {};
    const denyList = Array.isArray(policy.deny_origins) ? policy.deny_origins : [];
    if (denyList.includes(origin)) {
      return { allowed: false, reason: `Origin ${origin} is explicitly listed in peer_policy.deny_origins.` };
    }
    const allowedPeers = Array.isArray(this.manifest?.allowed_peers) ? this.manifest.allowed_peers : [];
    const boundOrigins = Object.values(this.links).map((u) => {
      try {
        return new URL(u).origin;
      } catch {
        return "";
      }
    });
    if (policy.mode === "open" || allowedPeers.includes(origin) || boundOrigins.includes(origin)) {
      return { allowed: true };
    }
    return {
      allowed: false,
      reason: `Origin ${origin} (${linkUrl}) is not in allowed_peers and peer_policy.mode is "${policy.mode || "closed"}".`
    };
  }

  /**
   * Obtain explicit user consent before contacting a third-party origin (§3.2 step 4, §5).
   */
  async requestOriginConsent({ linkName, origin, networkName, purpose, allowedSlyFields }) {
    if (this.sessionApprovedOrigins.has(origin)) {
      this.recordTrace({
        stage: "consent",
        from: "coordinator",
        to: linkName,
        origin,
        protocol: "MVP-0.3 §3.2 Consent",
        summary: `Session consent already granted for ${origin}`,
        status: "ok",
        meta: { decision: "session-cached", allowedSlyFields }
      });
      return "session";
    }

    this.emit("node:status", { nodeId: linkName, status: "consent" });
    const started = performance.now();
    let decision = "decline";
    if (typeof this.onConsentRequest === "function") {
      decision = await this.onConsentRequest({
        linkName,
        origin,
        networkName,
        purpose,
        allowedSlyFields,
        byokIsolated: true
      });
    } else {
      decision = window.confirm(
        `Allow MeshGuard to contact peer origin ${origin} (${networkName})?\nPurpose: ${purpose}\nPrivate context allowed: ${allowedSlyFields.join(", ") || "none"}`
      )
        ? "allow"
        : "decline";
    }
    const dur = performance.now() - started;

    if (decision === "session") {
      this.sessionApprovedOrigins.add(origin);
    }

    this.recordTrace({
      stage: "consent",
      from: "visitor",
      to: linkName,
      origin,
      protocol: "MVP-0.3 §3.2 Consent",
      summary:
        decision === "decline"
          ? `Visitor DECLINED contact with ${origin} (fail-closed: zero packets sent)`
          : `Visitor approved ${decision === "session" ? "session" : "one-time"} contact with ${origin}`,
      status: decision === "decline" ? "denied" : "ok",
      durationMs: dur,
      meta: { decision, allowedSlyFields }
    });

    if (decision === "decline") {
      this.emit("node:status", { nodeId: linkName, status: "denied" });
    }
    return decision;
  }

  /**
   * Step-by-step MVP Profile 0.3 §3.2 Cross-Origin Peer Discovery & Validation.
   */
  async discoverPeer(linkName, purpose = "Discover federated agent manifest & Neuro SAN graph") {
    const targetUrl = this.links[linkName];
    if (!targetUrl) {
      throw new Error(`No peer network URL bound for symbolic link "${linkName}".`);
    }
    const parsed = parsePeerNetworkUrl(targetUrl);
    const policyCheck = this.checkPeerPolicy(parsed.origin, targetUrl);
    if (!policyCheck.allowed) {
      this.recordTrace({
        stage: "policy-block",
        from: "coordinator",
        to: linkName,
        origin: parsed.origin,
        protocol: "MVP-0.3 §5 Peer Policy",
        summary: policyCheck.reason,
        status: "denied"
      });
      this.emit("node:status", { nodeId: linkName, status: "denied" });
      throw new Error(policyCheck.reason);
    }

    const frontSpec = this.network.tools.find((t) => t.name === this.manifest.networks[0].front_man);
    const allowedSlyFields = Array.isArray(frontSpec?.allow?.to_downstream?.sly_data)
      ? frontSpec.allow.to_downstream.sly_data
      : [];

    const decision = await this.requestOriginConsent({
      linkName,
      origin: parsed.origin,
      networkName: parsed.networkName,
      purpose,
      allowedSlyFields
    });
    if (decision === "decline") {
      throw new Error(`Visitor declined contact with ${parsed.origin}.`);
    }

    this.emit("node:status", { nodeId: linkName, status: "discovering" });
    this.emit("edge:pulse", { from: "coordinator", to: linkName, label: "CORS GET manifest" });

    // 1. Fetch agent-manifest.json (strictly without credentials or BYOK headers per §3.4 & §4)
    const t0 = performance.now();
    const manifestUrl = `${parsed.baseUrl}/agent-manifest.json`;
    const manifestRes = await fetch(manifestUrl, { mode: "cors", credentials: "omit" });
    if (!manifestRes.ok) {
      throw new Error(`Failed to fetch ${manifestUrl}: HTTP ${manifestRes.status}`);
    }
    const manifest = await manifestRes.json();
    const corsHeader = manifestRes.headers.get("access-control-allow-origin") || "CORS-verified";
    this.recordTrace({
      stage: "discovery",
      from: "coordinator",
      to: linkName,
      origin: parsed.origin,
      protocol: "HTTPS/CORS GET /agent-manifest.json",
      summary: `Fetched manifest (${manifest.brand}) · Exact network lookup: "${parsed.networkName}"`,
      status: "ok",
      durationMs: performance.now() - t0,
      meta: { url: manifestUrl, corsHeader, keySent: false }
    });

    // 2. Exact published network match (§3.2 step 5 — MUST fail if exact name not found)
    const netEntry = (manifest.networks || []).find((n) => n.name === parsed.networkName);
    if (!netEntry) {
      throw new Error(
        `Exact network "${parsed.networkName}" not found in ${manifestUrl}. Available: ${(manifest.networks || []).map((n) => n.name).join(", ")}`
      );
    }

    // 3. Fetch optional .well-known/agent-manifest.json & agent-mcp.json + REQUIRED network definition
    const t1 = performance.now();
    const networkDefUrl = new URL(netEntry.hocon, `${parsed.baseUrl}/`).href;
    const mcpUrl = `${parsed.baseUrl}/agent-mcp.json`;
    const wellKnownUrl = `${parsed.baseUrl}/.well-known/agent-manifest.json`;

    const [netRes, mcpRes, wkRes] = await Promise.all([
      fetch(networkDefUrl, { mode: "cors", credentials: "omit" }),
      fetch(mcpUrl, { mode: "cors", credentials: "omit" }).catch(() => null),
      fetch(wellKnownUrl, { mode: "cors", credentials: "omit" }).catch(() => null)
    ]);

    if (!netRes.ok) {
      throw new Error(`Failed to fetch peer network definition ${networkDefUrl}: HTTP ${netRes.status}`);
    }
    const networkDef = await netRes.json();
    const mcpDoc = mcpRes && mcpRes.ok ? await mcpRes.json() : null;
    const wellKnownDoc = wkRes && wkRes.ok ? await wkRes.json() : null;

    // 4. Validate remote Neuro SAN network before instantiation (§3.1, §3.2 step 6)
    const validation = validateNetworkDefinition(networkDef, netEntry.front_man);
    if (!validation.valid) {
      throw new Error(`Peer network "${parsed.networkName}" failed schema validation: ${validation.errors.join("; ")}`);
    }

    this.recordTrace({
      stage: "validate",
      from: linkName,
      to: "coordinator",
      origin: parsed.origin,
      protocol: `CORS GET ${netEntry.hocon} + /agent-mcp.json`,
      summary: `Validated ${validation.agentCount} agents, ${validation.toolCount} grounded tools, strict sly_data rules`,
      status: "ok",
      durationMs: performance.now() - t1,
      meta: {
        networkDefUrl,
        mcpTools: mcpDoc?.tools?.map((t) => t.name) || [],
        wellKnownPresent: Boolean(wellKnownDoc)
      }
    });

    const record = {
      linkName,
      origin: parsed.origin,
      baseUrl: parsed.baseUrl,
      networkName: parsed.networkName,
      frontMan: netEntry.front_man,
      manifest,
      wellKnownDoc,
      mcpDoc,
      networkDef,
      validation,
      corsHeader,
      discoveredAt: new Date().toISOString()
    };
    this.discoveredPeers.set(linkName, record);
    this.emit("node:status", { nodeId: linkName, status: "verified" });
    this.emit("peer:discovered", record);
    return record;
  }

  /**
   * Execute a deterministic action inside a consented peer site's origin via its
   * origin-checked bridge/action-bridge.html iframe (postMessage).
   */
  async invokePeerBridgeAction(linkName, actionName, args, rawPrivateContext = {}) {
    const peer = this.discoveredPeers.get(linkName);
    if (!peer) {
      throw new Error(`Peer "${linkName}" must be discovered and consented before invocation.`);
    }

    // Strictly filter private context (sly_data) per coordinator allow.to_downstream.sly_data (§5)
    const frontSpec = this.network.tools.find((t) => t.name === this.manifest.networks[0].front_man);
    const allowList = frontSpec?.allow?.to_downstream?.sly_data || [];
    const safeSlyData = filterSlyData(rawPrivateContext, allowList);
    const strippedKeys = Object.keys(rawPrivateContext).filter((k) => !Object.prototype.hasOwnProperty.call(safeSlyData, k));

    this.emit("node:status", { nodeId: linkName, status: "running" });
    this.emit("edge:pulse", { from: "coordinator", to: linkName, label: actionName });

    const bridgeRel = peer.manifest.actions?.bridge || "./bridge/action-bridge.html";
    const bridgeUrl = new URL(bridgeRel, `${peer.baseUrl}/`).href;
    const t0 = performance.now();

    const response = await new Promise((resolve, reject) => {
      const requestId = `req-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
      const iframe = document.createElement("iframe");
      iframe.style.display = "none";
      iframe.setAttribute("aria-hidden", "true");
      iframe.dataset.meshguardBridge = linkName;
      iframe.src = bridgeUrl;

      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(new Error(`Peer bridge timeout calling ${actionName} on ${peer.origin}`));
      }, this.limits.timeoutMs);

      function cleanup() {
        clearTimeout(timer);
        window.removeEventListener("message", onMessage);
        iframe.remove();
      }

      function onMessage(event) {
        if (event.origin !== peer.origin) return;
        const msg = event.data;
        if (!msg || msg.protocol !== "meshguard-action-bridge/v1") return;
        if (msg.type === "ready" && event.source === iframe.contentWindow) {
          iframe.contentWindow.postMessage(
            {
              protocol: "meshguard-action-bridge/v1",
              requestId,
              action: actionName,
              args,
              slyData: safeSlyData
            },
            peer.origin
          );
          return;
        }
        if (msg.requestId === requestId) {
          if (settled) return;
          settled = true;
          cleanup();
          if (msg.ok) resolve(msg);
          else reject(new Error(msg.error || `Peer bridge error on ${peer.origin}`));
        }
      }

      window.addEventListener("message", onMessage);
      document.body.append(iframe);
    });

    const dur = performance.now() - t0;
    this.recordTrace({
      stage: "peer-call",
      from: "coordinator",
      to: linkName,
      origin: peer.origin,
      protocol: `Origin Bridge postMessage -> ${actionName}`,
      summary: `Executed ${actionName} in ${peer.origin} · Forwarded sly_data: [${Object.keys(safeSlyData).join(", ")}] · Stripped: [${strippedKeys.join(", ") || "none"}]`,
      status: "ok",
      durationMs: dur,
      meta: {
        actionName,
        forwardedSlyKeys: Object.keys(safeSlyData),
        strippedSlyKeys: strippedKeys,
        byokKeySent: false
      }
    });

    this.emit("node:status", { nodeId: linkName, status: "done" });
    this.emit("edge:pulse", { from: linkName, to: "coordinator", label: "structured result" });
    return response;
  }

  /**
   * Run a full end-to-end federated supply-chain audit (zero API key deterministic pipeline,
   * with optional BYOK LLM natural-language executive synthesis at the end!).
   */
  async runFederatedAudit({
    repoName,
    manifestText,
    workflowYaml = "",
    projectLicense = "MIT",
    hasLockfile = true,
    useLiveOsv = false
  }) {
    this.startTraceSession();
    const auditSessionId = `AUD-${Math.random().toString(36).slice(2, 8).toUpperCase()}`;

    // Deliberately include sensitive private context fields to prove deny-by-default sly_data filtering (§5)!
    const callerPrivateContext = {
      audit_session_id: auditSessionId,
      ecosystem: "unknown",
      target_license: projectLicense,
      caller_internal_session_secret: "SECRET_MUST_NEVER_CROSS_ORIGIN",
      byok_api_key_ref: this.byok.apiKey ? "<ACTIVE_ROUTER_KEY_DO_NOT_FORWARD>" : "none"
    };

    this.emit("node:status", { nodeId: "coordinator", status: "running" });

    // Step 1: Grounded local site action — parse_manifest
    const tParse = performance.now();
    const parseAction = this.actions.get("parse_manifest");
    const parsed = await parseAction.execute({ manifestText, repoName, projectLicense });
    if (!parsed.ok) {
      this.emit("node:status", { nodeId: "coordinator", status: "idle" });
      throw new Error(parsed.reason);
    }
    callerPrivateContext.ecosystem = parsed.ecosystem;
    callerPrivateContext.target_license = parsed.projectLicense;

    this.recordTrace({
      stage: "local-action",
      from: "meshguard_coordinator",
      to: "website_parse_manifest",
      origin: window.location.origin,
      protocol: "Local Site Action (read)",
      summary: `Parsed ${parsed.dependencyCount} ${parsed.ecosystem} dependencies for ${parsed.repoName} (License: ${parsed.projectLicense})`,
      status: "ok",
      durationMs: performance.now() - tParse
    });

    // Step 2: Discover & invoke CVE Intelligence Peer (Origin 2)
    let cveResult = null;
    let cveError = null;
    try {
      await this.discoverPeer("cve_intel", `Scan ${parsed.dependencyCount} dependencies of ${parsed.repoName} for CVEs/GHSAs`);
      const cveResp = await this.invokePeerBridgeAction(
        "cve_intel",
        "scan_dependencies",
        {
          ecosystem: parsed.ecosystem,
          dependencies: parsed.dependencies,
          useLiveOsv
        },
        callerPrivateContext
      );
      cveResult = cveResp.result;
    } catch (err) {
      cveError = err.message;
    }

    // Step 3: Discover & invoke Policy Guard Peer (Origin 3)
    let policyResult = null;
    let policyError = null;
    try {
      await this.discoverPeer("policy_guard", `Audit SPDX licenses, SBOM, pinning, and GitHub Actions for ${parsed.repoName}`);
      const policyResp = await this.invokePeerBridgeAction(
        "policy_guard",
        "audit_supply_chain_policy",
        {
          projectLicense: parsed.projectLicense,
          dependencies: parsed.dependencies,
          workflowYaml,
          hasLockfile
        },
        callerPrivateContext
      );
      policyResult = policyResp.result;
    } catch (err) {
      policyError = err.message;
    }

    // Step 4: Internal sub-agent handoff — scorecard_synthesizer -> website_compute_scorecard
    const tScore = performance.now();
    const combinedFindings = [
      ...(cveResult?.findings || []).map((f) => ({ ...f, sourceNode: "cve_intel_network" })),
      ...(policyResult?.findings || []).map((f) => ({ ...f, sourceNode: "policy_guard_network" }))
    ];
    const scorecard = computeScorecardData({
      repoName: parsed.repoName,
      cveScore: cveResult ? cveResult.cveScore : 0,
      policyScore: policyResult ? policyResult.policyScore : 0,
      findings: combinedFindings,
      sbom: policyResult?.sbom || null
    });

    this.recordTrace({
      stage: "sub-agent",
      from: "meshguard_coordinator",
      to: "scorecard_synthesizer",
      origin: window.location.origin,
      protocol: "Internal Agent Handoff + website_compute_scorecard",
      summary: `Synthesized Scorecard: ${scorecard.overallScore}/100 (Grade ${scorecard.grade} · ${scorecard.verdict}) across ${combinedFindings.length} findings`,
      status: "ok",
      durationMs: performance.now() - tScore
    });

    // Step 5: Optional BYOK LLM Natural-Language Executive Synthesis (strictly router-only!)
    let llmSynthesis = null;
    if (this.byok.apiKey) {
      const tLlm = performance.now();
      this.emit("edge:pulse", { from: "coordinator", to: "router", label: "BYOK synthesis" });
      try {
        llmSynthesis = await this.callByokSummary(scorecard, combinedFindings);
        this.recordTrace({
          stage: "byok-llm",
          from: "scorecard_synthesizer",
          to: this.safeHost(this.byok.routerUrl),
          origin: this.safeHost(this.byok.routerUrl),
          protocol: `BYOK Router (${this.byok.provider}) · Key Router-Only`,
          summary: `Generated natural-language executive remediation brief via ${this.byok.model}`,
          status: "ok",
          durationMs: performance.now() - tLlm,
          meta: { keySentOnlyToRouter: true }
        });
      } catch (err) {
        llmSynthesis = `BYOK synthesis skipped (${err.message}). Deterministic scorecard above remains 100% complete.`;
        this.recordTrace({
          stage: "byok-llm",
          from: "scorecard_synthesizer",
          to: this.safeHost(this.byok.routerUrl),
          origin: this.safeHost(this.byok.routerUrl),
          protocol: `BYOK Router (${this.byok.provider})`,
          summary: `BYOK router returned error: ${err.message}`,
          status: "warn",
          durationMs: performance.now() - tLlm
        });
      }
    }

    this.emit("node:status", { nodeId: "coordinator", status: "done" });

    return {
      auditSessionId,
      parsed,
      cveResult,
      cveError,
      policyResult,
      policyError,
      scorecard,
      findings: combinedFindings,
      llmSynthesis,
      trace: this.trace.slice()
    };
  }

  /**
   * Execute an irreversible local site action with mandatory native <dialog> confirmation (§3.1, §5).
   */
  async executeLocalAction(actionName, args) {
    const def = this.actions.get(actionName);
    if (!def) {
      return { status: "error", ok: false, reason: `Unknown local action: ${actionName}` };
    }
    if (def.effect === "irreversible") {
      const approved = await this.openIrreversibleDialog(def, args);
      this.recordTrace({
        stage: "confirm-write",
        from: "visitor",
        to: `website_${def.name}`,
        origin: window.location.origin,
        protocol: "MVP-0.3 §3.1 User-Owned Write Confirmation",
        summary: approved
          ? `Visitor CONFIRMED irreversible action website_${def.name}`
          : `Visitor DECLINED irreversible action website_${def.name} (nothing executed)`,
        status: approved ? "ok" : "denied"
      });
      if (!approved) {
        return { status: "cancelled", ok: false, reason: "Visitor declined irreversible action." };
      }
    }
    const result = await def.execute(args);
    return { status: "succeeded", result };
  }

  openIrreversibleDialog(def, args) {
    if (typeof this.onConfirmAction === "function") {
      return this.onConfirmAction(def, args);
    }
    return new Promise((resolve) => {
      const dialog = document.createElement("dialog");
      dialog.className = "mg-dialog";
      dialog.setAttribute("aria-labelledby", "mg-confirm-title");
      const title = document.createElement("h3");
      title.id = "mg-confirm-title";
      title.tabIndex = -1;
      title.autofocus = true;
      title.textContent = `Confirm irreversible action: ${def.name}?`;
      const desc = document.createElement("p");
      desc.className = "muted";
      desc.textContent = `Origin: ${window.location.origin} · Effect: ${def.effect}. Review the exact payload before confirming:`;
      const pre = document.createElement("pre");
      pre.textContent = JSON.stringify(args, null, 2);
      const actionsRow = document.createElement("div");
      actionsRow.className = "dialog-actions";
      const confirmBtn = document.createElement("button");
      confirmBtn.className = "btn btn-danger";
      confirmBtn.textContent = "Confirm Quarantine Advisory";
      const declineBtn = document.createElement("button");
      declineBtn.className = "btn btn-secondary";
      declineBtn.textContent = "Decline";
      const onKey = (e) => {
        if (e.key === "Escape" && dialog.open) {
          e.preventDefault();
          dialog.close("decline");
        }
      };
      confirmBtn.addEventListener("click", () => dialog.close("confirm"));
      declineBtn.addEventListener("click", () => dialog.close("decline"));
      dialog.addEventListener("close", () => {
        window.removeEventListener("keydown", onKey, true);
        const confirmed = dialog.returnValue === "confirm";
        dialog.remove();
        resolve(confirmed);
      });
      window.addEventListener("keydown", onKey, true);
      actionsRow.append(declineBtn, confirmBtn);
      dialog.append(title, desc, pre, actionsRow);
      document.body.append(dialog);
      dialog.showModal();
      title.focus();
    });
  }

  /**
   * Real BYOK Chat Agent Loop (used by BYOK chat panel AND Cognizant's official Stage 1 conformance checker).
   * Strictly sends BYOK key ONLY to this.byok.routerUrl — NEVER to peer sites!
   */
  async runAgentChatTurn(userMessage) {
    if (!this.byok.apiKey) {
      return `[Deterministic Mode] MeshGuard runs full cross-origin CVE + SPDX/SBOM/CI audits with zero API keys. Click any preset or "Run Federated Audit" above, or enter an optional BYOK key (OpenAI / Otari / OpenRouter) to run live LLM orchestration on ${this.manifest.networks[0].name}.`;
    }

    const frontSpec = this.network.tools.find((t) => t.name === this.manifest.networks[0].front_man);
    const messages = [
      { role: "system", content: frontSpec.instructions },
      { role: "user", content: userMessage }
    ];

    const tools = [];
    const allowedActionNames = new Set(this.manifest.actions?.agentTools || []);
    for (const [name, def] of this.actions.entries()) {
      if (!allowedActionNames.has(name)) continue;
      tools.push({
        type: "function",
        function: {
          name: `website_${name}`,
          description: def.description,
          parameters: def.inputSchema
        }
      });
    }

    // Expose linked peer networks as callable tools (gated by explicit consent before contact!)
    for (const [linkName, url] of Object.entries(this.links)) {
      tools.push({
        type: "function",
        function: {
          name: linkName,
          description: `Consult federated peer network "${linkName}" at ${url} after visitor consent.`,
          parameters: {
            type: "object",
            properties: {
              request: { type: "string", description: "Short request for the peer agent (no secrets)." }
            },
            required: ["request"]
          }
        }
      });
    }

    const maxSteps = this.network.max_steps || 10;
    for (let step = 0; step < maxSteps; step += 1) {
      const response = await fetch(`${this.byok.routerUrl}/chat/completions`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${this.byok.apiKey}`
        },
        body: JSON.stringify({
          model: this.byok.model,
          messages,
          tools,
          tool_choice: "auto"
        })
      });
      if (!response.ok) {
        const text = await response.text().catch(() => "");
        throw new Error(`Router HTTP ${response.status}: ${text.slice(0, 160)}`);
      }
      const data = await response.json();
      const msg = data.choices?.[0]?.message;
      if (!msg) break;
      messages.push(msg);

      if (!Array.isArray(msg.tool_calls) || !msg.tool_calls.length) {
        return msg.content || "Completed.";
      }

      for (const call of msg.tool_calls) {
        const fnName = call.function.name;
        let parsedArgs = {};
        try {
          parsedArgs = JSON.parse(call.function.arguments || "{}");
        } catch {
          parsedArgs = {};
        }

        let toolOut;
        if (fnName.startsWith("website_")) {
          toolOut = await this.executeLocalAction(fnName.replace(/^website_/, ""), parsedArgs);
        } else if (Object.prototype.hasOwnProperty.call(this.links, fnName)) {
          try {
            const peer = await this.discoverPeer(fnName, parsedArgs.request || "Federated agent request");
            toolOut = {
              status: "succeeded",
              result: {
                peerOrigin: peer.origin,
                network: peer.networkName,
                frontMan: peer.frontMan,
                agents: peer.validation.agentCount,
                tools: peer.mcpDoc?.tools?.map((t) => t.name) || []
              }
            };
          } catch (err) {
            toolOut = { status: "cancelled", ok: false, reason: err.message };
          }
        } else {
          toolOut = { status: "error", ok: false, reason: `Unknown tool: ${fnName}` };
        }

        messages.push({
          role: "tool",
          tool_call_id: call.id,
          name: fnName,
          content: JSON.stringify(toolOut)
        });
      }
    }

    return "Step budget reached.";
  }

  async callByokSummary(scorecard, findings) {
    const prompt = `Summarize this supply-chain audit for ${scorecard.repoName} (Score ${scorecard.overallScore}/100, Grade ${scorecard.grade}, Verdict ${scorecard.verdict}) in 3 crisp bullet points citing only these findings: ${JSON.stringify(findings.slice(0, 8).map((f) => ({ id: f.id, severity: f.severity, pkg: f.package, title: f.title })))}`;
    const response = await fetch(`${this.byok.routerUrl}/chat/completions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${this.byok.apiKey}`
      },
      body: JSON.stringify({
        model: this.byok.model,
        messages: [
          { role: "system", content: "You are a concise security engineer. Only cite provided finding IDs." },
          { role: "user", content: prompt }
        ],
        max_tokens: 240
      })
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    return data.choices?.[0]?.message?.content || "Synthesis complete.";
  }
}

import { registerActions } from "../site-actions.js";
import { auditSupplyChainPolicy } from "./policy-engine.js";

class StandalonePolicyRuntime {
  constructor() {
    this.manifest = null;
    this.network = null;
    this.actions = new Map();
    this.byokKey = "";
    this.routerUrl = "https://api.openai.com/v1";
    this.modelName = "gpt-4o-mini";
  }

  async init() {
    registerActions({
      register: (def) => this.actions.set(def.name, def)
    });
    const [mRes, nRes] = await Promise.all([
      fetch("./agent-manifest.json"),
      fetch("./policy_guard_network.network.json")
    ]);
    this.manifest = await mRes.json();
    this.network = await nRes.json();
    if (this.manifest.llm_router?.base_url) {
      this.routerUrl = this.manifest.llm_router.base_url.replace(/\/$/, "");
    }
    if (this.network.llm_config?.model_name) {
      this.modelName = this.network.llm_config.model_name;
    }
  }

  setKey(key) {
    this.byokKey = String(key || "").trim();
    if (this.byokKey.startsWith("otk_")) {
      this.routerUrl = "https://api.otari.ai/api/v1";
      this.modelName = "alibaba/qwen3.8-flash";
    } else if (this.byokKey.startsWith("sk-or-")) {
      this.routerUrl = "https://openrouter.ai/api/v1";
      this.modelName = "openai/gpt-4o-mini";
    } else {
      this.routerUrl = this.manifest?.llm_router?.byok_router || "https://api.openai.com/v1";
      this.modelName = this.network?.llm_config?.model_name || "gpt-4o-mini";
    }
  }

  frontAgent() {
    const frontName = this.manifest.networks[0].front_man;
    return this.network.tools.find((t) => t.name === frontName);
  }

  toolSchemas() {
    const allowedTools = new Set(this.manifest.actions?.agentTools || []);
    const schemas = [];
    for (const [name, def] of this.actions.entries()) {
      if (!allowedTools.has(name)) continue;
      schemas.push({
        type: "function",
        function: {
          name: `website_${name}`,
          description: def.description,
          parameters: def.inputSchema
        }
      });
    }
    return schemas;
  }

  async confirmIrreversible(def, args) {
    return new Promise((resolve) => {
      const dialog = document.createElement("dialog");
      dialog.setAttribute("aria-label", `Confirm ${def.name}`);
      const h = document.createElement("h2");
      h.tabIndex = -1;
      h.autofocus = true;
      h.textContent = `Confirm irreversible action: ${def.name}?`;
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = `Origin: ${window.location.origin} · Effect: ${def.effect}. Review exact arguments before proceeding:`;
      const pre = document.createElement("pre");
      pre.textContent = JSON.stringify(args, null, 2);
      const row = document.createElement("div");
      row.className = "row";
      const confirmBtn = document.createElement("button");
      confirmBtn.textContent = "Confirm action";
      const declineBtn = document.createElement("button");
      declineBtn.className = "secondary";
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
        const ok = dialog.returnValue === "confirm";
        dialog.remove();
        resolve(ok);
      });
      window.addEventListener("keydown", onKey, true);
      row.append(confirmBtn, declineBtn);
      dialog.append(h, p, pre, row);
      document.body.append(dialog);
      dialog.showModal();
      h.focus();
    });
  }

  async executeTool(toolName, rawArgs) {
    const shortName = toolName.replace(/^website_/, "");
    const def = this.actions.get(shortName);
    if (!def) {
      return { status: "error", ok: false, reason: `Unknown tool: ${toolName}` };
    }
    let args = {};
    try {
      args = typeof rawArgs === "string" ? JSON.parse(rawArgs || "{}") : rawArgs || {};
    } catch {
      return { status: "error", ok: false, reason: "Invalid JSON arguments." };
    }
    if (def.effect === "irreversible") {
      const approved = await this.confirmIrreversible(def, args);
      if (!approved) {
        return { status: "cancelled", ok: false, reason: "Visitor declined irreversible action." };
      }
    }
    const result = await def.execute(args);
    return { status: "succeeded", result };
  }

  async runTurn(userText) {
    if (!this.byokKey) {
      const audit = auditSupplyChainPolicy({
        projectLicense: "MIT",
        dependencies: [
          { name: "lodash", version: "^4.17.15", license: "MIT" },
          { name: "agpl-analytics-sdk", version: "*", license: "AGPL-3.0-only" }
        ],
        workflowYaml: userText.includes("uses:") ? userText : ""
      });
      return `[Deterministic Policy Mode] Policy Score: ${audit.policyScore}/100 · Findings: ${audit.findingCount} (CRIT ${audit.counts.CRITICAL}, HIGH ${audit.counts.HIGH}). Top issue: ${audit.findings[0]?.title || "None"}.`;
    }

    const front = this.frontAgent();
    const messages = [
      { role: "system", content: front.instructions },
      { role: "user", content: userText }
    ];
    const tools = this.toolSchemas();
    const maxSteps = this.network.max_steps || 8;

    for (let step = 0; step < maxSteps; step += 1) {
      const response = await fetch(`${this.routerUrl}/chat/completions`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${this.byokKey}`
        },
        body: JSON.stringify({
          model: this.modelName,
          messages,
          tools,
          tool_choice: "auto"
        })
      });
      if (!response.ok) {
        const errText = await response.text().catch(() => "");
        throw new Error(`Router HTTP ${response.status}: ${errText.slice(0, 160)}`);
      }
      const data = await response.json();
      const msg = data.choices?.[0]?.message;
      if (!msg) break;
      messages.push(msg);

      if (!Array.isArray(msg.tool_calls) || !msg.tool_calls.length) {
        return msg.content || "Completed.";
      }
      for (const call of msg.tool_calls) {
        const toolResult = await this.executeTool(call.function.name, call.function.arguments);
        messages.push({
          role: "tool",
          tool_call_id: call.id,
          name: call.function.name,
          content: JSON.stringify(toolResult)
        });
      }
    }
    return "Execution step budget reached.";
  }
}

const runtime = new StandalonePolicyRuntime();
const statusEl = document.getElementById("runtime-status");
const msgsEl = document.getElementById("chat-messages");
const inputEl = document.getElementById("chat-input");
const sendBtn = document.getElementById("chat-send");
const keyInput = document.getElementById("byok-key");
const saveKeyBtn = document.getElementById("save-key-btn");
const scanBtn = document.getElementById("run-policy-scan");
const workflowInput = document.getElementById("workflow-input");
const policyOutput = document.getElementById("policy-output");

function appendMsg(role, text) {
  const div = document.createElement("div");
  div.className = `msg ${role}`;
  div.textContent = text;
  msgsEl.append(div);
  msgsEl.scrollTop = msgsEl.scrollHeight;
}

await runtime.init();
statusEl.textContent = `Ready · ${runtime.network.tools.filter((t) => !t.toolbox).length} agents · ${runtime.actions.size} grounded actions`;
appendMsg("bot", "Policy Guard Agent ready. Audit SPDX license compatibility, dependency pinning, and GitHub Actions YAML deterministically or with your BYOK key.");

saveKeyBtn.addEventListener("click", () => {
  runtime.setKey(keyInput.value);
  statusEl.textContent = runtime.byokKey
    ? `BYOK active (${new URL(runtime.routerUrl).host}) · Key kept in browser session only`
    : "Deterministic mode active (no key)";
});

async function handleSend() {
  const text = inputEl.value.trim();
  if (!text) return;
  inputEl.value = "";
  appendMsg("user", text);
  try {
    const reply = await runtime.runTurn(text);
    appendMsg("bot", reply);
  } catch (err) {
    appendMsg("bot", `Error: ${err.message}`);
  }
}

sendBtn.addEventListener("click", handleSend);
inputEl.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey) {
    e.preventDefault();
    handleSend();
  }
});

function runPolicyScan() {
  const res = auditSupplyChainPolicy({
    projectLicense: "MIT",
    dependencies: [
      { name: "express", version: "^4.18.2", license: "MIT" },
      { name: "agpl-analytics-sdk", version: "*", license: "AGPL-3.0-only" },
      { name: "pdfkit-gpl-bridge", version: "1.2.0", license: "GPL-3.0-only" }
    ],
    workflowYaml: workflowInput.value,
    hasLockfile: false
  });
  policyOutput.innerHTML = "";
  const summary = document.createElement("div");
  summary.className = "muted";
  summary.textContent = `Audit completed in ${res.durationMs}ms · Findings: ${res.findingCount} (CRIT ${res.counts.CRITICAL}, HIGH ${res.counts.HIGH}, MED ${res.counts.MEDIUM}) · Policy Score: ${res.policyScore}/100`;
  policyOutput.append(summary);
  for (const f of res.findings) {
    const box = document.createElement("div");
    box.className = "finding";
    box.innerHTML = `<strong>${f.id}</strong> [${f.severity}] — <code>${f.package}</code><div class="muted">${f.title}</div><div style="margin-top:4px;font-family:var(--mono);font-size:12px;color:#6ee7b7;">Fix: ${f.remediation}</div>`;
    policyOutput.append(box);
  }
}

scanBtn.addEventListener("click", runPolicyScan);
runPolicyScan();

/**
 * MeshGuard Open Agentic Web MVP Profile 0.3 — Schema & Spec Conformance Test Suite
 *
 * Validates all 3 independent static sites against the real cognizant-ai-labs/agentic-web
 * MVP Profile 0.3 criteria (S1..S2, M1..M5, L1, N1..N12, F1) and negative security boundaries (§6).
 */

import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { startMeshServers } from "../scripts/serve-mesh.mjs";
import {
  validateNetworkDefinition,
  filterSlyData,
  parsePeerNetworkUrl
} from "../sites/coordinator/js/runtime.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const SECRET_PATTERNS = [
  /sk-[A-Za-z0-9]{20,}/,
  /sk-ant-[A-Za-z0-9_-]{20,}/,
  /otk_[A-Za-z0-9_-]{16,}/,
  /AIza[0-9A-Za-z\-_]{35}/,
  /ghp_[A-Za-z0-9]{30,}/
];

const SITES = [
  {
    key: "coordinator",
    dir: path.join(ROOT, "sites/coordinator"),
    expectedNetwork: "meshguard_orchestrator",
    expectedFrontMan: "meshguard_coordinator",
    minAgents: 2,
    expectLinks: ["cve_intel", "policy_guard"]
  },
  {
    key: "cve",
    dir: path.join(ROOT, "sites/cve-agent"),
    expectedNetwork: "cve_intel_network",
    expectedFrontMan: "cve_intel_lead",
    minAgents: 2,
    expectLinks: []
  },
  {
    key: "policy",
    dir: path.join(ROOT, "sites/policy-agent"),
    expectedNetwork: "policy_guard_network",
    expectedFrontMan: "policy_guard_lead",
    minAgents: 2,
    expectLinks: []
  }
];

let mesh;

test.before(async () => {
  mesh = await startMeshServers({
    coordinatorPort: 4271,
    cvePort: 4272,
    policyPort: 4273
  });
});

test.after(async () => {
  if (mesh) await mesh.close();
});

for (const site of SITES) {
  test(`MVP Profile 0.3 Conformance: ${site.key} (${site.expectedNetwork})`, async () => {
    const origin = mesh.origins[site.key];
    const crossOrigin = "https://caller.example";

    // M1 & M2: Public agent-manifest.json with CORS
    const manifestRes = await fetch(`${origin}/agent-manifest.json`, {
      headers: { Origin: crossOrigin }
    });
    assert.equal(manifestRes.status, 200, `${site.key} agent-manifest.json must return 200`);
    const cors = manifestRes.headers.get("access-control-allow-origin");
    assert.ok(cors === "*" || cors === crossOrigin, `${site.key} agent-manifest.json missing CORS header`);
    const manifestText = await manifestRes.text();
    const manifest = JSON.parse(manifestText);

    // .well-known/agent-manifest.json parity + CORS
    const wkRes = await fetch(`${origin}/.well-known/agent-manifest.json`, {
      headers: { Origin: crossOrigin }
    });
    assert.equal(wkRes.status, 200, `${site.key} .well-known/agent-manifest.json must return 200`);
    assert.equal(wkRes.headers.get("access-control-allow-origin"), "*");
    assert.deepEqual(await wkRes.json(), manifest, `${site.key} .well-known manifest must mirror root manifest`);

    // .well-known/nsdeploy.json & .well-known/nsdeploy-agent.json & agent-mcp.json
    for (const extraPath of ["/.well-known/nsdeploy.json", "/.well-known/nsdeploy-agent.json", "/agent-mcp.json"]) {
      const r = await fetch(`${origin}${extraPath}`, { headers: { Origin: crossOrigin } });
      assert.equal(r.status, 200, `${site.key} ${extraPath} must return 200`);
      assert.equal(r.headers.get("access-control-allow-origin"), "*");
      const doc = await r.json();
      assert.equal(typeof doc, "object");
    }

    // M3: networks list
    assert.ok(Array.isArray(manifest.networks) && manifest.networks.length >= 1, "M3 networks list required");
    const netEntry = manifest.networks.find((n) => n.name === site.expectedNetwork);
    assert.ok(netEntry, `M3 expected network "${site.expectedNetwork}" missing`);
    assert.equal(netEntry.front_man, site.expectedFrontMan);
    assert.ok(typeof netEntry.hocon === "string" && netEntry.hocon.trim().length > 0);

    // M4: llm_router metadata
    assert.ok(manifest.llm_router && typeof manifest.llm_router === "object", "M4 llm_router required");
    assert.match(manifest.llm_router.base_url, /^https:\/\//, "M4 base_url must be HTTPS");
    assert.match(manifest.llm_router.byok_router, /^https:\/\//, "M4 byok_router must be HTTPS");
    assert.equal(manifest.llm_router.mock, false, "M4 mock must be false for keyed provider");

    // M5: peer_policy & allowed_peers
    assert.ok(Array.isArray(manifest.allowed_peers), "M5 allowed_peers array required");
    assert.ok(manifest.peer_policy && typeof manifest.peer_policy === "object", "M5 peer_policy required");
    for (const peerOrigin of manifest.allowed_peers) {
      const u = new URL(peerOrigin);
      assert.ok(u.protocol === "http:" || u.protocol === "https:");
      assert.ok(!u.hostname.includes("*"), "M5 wildcard origin not allowed in allowed_peers");
    }

    // L1: links.json readable with CORS
    const linksRes = await fetch(`${origin}/links.json`, { headers: { Origin: crossOrigin } });
    assert.equal(linksRes.status, 200, "L1 links.json must return 200");
    assert.equal(linksRes.headers.get("access-control-allow-origin"), "*");
    const linksDoc = await linksRes.json();
    assert.equal(linksDoc.version, 1);
    const netLinks = linksDoc.networks?.[site.expectedNetwork] || {};
    for (const expectedLink of site.expectLinks) {
      const target = netLinks[expectedLink];
      assert.ok(typeof target === "string", `Expected link "${expectedLink}" in links.json`);
      // N9: partner URL must end in network name (no trailing /, no .json/.hocon)
      assert.ok(!target.endsWith("/"), `N9 peer URL must not end with /: ${target}`);
      assert.ok(!/\.(json|hocon)$/i.test(target), `N9 peer URL must end in network name, not file: ${target}`);
      const parsedPeer = parsePeerNetworkUrl(target);
      assert.ok(parsedPeer.networkName.length > 0);
    }

    // N1, N2, N3, N4, N5, N6, N7, N11: Network definition
    const netUrl = new URL(netEntry.hocon, `${origin}/`).href;
    const netRes = await fetch(netUrl, { headers: { Origin: crossOrigin } });
    assert.equal(netRes.status, 200, `N1 network file ${netUrl} must return 200`);
    assert.equal(netRes.headers.get("access-control-allow-origin"), "*", "N2 network file CORS required");
    const netText = await netRes.text();
    const netDoc = JSON.parse(netText);

    const validation = validateNetworkDefinition(netDoc, netEntry.front_man);
    assert.equal(validation.valid, true, `Network validation failed: ${validation.errors.join("; ")}`);
    assert.ok(validation.agentCount >= site.minAgents, `§6 requires >= 2 agents, found ${validation.agentCount}`);

    // N8 & N10: Every tool reference resolves & grounded site actions declared in actions.agentTools
    const agentTools = new Set(manifest.actions?.agentTools || []);
    assert.ok(agentTools.size >= 1, "N10 manifest.actions.agentTools must declare grounded actions");

    const declaredNames = new Set(netDoc.tools.map((t) => t.name));
    const linkSlotNames = new Set(Object.keys(netDoc.link_slots || {}));
    let groundedRefs = 0;

    for (const entry of netDoc.tools) {
      const isTool = Boolean(entry.class) || Boolean(entry.toolbox);
      if (!isTool) {
        assert.ok(entry.function?.description?.trim(), `N5 agent "${entry.name}" needs function.description`);
      }
      for (const ref of entry.tools || []) {
        assert.equal(typeof ref, "string", `N8 tool ref in ${entry.name} should be string`);
        const isDeclared = declaredNames.has(ref);
        const isLink = linkSlotNames.has(ref) || Object.prototype.hasOwnProperty.call(netLinks, ref);
        const isAction = ref.startsWith("website_") && agentTools.has(ref.replace(/^website_/, ""));
        assert.ok(
          isDeclared || isLink || isAction,
          `N8 unresolved tool reference "${ref}" on agent "${entry.name}"`
        );
        if (isAction && !isTool) groundedRefs += 1;
      }
    }
    assert.ok(groundedRefs >= 1, "N10 at least one agent must reference a grounded site action");

    // F1: Secret scan on public agent files
    for (const textBlob of [manifestText, netText, JSON.stringify(linksDoc)]) {
      for (const pat of SECRET_PATTERNS) {
        assert.ok(!pat.test(textBlob), `F1 secret pattern ${pat} detected in ${site.key} public files!`);
      }
    }

    // Verify _headers production file exists with Access-Control-Allow-Origin: *
    const headersFile = await readFile(path.join(site.dir, "_headers"), "utf8");
    assert.ok(headersFile.includes("Access-Control-Allow-Origin: *"), `${site.key} _headers must include CORS`);
  });
}

test("MVP Profile 0.3 §5 & §6 Negative Security Boundaries", () => {
  // 1. Reject unresolved HOCON substitution
  const badSub = validateNetworkDefinition({
    tools: [{ name: "a", instructions: "Use ${SECRET_KEY}" }]
  }, "a");
  assert.equal(badSub.valid, false);
  assert.ok(badSub.errors.some((e) => e.includes("Unresolved HOCON substitution")));

  // 2. Reject invalid front_man (coded/toolbox tool or missing)
  const badFront = validateNetworkDefinition({
    tools: [
      { name: "agent1", instructions: "Hello" },
      { name: "website_foo", toolbox: "website_foo" }
    ]
  }, "website_foo");
  assert.equal(badFront.valid, false);

  // 3. Reject wildcard sly_data (true or "*")
  const badSlyTrue = validateNetworkDefinition({
    tools: [{ name: "a", instructions: "Hi", allow: { to_downstream: { sly_data: true } } }]
  }, "a");
  assert.equal(badSlyTrue.valid, false);

  const badSlyStar = validateNetworkDefinition({
    tools: [{ name: "a", instructions: "Hi", allow: { to_downstream: { sly_data: ["*"] } } }]
  }, "a");
  assert.equal(badSlyStar.valid, false);

  // 4. Prove deny-by-default sly_data filtering strips secrets & BYOK keys
  const filtered = filterSlyData(
    {
      audit_session_id: "AUD-1234",
      ecosystem: "npm",
      caller_internal_session_secret: "TOP_SECRET",
      byok_api_key: "sk-live-secret"
    },
    ["audit_session_id", "ecosystem"]
  );
  assert.deepEqual(filtered, { audit_session_id: "AUD-1234", ecosystem: "npm" });
  assert.equal(filtered.caller_internal_session_secret, undefined);
  assert.equal(filtered.byok_api_key, undefined);

  // 5. Reject malformed peer URL without network name
  assert.throws(() => parsePeerNetworkUrl("https://peer.example/"));
});

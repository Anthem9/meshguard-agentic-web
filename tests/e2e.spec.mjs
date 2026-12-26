/**
 * MeshGuard Real Cross-Origin Playwright E2E Test Suite + Screenshot Capture
 *
 * Spins up all 3 independent static sites on 3 distinct local HTTP origins (4171, 4172, 4173)
 * and verifies with real Chromium:
 *   1. Zero console errors and zero uncaught page errors across all 3 sites;
 *   2. Fail-closed consent gate: ZERO peer requests sent before visitor clicks Approve;
 *   3. True cross-origin discovery (CORS GET agent-manifest.json, .well-known, agent-mcp.json, *.network.json);
 *   4. End-to-end execution of Preset 1 (High-Risk Node/Express) & Preset 3 (Clean Grade A+);
 *   5. Irreversible action native <dialog> confirmation (Decline vs Confirm);
 *   6. BYOK key isolation (§4 & §6): fake BYOK key NEVER sent to peer origins 4172/4173;
 *   7. Exportable JSON & Markdown scorecards;
 *   8. Captures 3 crisp high-resolution screenshots into docs/screenshots/.
 */

import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { mkdir, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

import { startMeshServers } from "../scripts/serve-mesh.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const SHOTS_DIR = path.join(ROOT, "docs/screenshots");

function findChromeExecutable() {
  const candidates = [
    process.env.CHROME,
    "/Users/anitya/Library/Caches/ms-playwright/chromium-1217/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
    "/Users/anitya/Library/Caches/ms-playwright/chromium-1208/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium"
  ].filter(Boolean);
  for (const p of candidates) {
    if (existsSync(p)) return p;
  }
  throw new Error("Could not find local Chrome or Chromium executable.");
}

async function main() {
  await mkdir(SHOTS_DIR, { recursive: true });
  const executablePath = findChromeExecutable();
  console.log(`[E2E] Using Chromium: ${executablePath}`);

  const mesh = await startMeshServers({
    coordinatorPort: 4171,
    cvePort: 4172,
    policyPort: 4173
  });

  const browser = await chromium.launch({
    executablePath,
    headless: true
  });

  const consoleErrors = [];
  const pageErrors = [];
  const peerRequests = [];

  try {
    const context = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      deviceScaleFactor: 2,
      acceptDownloads: true
    });
    const page = await context.newPage();

    page.on("console", (msg) => {
      if (msg.type() === "error") consoleErrors.push(`[coordinator] ${msg.text()}`);
    });
    page.on("pageerror", (err) => {
      pageErrors.push(`[coordinator] ${err.message}`);
    });
    page.on("request", (req) => {
      const url = req.url();
      if (url.startsWith(mesh.origins.cve) || url.startsWith(mesh.origins.policy)) {
        peerRequests.push({
          url,
          method: req.method(),
          headers: req.headers(),
          postData: req.postData() || ""
        });
      }
    });

    // 1. Load Coordinator on Origin 1
    await page.goto(`${mesh.origins.coordinator}/`, { waitUntil: "networkidle" });
    await page.waitForSelector("#run-audit-btn");
    assert.equal(peerRequests.length, 0, "Fail-closed check: zero peer requests may fire before consent!");
    console.log("[E2E] 1/7 Coordinator loaded cleanly; zero unconsented peer requests.");

    // 2. Click "Run Federated Audit" -> verify Consent Dialog opens BEFORE contacting 4172
    await page.click("#run-audit-btn");
    await page.waitForSelector("#consent-dialog[open]");
    const firstOriginText = await page.textContent("#consent-origin");
    assert.equal(firstOriginText.trim(), mesh.origins.cve, "First consent prompt must name CVE peer origin");
    assert.equal(peerRequests.length, 0, "Zero requests to 4172 allowed while consent dialog is still open!");

    // Capture Screenshot 3: Explicit Cross-Origin Consent Gate Dialog
    await page.screenshot({
      path: path.join(SHOTS_DIR, "03-consent-security.png"),
      fullPage: false
    });
    console.log("[E2E] 2/7 Consent dialog verified (0 packets sent before approval); saved 03-consent-security.png.");

    // Approve CVE origin for session
    await page.click("#consent-allow-session");

    // Second Consent Dialog must open for Policy Guard peer (4173)
    await page.waitForSelector("#consent-dialog[open]");
    const secondOriginText = await page.textContent("#consent-origin");
    assert.equal(secondOriginText.trim(), mesh.origins.policy, "Second consent prompt must name Policy peer origin");
    const policyReqsBeforeConsent = peerRequests.filter((r) => r.url.startsWith(mesh.origins.policy));
    assert.equal(policyReqsBeforeConsent.length, 0, "Zero requests to 4173 allowed before consent!");

    // Approve Policy origin for session
    await page.click("#consent-allow-session");

    // 3. Wait for full federated audit completion
    await page.waitForSelector('[data-testid="scorecard-grade"]');
    const grade = (await page.textContent('[data-testid="scorecard-grade"]')).trim();
    const overall = (await page.textContent('[data-testid="scorecard-overall"]')).trim();
    assert.equal(grade, "F", `Expected Preset 1 legacy Node API to score Grade F, got ${grade}`);

    // Verify real cross-origin fetches happened for both peers
    const cveManifestFetch = peerRequests.some((r) => r.url === `${mesh.origins.cve}/agent-manifest.json`);
    const cveNetworkFetch = peerRequests.some((r) => r.url === `${mesh.origins.cve}/cve_intel_network.network.json`);
    const policyManifestFetch = peerRequests.some((r) => r.url === `${mesh.origins.policy}/agent-manifest.json`);
    const policyNetworkFetch = peerRequests.some((r) => r.url === `${mesh.origins.policy}/policy_guard_network.network.json`);
    assert.ok(cveManifestFetch && cveNetworkFetch, "Must fetch CVE peer manifest + network across origins");
    assert.ok(policyManifestFetch && policyNetworkFetch, "Must fetch Policy peer manifest + network across origins");

    const report = await page.evaluate(() => window.__meshguard.getLatestReport());
    assert.ok(report.findings.length >= 8, `Expected >= 8 combined findings, got ${report.findings.length}`);
    assert.ok(report.findings.some((f) => f.id === "CVE-2021-44906"), "Must detect minimist CRITICAL CVE-2021-44906");
    assert.ok(report.findings.some((f) => f.id === "LIC-AGPL30only"), "Must detect AGPL-3.0-only license conflict");
    assert.ok(report.findings.some((f) => f.id === "GHA-PWN-REQUEST"), "Must detect pull_request_target pwn request");
    assert.ok(report.trace.length >= 8, `Expected >= 8 trace waterfall steps, got ${report.trace.length}`);
    console.log(`[E2E] 3/7 Cross-origin audit verified: ${overall} (Grade ${grade}), ${report.findings.length} findings, ${report.trace.length} trace steps.`);

    // Capture Screenshot 1: Top-of-page Federated Graph + Handshake Cards + Artifact Inspector
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.waitForTimeout(250);
    await page.screenshot({
      path: path.join(SHOTS_DIR, "01-dashboard-topology.png"),
      fullPage: false
    });

    // Capture Screenshot 2: Scorecard, Critical Findings & Live Cross-Origin Message-Trace Waterfall
    await page.click('.filter-chip[data-sev="CRITICAL"]');
    await page.locator("#scorecard-section").scrollIntoViewIfNeeded();
    await page.waitForTimeout(250);
    await page.setViewportSize({ width: 1440, height: 1180 });
    await page.locator("#scorecard-section").scrollIntoViewIfNeeded();
    await page.waitForTimeout(200);
    await page.screenshot({
      path: path.join(SHOTS_DIR, "02-audit-waterfall.png"),
      fullPage: false
    });
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.click('.filter-chip[data-sev="ALL"]');
    console.log("[E2E] 4/7 Captured 01-dashboard-topology.png and 02-audit-waterfall.png.");

    // 4. Test Irreversible Action Confirmation Dialog (Decline then Confirm)
    await page.click("#quarantine-btn");
    await page.waitForSelector("dialog.mg-dialog[open]");
    await page.click('dialog.mg-dialog[open] button:has-text("Decline")');
    await page.waitForSelector("#quarantine-receipt:not([hidden])");
    await page.waitForFunction(() =>
      document.querySelector("#quarantine-receipt")?.textContent?.includes("cancelled")
    );
    const cancelledText = await page.textContent("#quarantine-receipt");
    assert.ok(cancelledText.includes("cancelled"), "Declining irreversible dialog must cancel action");

    await page.click("#quarantine-btn");
    await page.waitForSelector("dialog.mg-dialog[open]");
    await page.click('dialog.mg-dialog[open] button:has-text("Confirm Quarantine Advisory")');
    await page.waitForFunction(() =>
      document.querySelector("#quarantine-receipt")?.textContent?.includes("MGQ-")
    );
    const confirmedText = await page.textContent("#quarantine-receipt");
    assert.ok(confirmedText.includes("MGQ-"), "Confirming irreversible dialog must emit MGQ receipt");
    console.log("[E2E] 5/7 Irreversible action confirmation dialog (Decline + Confirm) verified.");

    // 5. Test Export JSON & Markdown downloads
    const [jsonDownload] = await Promise.all([
      page.waitForEvent("download"),
      page.click("#export-json-btn")
    ]);
    const jsonPath = await jsonDownload.path();
    const exportedJson = JSON.parse(await readFile(jsonPath, "utf8"));
    assert.equal(exportedJson.scorecard.grade, "F");

    const [mdDownload] = await Promise.all([
      page.waitForEvent("download"),
      page.click("#export-md-btn")
    ]);
    const mdPath = await mdDownload.path();
    const exportedMd = await readFile(mdPath, "utf8");
    assert.ok(exportedMd.includes("MeshGuard Federated Security & License Scorecard"));
    assert.ok(exportedMd.includes("CVE-2021-44906"));
    console.log("[E2E] 6/7 JSON & Markdown scorecard exports verified.");

    // 6. Test Preset 3 (Clean Hardened Edge Verifier -> Grade A+ 100/100) + BYOK Key Isolation (§4 & §6)
    const fakeByokKey = "sk-test-meshguard-isolation-99999999";
    await page.fill("#byok-key-input", fakeByokKey);
    await page.click("#byok-save-btn");

    // Mock the external OpenAI router call so test runs 100% offline while verifying key goes ONLY to router
    let routerSawKey = false;
    await page.route("https://api.openai.com/**", async (route) => {
      const auth = route.request().headers()["authorization"] || "";
      if (auth === `Bearer ${fakeByokKey}`) routerSawKey = true;
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          choices: [{ message: { role: "assistant", content: "• Zero blocking vulnerabilities detected.\n• All dependencies pinned cleanly.\n• CI workflow uses immutable SHAs." } }]
        })
      });
    });

    await page.click('[data-preset-id="hardened-edge-ts"]');
    await page.click("#run-audit-btn");
    await page.waitForFunction(() => document.querySelector('[data-testid="scorecard-grade"]')?.textContent?.trim() === "A+");
    const cleanOverall = (await page.textContent('[data-testid="scorecard-overall"]')).trim();
    assert.equal(cleanOverall, "100/100", "Hardened preset must score 100/100");
    assert.equal(routerSawKey, true, "BYOK key must be sent to configured LLM router");

    // CRITICAL §4 & §6 assertion: fake BYOK key MUST NEVER appear in ANY request to 4172 or 4173!
    for (const req of peerRequests) {
      const serialized = JSON.stringify(req);
      assert.ok(!serialized.includes(fakeByokKey), `SECURITY VIOLATION: BYOK key leaked to peer ${req.url}!`);
    }
    console.log("[E2E] 7/7 Hardened preset (100/100 Grade A+) + BYOK Router-Only Key Isolation verified.");

    // 7. Verify both standalone peer sites also render with zero console/page errors
    for (const peerName of ["cve", "policy"]) {
      const pPage = await context.newPage();
      pPage.on("console", (msg) => {
        if (msg.type() === "error") consoleErrors.push(`[${peerName}] ${msg.text()}`);
      });
      pPage.on("pageerror", (err) => {
        pageErrors.push(`[${peerName}] ${err.message}`);
      });
      await pPage.goto(`${mesh.origins[peerName]}/`, { waitUntil: "networkidle" });
      await pPage.waitForSelector('[data-agent-check="input"]');
      await pPage.close();
    }

    assert.equal(consoleErrors.length, 0, `Console errors detected:\n${consoleErrors.join("\n")}`);
    assert.equal(pageErrors.length, 0, `Uncaught page errors detected:\n${pageErrors.join("\n")}`);
    console.log("[E2E] ALL CHECKS PASSED — 0 console errors, 0 page errors across all 3 origins!");
  } finally {
    await browser.close();
    await mesh.close();
  }
}

main().catch((err) => {
  console.error("[E2E] FAILED:", err);
  process.exit(1);
});

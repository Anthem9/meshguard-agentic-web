#!/usr/bin/env node
/**
 * Build production-ready static deployment folders for all 3 MeshGuard sites
 * (GitHub Pages / Cloudflare Pages / Netlify).
 *
 * Rewrites local loopback origins (127.0.0.1:4171..4173) to your chosen HTTPS origins
 * across agent-manifest.json, .well-known/agent-manifest.json, links.json, and bridges.
 *
 * Usage:
 *   node scripts/build-deploy.mjs \
 *     --coordinator https://meshguard.pages.dev \
 *     --cve https://meshguard-cve.pages.dev \
 *     --policy https://meshguard-policy.pages.dev \
 *     --out ./dist
 */

import { cp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

function parseArgs(argv) {
  const args = {
    coordinator: "https://meshguard.example.org",
    cve: "https://cve.meshguard.example.org",
    policy: "https://policy.meshguard.example.org",
    out: path.join(ROOT, "dist")
  };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--coordinator" && argv[i + 1]) args.coordinator = argv[++i].replace(/\/$/, "");
    else if (argv[i] === "--cve" && argv[i + 1]) args.cve = argv[++i].replace(/\/$/, "");
    else if (argv[i] === "--policy" && argv[i + 1]) args.policy = argv[++i].replace(/\/$/, "");
    else if (argv[i] === "--out" && argv[i + 1]) args.out = path.resolve(argv[++i]);
  }
  return args;
}

const cfg = parseArgs(process.argv.slice(2));
const replacements = [
  ["http://127.0.0.1:4171", cfg.coordinator],
  ["http://127.0.0.1:4172", cfg.cve],
  ["http://127.0.0.1:4173", cfg.policy]
];

await rm(cfg.out, { recursive: true, force: true });
await mkdir(cfg.out, { recursive: true });

for (const site of ["coordinator", "cve-agent", "policy-agent"]) {
  const src = path.join(ROOT, "sites", site);
  const dst = path.join(cfg.out, site);
  await cp(src, dst, { recursive: true });

  const rewriteFiles = [
    "agent-manifest.json",
    ".well-known/agent-manifest.json",
    "links.json"
  ];
  if (site === "coordinator") {
    rewriteFiles.push("js/graph-view.js");
  }
  for (const rel of rewriteFiles) {
    const filePath = path.join(dst, rel);
    let content = await readFile(filePath, "utf8");
    for (const [from, to] of replacements) {
      content = content.replaceAll(from, to);
    }
    await writeFile(filePath, content, "utf8");
  }
  await writeFile(path.join(dst, ".nojekyll"), "", "utf8");
}

console.log(`Built 3 HTTPS-ready static sites in ${cfg.out}:`);
console.log(`  - ${path.join(cfg.out, "coordinator")} -> ${cfg.coordinator}`);
console.log(`  - ${path.join(cfg.out, "cve-agent")} -> ${cfg.cve}`);
console.log(`  - ${path.join(cfg.out, "policy-agent")} -> ${cfg.policy}`);

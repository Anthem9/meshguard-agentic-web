#!/usr/bin/env node
/**
 * Spins up all 3 independent MeshGuard static sites on 3 distinct local origins
 * with real cross-origin CORS headers matching production _headers.
 */

import http from "node:http";
import { readFile, stat } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".txt": "text/plain; charset=utf-8",
  ".md": "text/markdown; charset=utf-8"
};

function createStaticServer(siteDir, siteName) {
  const resolvedRoot = path.resolve(siteDir);

  return http.createServer(async (req, res) => {
    const method = (req.method || "GET").toUpperCase();

    // Standard CORS headers for cross-origin Open Agentic Web discovery (§3.2, §3.3, §3.4)
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, Origin, Accept");
    res.setHeader("X-MeshGuard-Site", siteName);
    res.setHeader("Cache-Control", "no-store");

    if (method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return;
    }

    if (method !== "GET" && method !== "HEAD") {
      res.writeHead(405, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Method Not Allowed");
      return;
    }

    let reqPath = "/";
    try {
      const parsed = new URL(req.url || "/", "http://127.0.0.1");
      reqPath = decodeURIComponent(parsed.pathname);
    } catch {
      res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Bad Request");
      return;
    }

    const rel = reqPath === "/" ? "index.html" : reqPath.replace(/^\/+/, "");
    let filePath = path.resolve(resolvedRoot, rel);

    // Prevent path traversal outside siteDir
    if (!filePath.startsWith(resolvedRoot + path.sep) && filePath !== resolvedRoot) {
      res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Forbidden");
      return;
    }

    try {
      const st = await stat(filePath);
      if (st.isDirectory()) {
        filePath = path.join(filePath, "index.html");
      }
      const data = await readFile(filePath);
      const ext = path.extname(filePath).toLowerCase();
      res.writeHead(200, { "Content-Type": MIME[ext] || "application/octet-stream" });
      if (method === "HEAD") res.end();
      else res.end(data);
    } catch {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end(`Not Found: ${reqPath}`);
    }
  });
}

export async function startMeshServers({
  coordinatorPort = Number(process.env.PORT_COORDINATOR || 4171),
  cvePort = Number(process.env.PORT_CVE || 4172),
  policyPort = Number(process.env.PORT_POLICY || 4173),
  host = "127.0.0.1"
} = {}) {
  const specs = [
    { name: "coordinator", dir: path.join(ROOT, "sites/coordinator"), port: coordinatorPort },
    { name: "cve-agent", dir: path.join(ROOT, "sites/cve-agent"), port: cvePort },
    { name: "policy-agent", dir: path.join(ROOT, "sites/policy-agent"), port: policyPort }
  ];

  const servers = [];
  for (const spec of specs) {
    const server = createStaticServer(spec.dir, spec.name);
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(spec.port, host, () => {
        server.removeListener("error", reject);
        resolve();
      });
    });
    const addr = server.address();
    servers.push({
      name: spec.name,
      port: addr.port,
      origin: `http://${host}:${addr.port}`,
      server
    });
  }

  return {
    servers,
    origins: {
      coordinator: servers[0].origin,
      cve: servers[1].origin,
      policy: servers[2].origin
    },
    async close() {
      await Promise.all(
        servers.map(
          ({ server }) =>
            new Promise((resolve) => {
              server.close(() => resolve());
            })
        )
      );
    }
  };
}

// CLI execution
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const mesh = await startMeshServers();
  console.log("MeshGuard 3-origin federated dev mesh running:");
  console.log(`  Coordinator : ${mesh.origins.coordinator}/`);
  console.log(`  CVE Agent   : ${mesh.origins.cve}/`);
  console.log(`  Policy Agent: ${mesh.origins.policy}/`);
  console.log("Press Ctrl+C to stop all 3 origins.");

  const shutdown = async () => {
    await mesh.close();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

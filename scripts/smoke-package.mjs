#!/usr/bin/env node
// Packs the library, installs the tarball into a clean project, and exercises it as a consumer would.

import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const root = new URL("..", import.meta.url).pathname;
const work = mkdtempSync(join(tmpdir(), "webhook-ingest-smoke-"));
const run = (cmd, args, cwd) => execFileSync(cmd, args, { cwd, stdio: ["ignore", "pipe", "inherit"] }).toString();

try {
  const [{ filename, files }] = JSON.parse(run("npm", ["pack", "--json", "--pack-destination", work], root));
  const shipped = files.map((f) => f.path);
  const leaked = shipped.filter((p) => /(^|\/)(test|scripts|src)\/|\.test\.|fixtures/.test(p));
  if (leaked.length) throw new Error(`tarball ships non-runtime files: ${leaked.join(", ")}`);
  if (!shipped.includes("dist/index.js") || !shipped.includes("dist/index.d.ts")) {
    throw new Error(`tarball is missing dist/index.js or dist/index.d.ts: ${shipped.join(", ")}`);
  }

  writeFileSync(join(work, "package.json"), JSON.stringify({ name: "smoke", private: true, type: "module" }));
  run("npm", ["install", "--no-audit", "--no-fund", join(work, filename)], work);
  writeFileSync(
    join(work, "smoke.mjs"),
    `
import { createHmac } from "node:crypto";
import { botFrameworkSigningKeys, ingestWebhook, validateVerificationProfile } from "webhook-ingest";
const secret = "smoke-secret";
const body = JSON.stringify({ action: "opened" });
const { ok, profile } = validateVerificationProfile({
  algorithm: "hmac-sha256", encoding: "hex", header: "x-hub-signature-256", prefix: "sha256=", template: "{body}", secret,
});
if (!ok) throw new Error("profile refused");
const id = "whep_00000000-0000-4000-8000-000000000001";
const kept = [];
const send = (signature) => ingestWebhook(
  new Request("https://example.test/hooks/" + id, { method: "POST", body, headers: { "x-hub-signature-256": "sha256=" + signature } }),
  id,
  {
    lookupEndpoint: async () => ({ id, status: "active", verification: profile, filterExp: "body.action == 'opened'" }),
    keep: (delivery) => kept.push(delivery) > 0,
    publicUrl: (endpointId, search) => "https://example.test/hooks/" + endpointId + search,
    teamsKeys: botFrameworkSigningKeys(),
  },
);
const good = await send(createHmac("sha256", secret).update(body).digest("hex"));
const bad = await send("00");
if (good.response.status !== 200 || good.outcome !== "verified" || kept[0].envelope.filter.outcome !== "passed") throw new Error("signed delivery not kept: " + JSON.stringify(good));
if (bad.response.status !== 401 || kept.length !== 1) throw new Error("bad signature accepted");
console.log("smoke ok: verified, filtered and refused as a consumer");
`,
  );
  process.stdout.write(run("node", ["smoke.mjs"], work));

  // Bundled apps (Electron's main process, some Workers) load it with require().
  writeFileSync(
    join(work, "smoke.cjs"),
    `
const lib = require("webhook-ingest");
if (typeof lib.ingestWebhook !== "function") throw new Error("require() found no ingestWebhook");
console.log("smoke ok: loads with require()");
`,
  );
  process.stdout.write(run("node", ["smoke.cjs"], work));
} finally {
  rmSync(work, { recursive: true, force: true });
}

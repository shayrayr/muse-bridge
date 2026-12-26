// Local approver. Runs only under the AE_Bridge account, interactively.
// Muse cannot run this and cannot read the secret it uses.
// Usage:
//   node approver.mjs --init-secret
//   node approver.mjs --bootstrap-manifest
//   node approver.mjs --update-manifest
//   node approver.mjs --approve <job_id>
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import {
  BRIDGE_ROOT, TRUSTED_MANIFEST_PATH, approvalPayload, assertInsideDir,
  assertNoReparse, computeAgentHashes, hmacHex, jobManifestHash, loadSecret,
  manifestPayload, nonceDir, runtimeTreeHash, secretDir, secretPath, sha256Hex,
  timingSafeHexEqual, verifyManifestAuthentication, verifyTrustedManifest,
} from "./security.mjs";
import { validateJob } from "./validate.mjs";

function ask(question) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return new Promise((resolve) => rl.question(question, (a) => { rl.close(); resolve(a.trim()); }));
}
async function confirmExact(expected, prompt) {
  const answer = await ask(prompt);
  if (answer !== expected) { console.error("Confirmation mismatch. Nothing was written."); process.exit(1); }
}
function initSecret() {
  fs.mkdirSync(secretDir(), { recursive: true });
  fs.mkdirSync(nonceDir(), { recursive: true });
  const p = secretPath();
  let fd;
  try { fd = fs.openSync(p, "wx"); }
  catch (e) {
    if (e.code === "EEXIST") { console.error("Secret already exists. Refusing to overwrite."); process.exit(1); }
    throw e;
  }
  try { fs.writeSync(fd, crypto.randomBytes(48)); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  console.log("Approval secret created under the AE_Bridge account. It was not printed.");
  console.log("Now apply the restrictive ACLs from the runbook before approving any job.");
}
async function writeManifest(mode) {
  const secret = loadSecret();
  if (mode === "update") {
    // Update mode authenticates the old manifest (schema, exact file list,
    // HMAC signature) without requiring old hashes to match, so a legitimate
    // source or runtime update can be incorporated. Invalid signature rejects.
    verifyManifestAuthentication(secret);
    console.log("Existing trusted manifest authenticated. Administrator must have temporarily granted modify access.");
  } else if (fs.existsSync(TRUSTED_MANIFEST_PATH)) {
    console.error("Trusted manifest already exists. Use --update-manifest with administrator approval.");
    process.exit(1);
  }
  const files = computeAgentHashes();
  console.log("Computed agent file hashes:");
  for (const [rel, hash] of Object.entries(files)) console.log("  " + rel + "  " + hash);
  console.log("Verify these independently with Get-FileHash before confirming.");
  await confirmExact("CONFIRM MANIFEST", "Type CONFIRM MANIFEST to write the trusted manifest: ");
  const mcpRuntimeTreeSha256 = runtimeTreeHash();
  console.log("MCP runtime tree SHA-256: " + mcpRuntimeTreeSha256);
  console.log("This covers dist, node_modules and package files under the mcp-server root.");
  const manifest = { schema_version: 1, created_at: new Date().toISOString(), files, mcp_runtime_tree_sha256: mcpRuntimeTreeSha256 };
  manifest.signature = hmacHex(secret, manifestPayload(manifest));
  fs.mkdirSync(path.dirname(TRUSTED_MANIFEST_PATH), { recursive: true });
  if (mode === "bootstrap") {
    const fd = fs.openSync(TRUSTED_MANIFEST_PATH, "wx");
    try { fs.writeSync(fd, JSON.stringify(manifest, null, 2)); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  } else {
    const archive = TRUSTED_MANIFEST_PATH + "." + Date.now() + ".bak";
    fs.copyFileSync(TRUSTED_MANIFEST_PATH, archive);
    fs.writeFileSync(TRUSTED_MANIFEST_PATH, JSON.stringify(manifest, null, 2));
    console.log("Previous manifest archived to " + archive);
  }
  // Post-write full verification against the newly written manifest: schema,
  // exact protected file list, HMAC signature, every protected agent file
  // hash and the complete MCP runtime tree hash. allowWritable is acceptable
  // only here, in the explicitly authorized update flow, before the
  // Administrator restores the read-only ACL. Normal startup and approval
  // verification remain strict.
  verifyTrustedManifest(secret, { allowWritable: true });
  console.log("Trusted manifest written and fully re-verified.");
  console.log("Administrator: now set ownership to Administrators and lock it to AE_Bridge read-only per the runbook.");
  console.log("The agent will refuse to start until the manifest is not writable by AE_Bridge.");
}
async function approve(jobId) {
  if (!/^[A-Za-z0-9][A-Za-z0-9_-]{7,127}$/.test(jobId)) { console.error("Invalid job_id"); process.exit(1); }
  const secret = loadSecret();
  verifyTrustedManifest(secret);
  const inbox = path.join(BRIDGE_ROOT, "01_inbox");
  const tmpPath = path.join(inbox, jobId + ".tmp");
  const readyPath = path.join(inbox, jobId + ".ready");
  for (const p of [tmpPath, readyPath]) { assertNoReparse(p); assertInsideDir(p, BRIDGE_ROOT); }
  const marker = JSON.parse(fs.readFileSync(readyPath, "utf8"));
  const jobBytes = fs.readFileSync(tmpPath);
  if (marker.job_id !== jobId || !timingSafeHexEqual(sha256Hex(jobBytes), marker.job_sha256 ?? "")) {
    console.error("Ready marker does not match job file. Refusing to approve.");
    process.exit(1);
  }
  const job = JSON.parse(jobBytes.toString("utf8"));
  validateJob(job);
  if (job.job_id !== jobId) { console.error("Job id mismatch"); process.exit(1); }
  if (!timingSafeHexEqual(jobManifestHash(job), job.job_manifest_sha256)) {
    console.error("Job manifest hash mismatch. Refusing to approve.");
    process.exit(1);
  }
  console.log("Job: " + job.job_id);
  console.log("Project: " + job.project_slug + " " + job.version + " mode " + job.mode);
  console.log("Tools: " + job.requested_tools.join(", "));
  for (const c of job.tool_calls) console.log("  " + c.call_id + " " + c.tool + " " + JSON.stringify(c.arguments));
  console.log("Manifest hash: " + job.job_manifest_sha256);
  await confirmExact("APPROVE " + jobId, "Type APPROVE " + jobId + " to sign this exact job: ");
  const now = new Date();
  const approval = {
    schema_version: 1,
    approval_id: "approval-" + crypto.randomBytes(12).toString("hex"),
    job_id: jobId,
    job_manifest_sha256: job.job_manifest_sha256,
    approved_tools: [...job.requested_tools],
    approved_at: now.toISOString(),
    expires_at: new Date(now.getTime() + 15 * 60_000).toISOString(),
    nonce: crypto.randomBytes(32).toString("hex"),
    signature_algorithm: "HMAC-SHA256",
  };
  approval.signature = hmacHex(secret, approvalPayload(approval));
  const out = path.join(BRIDGE_ROOT, "02_approved", jobId + ".approval.json");
  const fd = fs.openSync(out, "wx");
  try { fs.writeSync(fd, JSON.stringify(approval, null, 2)); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  console.log("Signed approval written. It expires in 15 minutes and its nonce is single-use.");
}
const arg = process.argv[2];
if (arg === "--init-secret") initSecret();
else if (arg === "--bootstrap-manifest") await writeManifest("bootstrap");
else if (arg === "--update-manifest") await writeManifest("update");
else if (arg === "--approve" && process.argv[3]) await approve(process.argv[3]);
else {
  console.error("Usage: approver.mjs --init-secret | --bootstrap-manifest | --update-manifest | --approve <job_id>");
  process.exit(1);
}

// Security primitives for the Muse AE Bridge. Node built-ins only.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const BRIDGE_ROOT = "D:\\Specialist\\AE_Specialist\\Muse_Bridge";
export const MCP_SERVER_PATH = "D:\\Specialist\\AE_Specialist\\mcp-server\\dist\\index.js";
export const TRUSTED_MANIFEST_PATH = "C:\\ProgramData\\Muse_AE_Bridge\\trusted_manifest.json";

export function secretDir() {
  const base = process.env.LOCALAPPDATA;
  if (!base) throw new Error("LOCALAPPDATA is not set; run under the AE_Bridge account");
  return path.join(base, "Muse_AE_Bridge");
}
export function secretPath() { return path.join(secretDir(), "approval_secret.bin"); }
export function nonceDir() { return path.join(secretDir(), "nonces"); }

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  const keys = Object.keys(value).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}
export function sha256Hex(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}
export function hmacHex(secret, data) {
  return crypto.createHmac("sha256", secret).update(data).digest("hex");
}
export function timingSafeHexEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}
// Job manifest hash: canonical JSON of the job without its own hash field.
export function jobManifestHash(job) {
  const copy = { ...job };
  delete copy.job_manifest_sha256;
  return sha256Hex(canonicalJson(copy));
}
export function approvalPayload(a) {
  return canonicalJson({
    approval_id: a.approval_id, job_id: a.job_id,
    job_manifest_sha256: a.job_manifest_sha256, approved_tools: a.approved_tools,
    approved_at: a.approved_at, expires_at: a.expires_at, nonce: a.nonce,
  });
}
export function loadSecret() {
  const p = secretPath();
  assertNoReparse(p);
  const secret = fs.readFileSync(p);
  if (secret.length < 32) throw new Error("Approval secret is too short");
  return secret;
}
// Verify signature, manifest binding and expiry. Nonce is consumed separately,
// atomically, immediately before dispatch.
export function verifyApproval(approval, job, secret, now = new Date()) {
  if (approval.job_id !== job.job_id) throw new Error("Approval job_id mismatch");
  if (!timingSafeHexEqual(approval.job_manifest_sha256, job.job_manifest_sha256))
    throw new Error("Approval manifest hash mismatch");
  const expected = hmacHex(secret, approvalPayload(approval));
  if (!timingSafeHexEqual(expected, approval.signature))
    throw new Error("Approval signature invalid");
  const expires = Date.parse(approval.expires_at);
  const approved = Date.parse(approval.approved_at);
  if (!Number.isFinite(expires) || !Number.isFinite(approved)) throw new Error("Approval timestamps invalid");
  if (now.getTime() > expires) throw new Error("Approval expired");
  if (approved > now.getTime() + 60_000) throw new Error("Approval timestamp is in the future");
  if (expires - approved > 3600_000) throw new Error("Approval window too long");
  const jobTools = [...new Set(job.requested_tools)].sort();
  const approvedTools = [...new Set(approval.approved_tools)].sort();
  if (canonicalJson(jobTools) !== canonicalJson(approvedTools))
    throw new Error("Approved tools do not match requested tools");
}
// Atomic, permanent nonce consumption. Exclusive create: if the marker exists,
// the nonce was already used, including before a crash or restart.
export function consumeNonce(nonce, jobId) {
  fs.mkdirSync(nonceDir(), { recursive: true });
  const marker = path.join(nonceDir(), sha256Hex(nonce) + ".used");
  let fd;
  try {
    fd = fs.openSync(marker, "wx");
  } catch (e) {
    if (e.code === "EEXIST") throw new Error("Nonce already consumed: replay rejected");
    throw e;
  }
  try {
    fs.writeSync(fd, JSON.stringify({ job_id: jobId, consumed_at: new Date().toISOString() }) + "\n");
    fs.fsyncSync(fd);
  } finally { fs.closeSync(fd); }
  return marker;
}
// Reparse-point protection. Node does not expose the Windows reparse tag, so
// detection is layered and its limits are explicit:
//  - lstat isSymbolicLink() detects symbolic links and, on Windows, junctions.
//  - A realpath that differs from the resolved path (beyond case) indicates a
//    link, junction or other redirect somewhere in the path, and is rejected.
//  - Hard links are NOT reparse points and are not detected here; they cannot
//    escape a volume, and job-controlled paths are never used as file paths.
//  - Cloud-file placeholders and other non-redirect reparse tags that resolve
//    to themselves are not detected; they do not redirect to another location.
// Realpath containment (assertInsideDir) remains the second layer.
export function assertNoReparse(p) {
  const st = fs.lstatSync(p);
  if (st.isSymbolicLink()) throw new Error("Reparse point rejected: " + p);
  const resolved = path.resolve(p);
  const real = fs.realpathSync(p);
  if (real.toLowerCase() !== resolved.toLowerCase())
    throw new Error("Path resolves elsewhere (possible reparse point): " + p + " -> " + real);
  return st;
}
// Non-destructive write-access probe: opens a write-capable handle and closes
// it without writing any bytes. Throws if write access is obtainable.
export function assertNotWritable(p, label) {
  let fd;
  try {
    fd = fs.openSync(p, "r+");
  } catch (e) {
    if (e.code === "EPERM" || e.code === "EACCES") return;
    throw e;
  }
  fs.closeSync(fd);
  throw new Error(label + " is writable by this account; refusing to proceed: " + p);
}
export function assertInsideDir(filePath, dir) {
  const realFile = fs.realpathSync(filePath);
  const realDir = fs.realpathSync(dir);
  const rel = path.relative(realDir, realFile);
  if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error("Path escapes designated directory: " + filePath);
  return realFile;
}
export function hashFile(p) {
  assertNoReparse(p);
  return sha256Hex(fs.readFileSync(p));
}
// Trusted manifest: HMAC-signed list of agent file hashes, stored outside the
// agent folder under administrator-controlled ACLs.
export const MCP_RUNTIME_ROOT = "D:\\Specialist\\AE_Specialist\\mcp-server";
// Integrity hash of the complete MCP server runtime tree: dist, node_modules,
// package files and every other file under the runtime root. Sorted relative
// paths plus per-file SHA-256, so adding, removing or modifying any runtime
// file changes the tree hash. Reparse points anywhere in the tree reject.
export function runtimeTreeHash(root = MCP_RUNTIME_ROOT) {
  const entries = [];
  const walk = (dir) => {
    for (const name of fs.readdirSync(dir).sort()) {
      const full = path.join(dir, name);
      const st = fs.lstatSync(full);
      if (st.isSymbolicLink()) throw new Error("Reparse point in MCP runtime: " + full);
      if (st.isDirectory()) walk(full);
      else if (st.isFile()) entries.push(path.relative(root, full).split(path.sep).join("/") + " " + sha256Hex(fs.readFileSync(full)));
    }
  };
  walk(root);
  return sha256Hex(entries.join("\n"));
}
export function manifestPayload(m) {
  return canonicalJson({ schema_version: m.schema_version, created_at: m.created_at, files: m.files, mcp_runtime_tree_sha256: m.mcp_runtime_tree_sha256 });
}
// Ready-job scanner and marker validation, shared by the agent and tests.
export function findReadyJobs(inboxDir, approvedDir = null) {
  const jobs = [];
  for (const name of fs.readdirSync(inboxDir)) {
    if (!name.endsWith(".ready")) continue;
    const jobId = name.slice(0, -6);
    if (!/^[A-Za-z0-9][A-Za-z0-9_-]{7,127}$/.test(jobId)) continue;
    if (!fs.existsSync(path.join(inboxDir, jobId + ".tmp"))) continue;
    if (approvedDir && !fs.existsSync(path.join(approvedDir, jobId + ".approval.json"))) continue;
    jobs.push(jobId);
  }
  return jobs.sort();
}
export function validateReadyMarker(marker, jobId, jobBytes) {
  if (!marker || typeof marker !== "object") throw new Error("Ready marker malformed");
  if (marker.job_id !== jobId) throw new Error("Ready marker job_id mismatch");
  if (!timingSafeHexEqual(marker.job_sha256, sha256Hex(jobBytes)))
    throw new Error("Ready marker hash mismatch");
  return true;
}
// allowWritable is used only by the approver update flow, after an
// administrator has temporarily granted modify access. The agent and the
// approve flow always verify with the read-only lock enforced.
// Authentication only: schema, exact protected file list and HMAC signature.
// Used by the administrator-authorized manifest update flow, where old file
// and runtime hashes legitimately no longer match. An invalid signature
// always rejects.
export function verifyManifestAuthentication(secret, { manifestPath = TRUSTED_MANIFEST_PATH } = {}) {
  assertNoReparse(manifestPath);
  const m = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  if (m.schema_version !== 1 || !m.files || typeof m.files !== "object")
    throw new Error("Trusted manifest malformed");
  const listed = Object.keys(m.files).sort();
  const required = [...AGENT_FILES].sort();
  if (canonicalJson(listed) !== canonicalJson(required))
    throw new Error("Trusted manifest file set does not match protected files");
  if (typeof m.mcp_runtime_tree_sha256 !== "string")
    throw new Error("Trusted manifest missing MCP runtime tree hash");
  const expected = hmacHex(secret, manifestPayload(m));
  if (!timingSafeHexEqual(expected, m.signature)) throw new Error("Trusted manifest signature invalid");
  return m;
}
// Full integrity verification for normal agent startup and job approval:
// authentication plus every agent file hash plus the MCP runtime tree hash,
// and the manifest must not be writable by AE_Bridge.
export function verifyTrustedManifest(secret, { allowWritable = false, manifestPath = TRUSTED_MANIFEST_PATH, bridgeRoot = BRIDGE_ROOT, runtimeRoot = MCP_RUNTIME_ROOT } = {}) {
  if (!allowWritable) assertNotWritable(manifestPath, "Trusted manifest");
  const m = verifyManifestAuthentication(secret, { manifestPath });
  for (const [rel, hash] of Object.entries(m.files)) {
    const full = path.join(bridgeRoot, rel);
    assertInsideDir(full, bridgeRoot);
    const actual = hashFile(full);
    if (!timingSafeHexEqual(actual, hash)) throw new Error("Code integrity failure: " + rel);
  }
  if (!timingSafeHexEqual(runtimeTreeHash(runtimeRoot), m.mcp_runtime_tree_sha256))
    throw new Error("MCP runtime integrity failure");
  return m;
}
export const AGENT_FILES = [
  "agent/package.json",
  "agent/src/bridge_agent.mjs",
  "agent/src/mcp_client.mjs",
  "agent/src/approver.mjs",
  "agent/src/validate.mjs",
  "agent/src/journal.mjs",
  "agent/src/security.mjs",
  "agent/test/self_test.mjs",
  "00_control/bridge_config.json",
];
export function computeAgentHashes(bridgeRoot = BRIDGE_ROOT) {
  const files = {};
  for (const rel of AGENT_FILES) files[rel] = hashFile(path.join(bridgeRoot, rel));
  return files;
}

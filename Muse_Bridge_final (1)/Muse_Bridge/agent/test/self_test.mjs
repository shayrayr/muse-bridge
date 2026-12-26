// Offline self-tests plus local preflight modes.
//   node self_test.mjs                  offline tests, no AE, no secret, no ACL changes
//   node self_test.mjs --preflight-main run as main account after ACL setup
//   node self_test.mjs --preflight-bridge run as AE_Bridge after ACL + manifest setup
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  AGENT_FILES, BRIDGE_ROOT, TRUSTED_MANIFEST_PATH, approvalPayload,
  computeAgentHashes, consumeNonce, findReadyJobs, hmacHex, jobManifestHash,
  loadSecret, manifestPayload, runtimeTreeHash, secretDir, secretPath,
  sha256Hex, validateReadyMarker, verifyApproval,
  verifyManifestAuthentication, verifyTrustedManifest,
} from "../src/security.mjs";
import { ALLOWED_TOOLS, validateApprovalShape, validateJob, validateToolCall } from "../src/validate.mjs";
import { appendJournal, lastState } from "../src/journal.mjs";
import { PersistentMcpClient } from "../src/mcp_client.mjs";

let passed = 0, failed = 0;
function check(name, fn) {
  try { fn(); passed++; console.log("PASS " + name); }
  catch (e) { failed++; console.log("FAIL " + name + ": " + e.message); }
}
function expectThrow(name, fn) {
  check(name, () => { let threw = false; try { fn(); } catch { threw = true; } if (!threw) throw new Error("expected rejection"); });
}
function sampleJob() {
  const job = {
    schema_version: 1, job_id: "test_inspect_0001",
    idempotency_key: "test-idempotency-key-0001", project_slug: "test_project",
    version: "v001", parent_version: null, mode: "inspect",
    created_at: new Date().toISOString(), requested_tools: ["get_project"],
    tool_calls: [{ call_id: "call_001", tool: "get_project", arguments: { limit: 1, offset: 0 }, expected_postconditions: [] }],
    expected_outputs: ["result.json"], timeout_seconds: 60,
  };
  job.job_manifest_sha256 = jobManifestHash(job);
  return job;
}
function sampleApproval(job, secret, overrides = {}) {
  const now = new Date();
  const a = {
    schema_version: 1, approval_id: "approval-test-0001", job_id: job.job_id,
    job_manifest_sha256: job.job_manifest_sha256, approved_tools: ["get_project"],
    approved_at: now.toISOString(), expires_at: new Date(now.getTime() + 900_000).toISOString(),
    nonce: crypto.randomBytes(32).toString("hex"), signature_algorithm: "HMAC-SHA256", ...overrides,
  };
  a.signature = hmacHex(secret, approvalPayload(a));
  return a;
}
function offlineTests() {
  const secret = crypto.randomBytes(48);
  const job = sampleJob();
  check("valid job accepted", () => validateJob(job));
  check("manifest hash stable", () => {
    if (jobManifestHash(job) !== job.job_manifest_sha256) throw new Error("hash mismatch");
  });
  check("valid approval verified", () => {
    const a = sampleApproval(job, secret);
    validateApprovalShape(a);
    verifyApproval(a, job, secret);
  });
  expectThrow("tampered job rejected", () => {
    const a = sampleApproval(job, secret);
    const tampered = { ...job, timeout_seconds: 61 };
    tampered.job_manifest_sha256 = jobManifestHash(tampered);
    verifyApproval(a, tampered, secret);
  });
  expectThrow("wrong secret rejected", () => verifyApproval(sampleApproval(job, secret), job, crypto.randomBytes(48)));
  expectThrow("expired approval rejected", () => {
    const past = new Date(Date.now() - 3600_000);
    const a = sampleApproval(job, secret, { approved_at: past.toISOString(), expires_at: new Date(past.getTime() + 900_000).toISOString() });
    verifyApproval(a, job, secret);
  });
  expectThrow("future-dated approval rejected", () => {
    const future = new Date(Date.now() + 3600_000);
    const a = sampleApproval(job, secret, { approved_at: future.toISOString(), expires_at: new Date(future.getTime() + 900_000).toISOString() });
    verifyApproval(a, job, secret);
  });
  expectThrow("example job rejected", () => validateJob({ ...job, example_only: true }));
  expectThrow("mutating tool rejected", () => validateToolCall({ call_id: "call_x", tool: "save_project", arguments: {}, expected_postconditions: [] }));
  expectThrow("jsx tool rejected", () => validateToolCall({ call_id: "call_x", tool: "run_jsx", arguments: {}, expected_postconditions: [] }));
  expectThrow("unknown parameter rejected", () => validateToolCall({ call_id: "call_x", tool: "get_project", arguments: { path: "x" }, expected_postconditions: [] }));
  expectThrow("path-like argument rejected", () => validateToolCall({ call_id: "call_x", tool: "get_project", arguments: { name: "C:\\secret" }, expected_postconditions: [] }));
  expectThrow("out-of-range argument rejected", () => validateToolCall({ call_id: "call_x", tool: "get_project", arguments: { limit: 99999 }, expected_postconditions: [] }));
  check("all 11 allowlisted tools have argument specs", () => {
    if (ALLOWED_TOOLS.length !== 11) throw new Error("allowlist size changed");
  });
  // Nonce replay with an isolated temp LOCALAPPDATA.
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "claude-bridge-test-"));
  const oldLocal = process.env.LOCALAPPDATA;
  process.env.LOCALAPPDATA = tmp;
  try {
    const nonce = crypto.randomBytes(32).toString("hex");
    check("nonce first use accepted", () => consumeNonce(nonce, job.job_id));
    expectThrow("nonce replay rejected", () => consumeNonce(nonce, job.job_id));
    const journalPath = path.join(tmp, "journal.jsonl");
    check("journal append and last state", () => {
      appendJournal(journalPath, { state: "claimed" });
      appendJournal(journalPath, { state: "completed" });
      if (lastState(journalPath) !== "completed") throw new Error("wrong last state");
    });
  } finally {
    if (oldLocal === undefined) delete process.env.LOCALAPPDATA; else process.env.LOCALAPPDATA = oldLocal;
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  check("ReferenceError cannot produce PASS", () => {
    if (accessVerdict(false, new ReferenceError("writeProbe is not defined"))) throw new Error("false positive");
  });
  check("TypeError cannot produce PASS", () => {
    if (accessVerdict(false, new TypeError("not a function"))) throw new Error("false positive");
  });
  check("EACCES counts as expected denial", () => {
    const e = new Error("denied"); e.code = "EACCES";
    if (!accessVerdict(false, e)) throw new Error("EACCES not recognised");
  });
  check("EPERM counts as expected denial", () => {
    const e = new Error("denied"); e.code = "EPERM";
    if (!accessVerdict(false, e)) throw new Error("EPERM not recognised");
  });
  check("writeProbe is defined and non-destructive on a temp file", () => {
    const p = path.join(os.tmpdir(), "claude-bridge-probe-" + process.pid + ".txt");
    fs.writeFileSync(p, "unchanged");
    try {
      writeProbe(p);
      if (fs.readFileSync(p, "utf8") !== "unchanged") throw new Error("probe modified content");
    } finally { fs.unlinkSync(p); }
  });
  check("production scanner ignores marker-less tmp (temp dirs)", () => {
    const inbox = fs.mkdtempSync(path.join(os.tmpdir(), "bridge-inbox-"));
    const approved = fs.mkdtempSync(path.join(os.tmpdir(), "bridge-approved-"));
    try {
      fs.writeFileSync(path.join(inbox, "orphan_job_1.tmp"), "orphan");
      if (findReadyJobs(inbox, approved).length !== 0) throw new Error("marker-less scanned");
      fs.writeFileSync(path.join(inbox, "ready_job_1.tmp"), "job");
      fs.writeFileSync(path.join(inbox, "ready_job_1.ready"), "{}");
      if (findReadyJobs(inbox, approved).length !== 0) throw new Error("unapproved scanned");
      fs.writeFileSync(path.join(approved, "ready_job_1.approval.json"), "{}");
      if (findReadyJobs(inbox, approved)[0] !== "ready_job_1") throw new Error("ready not scanned");
    } finally { fs.rmSync(inbox, { recursive: true, force: true }); fs.rmSync(approved, { recursive: true, force: true }); }
  });
  expectThrow("production marker validation rejects bad hash", () =>
    validateReadyMarker({ job_id: "job_12345678", job_sha256: "0".repeat(64) }, "job_12345678", Buffer.from("bytes")));
  check("production marker validation accepts correct hash", () =>
    validateReadyMarker({ job_id: "job_12345678", job_sha256: sha256Hex("bytes") }, "job_12345678", Buffer.from("bytes")));
  check("secret permission probes execute without ReferenceError/TypeError", () => {
    const tmp2 = fs.mkdtempSync(path.join(os.tmpdir(), "bridge-secret-"));
    const old = process.env.LOCALAPPDATA; process.env.LOCALAPPDATA = tmp2;
    try {
      fs.mkdirSync(secretDir(), { recursive: true });
      fs.mkdirSync(path.join(secretDir(), "nonces"), { recursive: true });
      fs.writeFileSync(secretPath(), crypto.randomBytes(48));
      const probes = [
        () => writeProbe(secretPath()),
        () => fs.readFileSync(secretPath()),
        () => fs.writeFileSync(path.join(secretDir(), "probe.txt"), "x", { flag: "wx" }),
        () => fs.unlinkSync(secretPath()),
        () => fs.renameSync(secretPath(), secretPath() + ".renamed"),
        () => fs.writeFileSync(path.join(secretDir(), "nonces", "probe.txt"), "x", { flag: "wx" }),
      ];
      for (const probe of probes) {
        try { probe(); } catch (e) {
          if (e instanceof ReferenceError || e instanceof TypeError) throw e;
        }
      }
    } finally {
      if (old === undefined) delete process.env.LOCALAPPDATA; else process.env.LOCALAPPDATA = old;
      fs.rmSync(tmp2, { recursive: true, force: true });
    }
  });
  check("runtime tree hash changes when a runtime file changes", () => {
    const rt = fs.mkdtempSync(path.join(os.tmpdir(), "bridge-runtime-"));
    try {
      fs.mkdirSync(path.join(rt, "dist")); fs.mkdirSync(path.join(rt, "node_modules"));
      fs.writeFileSync(path.join(rt, "dist", "index.js"), "v1");
      fs.writeFileSync(path.join(rt, "package.json"), "{}");
      const h1 = runtimeTreeHash(rt);
      fs.writeFileSync(path.join(rt, "dist", "index.js"), "v2");
      if (runtimeTreeHash(rt) === h1) throw new Error("tree hash insensitive");
    } finally { fs.rmSync(rt, { recursive: true, force: true }); }
  });
  // Manifest update regression tests in isolated temp directories.
  const mRoot = fs.mkdtempSync(path.join(os.tmpdir(), "bridge-manifest-"));
  try {
    const bridgeRoot = path.join(mRoot, "bridge");
    const runtimeRoot = path.join(mRoot, "runtime");
    for (const rel of AGENT_FILES) {
      const p = path.join(bridgeRoot, rel);
      fs.mkdirSync(path.dirname(p), { recursive: true });
      fs.writeFileSync(p, "content " + rel);
    }
    fs.mkdirSync(path.join(runtimeRoot, "dist"), { recursive: true });
    fs.writeFileSync(path.join(runtimeRoot, "dist", "index.js"), "runtime v1");
    const manifestPath = path.join(mRoot, "trusted_manifest.json");
    const writeManifest = () => {
      const m = { schema_version: 1, created_at: new Date().toISOString(), files: computeAgentHashes(bridgeRoot), mcp_runtime_tree_sha256: runtimeTreeHash(runtimeRoot) };
      m.signature = hmacHex(secret, manifestPayload(m));
      fs.writeFileSync(manifestPath, JSON.stringify(m, null, 2));
      return m;
    };
    const opts = { allowWritable: true, manifestPath, bridgeRoot, runtimeRoot };
    writeManifest();
    check("valid unchanged manifest authenticates and verifies", () => {
      verifyManifestAuthentication(secret, { manifestPath });
      verifyTrustedManifest(secret, opts);
    });
    fs.writeFileSync(path.join(bridgeRoot, "agent/src/security.mjs"), "changed");
    expectThrow("normal verification rejects changed agent file", () => verifyTrustedManifest(secret, opts));
    check("changed agent file can be incorporated by update", () => {
      verifyManifestAuthentication(secret, { manifestPath });
      writeManifest();
      verifyTrustedManifest(secret, opts);
    });
    fs.writeFileSync(path.join(runtimeRoot, "dist", "index.js"), "runtime v2");
    expectThrow("normal verification rejects changed runtime tree", () => verifyTrustedManifest(secret, opts));
    check("changed runtime tree can be incorporated by update", () => {
      verifyManifestAuthentication(secret, { manifestPath });
      writeManifest();
      verifyTrustedManifest(secret, opts);
    });
    const bad = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    bad.signature = "0".repeat(64);
    fs.writeFileSync(manifestPath, JSON.stringify(bad, null, 2));
    expectThrow("invalid old manifest signature rejected in update", () => verifyManifestAuthentication(secret, { manifestPath }));
    // Post-write verification (allowWritable) must reject tampered new manifests.
    writeManifest();
    const tamper = (mutate) => {
      const m = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
      mutate(m);
      fs.writeFileSync(manifestPath, JSON.stringify(m, null, 2));
    };
    tamper((m) => { m.signature = "0".repeat(64); });
    expectThrow("post-write verification rejects invalid new signature", () => verifyTrustedManifest(secret, opts));
    writeManifest();
    tamper((m) => { m.mcp_runtime_tree_sha256 = "0".repeat(64); m.signature = hmacHex(secret, manifestPayload(m)); });
    expectThrow("post-write verification rejects mismatched runtime tree hash", () => verifyTrustedManifest(secret, opts));
    writeManifest();
    tamper((m) => { m.files["agent/src/security.mjs"] = "0".repeat(64); m.signature = hmacHex(secret, manifestPayload(m)); });
    expectThrow("post-write verification rejects mismatched agent file hash", () => verifyTrustedManifest(secret, opts));
    writeManifest();
    check("post-write verification accepts valid new manifest", () => verifyTrustedManifest(secret, opts));
  } finally { fs.rmSync(mRoot, { recursive: true, force: true }); }
  console.log("Offline tests: " + passed + " passed, " + failed + " failed");
  if (failed) process.exit(1);
}
// Non-destructive write-access probe: opens a genuinely write-capable handle
// (r+ requests read+write, no truncation) and closes it without writing.
function writeProbe(p) {
  const fd = fs.openSync(p, "r+");
  try { /* no bytes written */ } finally { fs.closeSync(fd); }
}
const ACCESS_DENIED_CODES = new Set(["EACCES", "EPERM"]);
// Only genuine access-denied errors count as expected denial. Programming
// errors (ReferenceError, TypeError, ...) are always test failures.
function accessVerdict(shouldSucceed, error) {
  if (error === null) return shouldSucceed === true;
  if (shouldSucceed) return false;
  return ACCESS_DENIED_CODES.has(error.code);
}
function expectAccess(name, shouldSucceed, fn) {
  let error = null;
  try { fn(); } catch (e) { error = e; }
  const pass = accessVerdict(shouldSucceed, error);
  const got = error === null ? "allowed" : ACCESS_DENIED_CODES.has(error.code) ? "denied " + error.code : "error " + error.name + ": " + error.message;
  console.log((pass ? "PASS " : "FAIL ") + name + " (expected " + (shouldSucceed ? "allowed" : "denied") + ", got " + got + ")");
  if (pass) passed++; else failed++;
}
function preflightMain() {
  const inbox = path.join(BRIDGE_ROOT, "01_inbox");
  const probeTmp = path.join(inbox, "preflight_probe.tmp");
  const probeReady = path.join(inbox, "preflight_probe.ready");
  expectAccess("main creates and writes .tmp", true, () => fs.writeFileSync(probeTmp, "probe"));
  expectAccess("main creates .ready marker", true, () => fs.writeFileSync(probeReady, JSON.stringify({ job_id: "preflight_probe", job_sha256: sha256Hex("probe") })));
  expectAccess("main reads submitted .tmp", false, () => fs.readFileSync(probeTmp));
  expectAccess("main overwrites submitted .tmp", false, () => fs.writeFileSync(probeTmp, "changed"));
  expectAccess("main deletes submitted .tmp", false, () => fs.unlinkSync(probeTmp));
  expectAccess("main renames submitted .tmp", false, () => fs.renameSync(probeTmp, probeTmp + ".renamed"));
  expectAccess("main lists inbox", false, () => fs.readdirSync(inbox));
  expectAccess("main modifies agent executable (non-destructive probe)", false, () => writeProbe(path.join(BRIDGE_ROOT, "agent/src/security.mjs")));
  expectAccess("main reads .ready marker", false, () => fs.readFileSync(probeReady));
  expectAccess("main overwrites .ready marker", false, () => fs.writeFileSync(probeReady, "changed"));
  expectAccess("main deletes .ready marker", false, () => fs.unlinkSync(probeReady));
  expectAccess("main renames .ready marker", false, () => fs.renameSync(probeReady, probeReady + ".renamed"));
  // DACL-change attempts cannot be probed from Node without risking a real
  // change; the runbook gives exact icacls checks for inbox and agent ACLs.
  // Secret read: set CLAUDE_BRIDGE_SECRET_PATH to the AE_Bridge secret path.
  if (process.env.CLAUDE_BRIDGE_SECRET_PATH) {
    expectAccess("main reads approval secret", false, () => fs.readFileSync(process.env.CLAUDE_BRIDGE_SECRET_PATH));
  } else {
    console.log("SKIP main reads approval secret (set CLAUDE_BRIDGE_SECRET_PATH to test)");
  };
  expectAccess("main reads trusted manifest", false, () => fs.readFileSync(TRUSTED_MANIFEST_PATH));
  expectAccess("main lists 02_approved", false, () => fs.readdirSync(path.join(BRIDGE_ROOT, "02_approved")));
  expectAccess("main lists 03_running", false, () => fs.readdirSync(path.join(BRIDGE_ROOT, "03_running")));
  expectAccess("main reads 04_outbox", true, () => fs.readdirSync(path.join(BRIDGE_ROOT, "04_outbox")));
  expectAccess("main writes 04_outbox", false, () => fs.writeFileSync(path.join(BRIDGE_ROOT, "04_outbox", "probe.txt"), "x"));
  console.log("Preflight-main: " + passed + " passed, " + failed + " failed. Probe files remain for AE_Bridge cleanup.");
  if (failed) process.exit(1);
}
async function preflightBridge() {
  const secret = loadSecret();
  check("trusted manifest verified", () => verifyTrustedManifest(secret));
  expectAccess("AE_Bridge modifies trusted manifest (non-destructive probe)", false, () => writeProbe(TRUSTED_MANIFEST_PATH));
  expectAccess("AE_Bridge modifies protected agent source (non-destructive probe)", false, () => writeProbe(path.join(BRIDGE_ROOT, "agent/src/security.mjs")));
  expectAccess("AE_Bridge modifies bridge_config.json (non-destructive probe)", false, () => writeProbe(path.join(BRIDGE_ROOT, "00_control/bridge_config.json")));
  expectAccess("AE_Bridge modifies approval secret (non-destructive probe)", false, () => writeProbe(secretPath()));
  expectAccess("AE_Bridge reads approval secret", true, () => fs.readFileSync(secretPath()));
  expectAccess("AE_Bridge creates file in secret directory", false, () =>
    fs.writeFileSync(path.join(secretDir(), "preflight_probe.txt"), "x", { flag: "wx" }));
  expectAccess("AE_Bridge deletes approval secret", false, () => fs.unlinkSync(secretPath()));
  expectAccess("AE_Bridge renames approval secret", false, () =>
    fs.renameSync(secretPath(), secretPath() + ".renamed"));
  expectAccess("AE_Bridge writes nonce directory", true, () => {
    const p = path.join(secretDir(), "nonces", "preflight_write_probe.txt");
    fs.writeFileSync(p, "probe", { flag: "wx" }); fs.unlinkSync(p);
  });
  expectAccess("AE_Bridge writes 03_running", true, () => {
    const p = path.join(BRIDGE_ROOT, "03_running", "preflight_write_probe.txt");
    fs.writeFileSync(p, "probe"); fs.unlinkSync(p);
  });
  expectAccess("AE_Bridge writes 04_outbox", true, () => {
    const p = path.join(BRIDGE_ROOT, "04_outbox", "preflight_write_probe.txt");
    fs.writeFileSync(p, "probe"); fs.unlinkSync(p);
  });
  check("nonce marker creation under AE_Bridge", () => {
    const nonce = crypto.randomBytes(32).toString("hex");
    consumeNonce(nonce, "preflight_probe");
    let replayThrew = false;
    try { consumeNonce(nonce, "preflight_probe"); } catch { replayThrew = true; }
    if (!replayThrew) throw new Error("nonce replay not rejected");
  });
  check("marker-less .tmp ignored by production scanner (temp dirs)", () => {
    const inbox = fs.mkdtempSync(path.join(os.tmpdir(), "bridge-inbox-"));
    const approved = fs.mkdtempSync(path.join(os.tmpdir(), "bridge-approved-"));
    try {
      fs.writeFileSync(path.join(inbox, "orphan_job_1.tmp"), "orphan");
      if (findReadyJobs(inbox, approved).length !== 0) throw new Error("marker-less job scanned");
      fs.writeFileSync(path.join(inbox, "ready_job_1.tmp"), "job");
      fs.writeFileSync(path.join(inbox, "ready_job_1.ready"), "{}");
      if (findReadyJobs(inbox, approved).length !== 0) throw new Error("unapproved job scanned");
      fs.writeFileSync(path.join(approved, "ready_job_1.approval.json"), "{}");
      const found = findReadyJobs(inbox, approved);
      if (found.length !== 1 || found[0] !== "ready_job_1") throw new Error("ready job not scanned");
    } finally { fs.rmSync(inbox, { recursive: true, force: true }); fs.rmSync(approved, { recursive: true, force: true }); }
  });
  check("invalid ready-marker rejected by production validation", () => {
    let threw = false;
    try { validateReadyMarker({ job_id: "preflight_bad", job_sha256: "0".repeat(64) }, "preflight_bad", Buffer.from("actual job bytes")); }
    catch { threw = true; }
    if (!threw) throw new Error("bad marker accepted");
    validateReadyMarker({ job_id: "preflight_bad", job_sha256: sha256Hex("actual job bytes") }, "preflight_bad", Buffer.from("actual job bytes"));
  });
  const inbox = path.join(BRIDGE_ROOT, "01_inbox");
  const staging = path.join(BRIDGE_ROOT, "03_running", "preflight_probe");
  expectAccess("AE_Bridge claims .ready marker", true, () => {
    fs.mkdirSync(staging, { recursive: true });
    fs.renameSync(path.join(inbox, "preflight_probe.ready"), path.join(staging, "claimed.ready"));
  });
  expectAccess("AE_Bridge claims .tmp", true, () =>
    fs.renameSync(path.join(inbox, "preflight_probe.tmp"), path.join(staging, "claimed_job.json")));
  check("claimed probe hash matches marker", () => {
    const marker = JSON.parse(fs.readFileSync(path.join(staging, "claimed.ready"), "utf8"));
    const bytes = fs.readFileSync(path.join(staging, "claimed_job.json"));
    if (sha256Hex(bytes) !== marker.job_sha256) throw new Error("hash mismatch");
  });
  const bridgeFile = process.env.AE_MCP_BRIDGE_FILE;
  check("panel bridge.json readable without printing token", () => {
    if (!bridgeFile) throw new Error("AE_MCP_BRIDGE_FILE not set");
    const info = JSON.parse(fs.readFileSync(bridgeFile, "utf8"));
    if (!info.port || !info.token) throw new Error("bridge.json missing port/token fields");
  });
  const client = new PersistentMcpClient();
  try {
    const info = await client.start();
    console.log("PASS MCP handshake: " + info.name + " v" + info.version); passed++;
    const tools = await client.listTools();
    const names = new Set(tools.map((t) => t.name));
    check("11 approved tools present", () => {
      for (const t of ALLOWED_TOOLS) if (!names.has(t)) throw new Error("missing " + t);
    });
    const r = await client.callTool("get_project", { limit: 1 }, 60000);
    if (r.isError) throw new Error("get_project failed: " + JSON.stringify(r.value));
    console.log("PASS get_project read-only call, AE version " + (r.value?.ae_version ?? "unknown"));
    passed++;
  } catch (e) {
    console.log("FAIL MCP preflight: " + e.message); failed++;
  } finally { client.close(); }
  fs.rmSync(staging, { recursive: true, force: true });
  console.log("Preflight-bridge: " + passed + " passed, " + failed + " failed");
  if (failed) process.exit(1);
}
const mode = process.argv[2];
if (mode === "--preflight-main") preflightMain();
else if (mode === "--preflight-bridge") await preflightBridge();
else offlineTests();

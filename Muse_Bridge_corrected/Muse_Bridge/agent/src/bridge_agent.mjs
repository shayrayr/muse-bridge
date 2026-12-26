// Muse AE Bridge agent - Phase 2 read-only.
// Runs manually under the dedicated AE_Bridge Windows account. Muse can only
// drop job files into 01_inbox; this agent claims, verifies and executes
// read-only MCP tool calls. It never approves its own jobs.
import fs from "node:fs";
import path from "node:path";
import {
  BRIDGE_ROOT, assertInsideDir, assertNoReparse, consumeNonce, hashFile,
  jobManifestHash, loadSecret, sha256Hex, timingSafeHexEqual,
  verifyApproval, verifyTrustedManifest,
} from "./security.mjs";
import { ALLOWED_TOOLS, validateApprovalShape, validateJob } from "./validate.mjs";
import { appendJournal, lastState } from "./journal.mjs";
import { PersistentMcpClient } from "./mcp_client.mjs";

const DIRS = {
  control: path.join(BRIDGE_ROOT, "00_control"),
  inbox: path.join(BRIDGE_ROOT, "01_inbox"),
  approved: path.join(BRIDGE_ROOT, "02_approved"),
  running: path.join(BRIDGE_ROOT, "03_running"),
  outbox: path.join(BRIDGE_ROOT, "04_outbox"),
  archive: path.join(BRIDGE_ROOT, "05_archive"),
  quarantine: path.join(BRIDGE_ROOT, "06_quarantine"),
};
const POLL_MS = 2000;
const client = new PersistentMcpClient();
let secret = null;
let stopping = false;

function log(msg) { console.log(new Date().toISOString() + " " + msg); }
function heartbeat(state, extra = {}) {
  const p = path.join(DIRS.control, "heartbeat.json");
  const tmp = p + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify({ ts: new Date().toISOString(), pid: process.pid, state, ...extra }, null, 2));
  fs.renameSync(tmp, p);
}
function acquireSingleInstanceLock() {
  const lockPath = path.join(DIRS.control, "agent.lock");
  let fd;
  try { fd = fs.openSync(lockPath, "wx"); }
  catch (e) {
    if (e.code === "EEXIST") throw new Error("Another bridge agent instance holds agent.lock. If it crashed, verify no agent is running, then remove the lock manually.");
    throw e;
  }
  fs.writeSync(fd, JSON.stringify({ pid: process.pid, started_at: new Date().toISOString() }));
  fs.fsyncSync(fd);
  fs.closeSync(fd);
  return lockPath;
}
// Crash recovery: any job left in 03_running without a terminal journal state
// is quarantined for manual decision. It is never executed automatically and
// its nonce, if consumed, stays consumed.
function recoverInterruptedJobs() {
  for (const entry of fs.readdirSync(DIRS.running, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const jobDir = path.join(DIRS.running, entry.name);
    const journalPath = path.join(jobDir, "journal.jsonl");
    const state = lastState(journalPath);
    if (["completed", "failed", "quarantined", "completed_reconciled"].includes(state)) continue;
    appendJournal(journalPath, { state: "uncertain", note: "Recovered after interruption; automatic execution refused. Renewed local approval and a new job are required." });
    const dest = path.join(DIRS.quarantine, entry.name);
    if (!fs.existsSync(dest)) fs.renameSync(jobDir, dest);
    log("Quarantined interrupted job " + entry.name + " (last state: " + state + ")");
  }
}
async function ensureMcp() {
  const info = await client.start();
  const tools = await client.listTools();
  const names = new Set(tools.map((t) => t.name));
  for (const t of ALLOWED_TOOLS) if (!names.has(t)) throw new Error("Approved tool missing from server: " + t);
  return info;
}
function quarantine(jobId, stagingDir, journalPath, reason) {
  appendJournal(journalPath, { state: "quarantined", reason });
  let dest = path.join(DIRS.quarantine, jobId);
  if (fs.existsSync(dest)) dest = dest + "-" + Date.now();
  if (fs.existsSync(stagingDir)) fs.renameSync(stagingDir, dest);
  log("Quarantined " + jobId + ": " + reason);
}
async function processJob(jobId) {
  const stagingDir = path.join(DIRS.running, jobId);
  const journalPath = path.join(stagingDir, "journal.jsonl");
  try {
    // Exclusive staging creation is the duplicate-execution barrier: a
    // second submission with the same job_id can never enter execution.
    fs.mkdirSync(stagingDir, { recursive: false });
  } catch (e) {
    log("Refusing duplicate or leftover job " + jobId + ": " + e.message);
    return;
  }
  const readyInbox = path.join(DIRS.inbox, jobId + ".ready");
  const tmpInbox = path.join(DIRS.inbox, jobId + ".tmp");
  const approvalInbox = path.join(DIRS.approved, jobId + ".approval.json");
  try {
    // Atomic claiming into private staging. After this point the inbox and
    // approved paths are never touched again for this job.
    for (const p of [readyInbox, tmpInbox, approvalInbox]) {
      assertNoReparse(p);
      assertInsideDir(p, BRIDGE_ROOT);
    }
    fs.renameSync(readyInbox, path.join(stagingDir, "claimed.ready"));
    appendJournal(journalPath, { state: "claimed", job_id: jobId });
    fs.renameSync(tmpInbox, path.join(stagingDir, "claimed_job.json"));
    fs.renameSync(approvalInbox, path.join(stagingDir, "claimed_approval.json"));
    const marker = JSON.parse(fs.readFileSync(path.join(stagingDir, "claimed.ready"), "utf8"));
    const jobBytes = fs.readFileSync(path.join(stagingDir, "claimed_job.json"));
    if (marker.job_id !== jobId) throw new Error("Ready marker job_id mismatch");
    if (!timingSafeHexEqual(sha256Hex(jobBytes), marker.job_sha256 ?? ""))
      throw new Error("Claimed job hash does not match ready marker");
    const job = JSON.parse(jobBytes.toString("utf8"));
    const approval = JSON.parse(fs.readFileSync(path.join(stagingDir, "claimed_approval.json"), "utf8"));
    validateJob(job);
    validateApprovalShape(approval);
    if (job.job_id !== jobId) throw new Error("Job id does not match file name");
    if (!timingSafeHexEqual(jobManifestHash(job), job.job_manifest_sha256))
      throw new Error("Job manifest hash mismatch");
    verifyApproval(approval, job, secret);
    appendJournal(journalPath, { state: "preflight", job_id: jobId, tools: job.requested_tools });
    // Consume the nonce atomically and permanently before any dispatch.
    consumeNonce(approval.nonce, jobId);
    appendJournal(journalPath, { state: "nonce_consumed", job_id: jobId });
    await ensureMcp();
    const outcomes = [];
    const startedAt = new Date().toISOString();
    for (const call of job.tool_calls) {
      appendJournal(journalPath, { state: "dispatched", call_id: call.call_id, tool: call.tool });
      try {
        const r = await client.callTool(call.tool, call.arguments, job.timeout_seconds * 1000);
        outcomes.push({ call_id: call.call_id, tool: call.tool, state: r.isError ? "failed" : "completed", value: r.value });
        appendJournal(journalPath, { state: "acknowledged", call_id: call.call_id, is_error: r.isError });
        if (r.isError) break;
      } catch (e) {
        // Read-only call with unknown outcome: record uncertain, never retry
        // blindly. Reconciliation is a fresh approved inspection job.
        outcomes.push({ call_id: call.call_id, tool: call.tool, state: "uncertain", error_message: String(e.message ?? e) });
        appendJournal(journalPath, { state: "uncertain", call_id: call.call_id, error: String(e.message ?? e) });
        break;
      }
    }
    const failed = outcomes.some((o) => o.state !== "completed");
    const result = {
      schema_version: 1, job_id: jobId,
      state: outcomes.some((o) => o.state === "uncertain") ? "uncertain" : failed ? "failed" : "completed",
      started_at: startedAt, finished_at: new Date().toISOString(),
      tool_outcomes: outcomes.map(({ value, ...rest }) => rest),
      outputs: outcomes.map((o) => ({ call_id: o.call_id, tool: o.tool, value: o.value ?? null })),
      output_files: [],
      reconciliation: { required: outcomes.some((o) => o.state === "uncertain"), performed: false, decision: outcomes.some((o) => o.state === "uncertain") ? "manual_decision_required" : "none", notes: [] },
    };
    const outDir = path.join(DIRS.outbox, jobId);
    fs.mkdirSync(outDir, { recursive: false });
    const resultPath = path.join(outDir, "result.json");
    fs.writeFileSync(resultPath, JSON.stringify(result, null, 2), { flag: "wx" });
    fs.writeFileSync(path.join(outDir, "report.md"),
      "# Job " + jobId + "\n\nState: " + result.state + "\n\n" +
      outcomes.map((o) => "- " + o.call_id + " " + o.tool + ": " + o.state).join("\n") + "\n", { flag: "wx" });
    appendJournal(journalPath, { state: result.state, job_id: jobId, result_sha256: hashFile(resultPath) });
    const archiveDest = path.join(DIRS.archive, jobId);
    if (!fs.existsSync(archiveDest)) fs.renameSync(stagingDir, archiveDest);
    log("Job " + jobId + " finished: " + result.state);
  } catch (e) {
    try { quarantine(jobId, stagingDir, journalPath, String(e.message ?? e)); }
    catch (e2) { log("Quarantine failed for " + jobId + ": " + e2.message); }
  }
}
function findReadyJobs() {
  const jobs = [];
  for (const name of fs.readdirSync(DIRS.inbox)) {
    if (!name.endsWith(".ready")) continue;
    const jobId = name.slice(0, -".ready".length);
    if (!/^[A-Za-z0-9][A-Za-z0-9_-]{7,127}$/.test(jobId)) continue;
    if (!fs.existsSync(path.join(DIRS.inbox, jobId + ".tmp"))) continue;
    if (!fs.existsSync(path.join(DIRS.approved, jobId + ".approval.json"))) continue;
    jobs.push(jobId);
  }
  return jobs.sort();
}
async function main() {
  secret = loadSecret();
  verifyTrustedManifest(secret);
  log("Code integrity verified against trusted manifest");
  const lockPath = acquireSingleInstanceLock();
  const cleanup = () => { try { fs.unlinkSync(lockPath); } catch {} client.close(); };
  process.on("SIGINT", () => { stopping = true; cleanup(); process.exit(0); });
  process.on("SIGTERM", () => { stopping = true; cleanup(); process.exit(0); });
  recoverInterruptedJobs();
  const info = await ensureMcp();
  log("Persistent MCP connection ready: " + info.name + " v" + info.version);
  heartbeat("ready");
  while (!stopping) {
    if (fs.existsSync(path.join(DIRS.control, "STOP"))) {
      heartbeat("stopped_by_stop_file");
    } else {
      for (const jobId of findReadyJobs()) {
        heartbeat("processing", { job_id: jobId });
        await processJob(jobId);
      }
      heartbeat("ready");
    }
    await new Promise((r) => setTimeout(r, POLL_MS));
  }
}
main().catch((e) => { console.error("Bridge agent refused to start: " + e.message); process.exit(1); });

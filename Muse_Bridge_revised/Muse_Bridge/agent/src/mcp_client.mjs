// Persistent stdio MCP client for the existing ae-motion-mcp v2.28.3 server.
// Fixed executable, fixed arguments, fixed environment, no shell. The server
// process is kept alive across jobs and only restarted after a crash.
import { spawn } from "node:child_process";
import fs from "node:fs";
import { BRIDGE_ROOT, MCP_SERVER_PATH } from "./security.mjs";

export class PersistentMcpClient {
  constructor() {
    this.proc = null;
    this.buf = "";
    this.nextId = 1;
    this.waiters = new Map();
    this.serverInfo = null;
    this.stderrTail = [];
  }
  async start() {
    if (this.proc) return this.serverInfo;
    if (!fs.existsSync(MCP_SERVER_PATH)) throw new Error("ae-motion-mcp dist/index.js not found");
    const env = {
      PATH: process.env.PATH ?? "",
      SystemRoot: process.env.SystemRoot ?? "C:\\Windows",
      LOCALAPPDATA: process.env.LOCALAPPDATA ?? "",
      APPDATA: process.env.APPDATA ?? "",
      USERPROFILE: process.env.USERPROFILE ?? "",
      TEMP: process.env.TEMP ?? "",
      AE_MCP_ALLOWED_DIRS: BRIDGE_ROOT,
      AE_MCP_ALLOW_JSX: "0",
      AE_MCP_UPDATE_CHECK: "0",
      AE_MCP_TOOLSETS: "inspect,design,timeline,motion,scene3d",
    };
    // Panel bridge file lives in the main account profile; the runbook grants
    // AE_Bridge read access to that single file and passes its path here.
    if (process.env.AE_MCP_BRIDGE_FILE) env.AE_MCP_BRIDGE_FILE = process.env.AE_MCP_BRIDGE_FILE;
    this.proc = spawn(process.execPath, [MCP_SERVER_PATH], {
      env, shell: false, stdio: ["pipe", "pipe", "pipe"], windowsHide: true,
    });
    this.proc.stdout.on("data", (d) => this.onData(d));
    this.proc.stderr.on("data", (d) => {
      this.stderrTail.push(String(d));
      if (this.stderrTail.length > 20) this.stderrTail.shift();
    });
    this.proc.on("exit", (code) => {
      const err = new Error("MCP server exited with code " + code);
      for (const w of this.waiters.values()) { clearTimeout(w.timer); w.reject(err); }
      this.waiters.clear();
      this.proc = null;
      this.serverInfo = null;
    });
    const hello = await this.request("initialize", {
      protocolVersion: "2025-06-18", capabilities: {},
      clientInfo: { name: "claude-ae-bridge", version: "2.0.0" },
    }, 30000);
    this.notify("notifications/initialized");
    this.serverInfo = hello.serverInfo ?? {};
    if (this.serverInfo.name !== "ae-motion-mcp")
      throw new Error("Unexpected MCP server: " + JSON.stringify(this.serverInfo));
    if (this.serverInfo.version !== "2.28.3")
      throw new Error("Unexpected ae-motion-mcp version: " + this.serverInfo.version);
    return this.serverInfo;
  }
  onData(d) {
    this.buf += d;
    let i;
    while ((i = this.buf.indexOf("\n")) >= 0) {
      const line = this.buf.slice(0, i);
      this.buf = this.buf.slice(i + 1);
      if (!line.trim()) continue;
      let msg;
      try { msg = JSON.parse(line); } catch { continue; }
      if (msg.id !== undefined && this.waiters.has(msg.id)) {
        const w = this.waiters.get(msg.id);
        this.waiters.delete(msg.id);
        clearTimeout(w.timer);
        if (msg.error) w.reject(new Error(JSON.stringify(msg.error)));
        else w.resolve(msg.result);
      }
    }
  }
  request(method, params, timeoutMs) {
    if (!this.proc) return Promise.reject(new Error("MCP client not started"));
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.waiters.delete(id);
        reject(new Error("MCP request timed out: " + method));
      }, timeoutMs);
      this.waiters.set(id, { resolve, reject, timer });
      this.proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    });
  }
  notify(method) {
    if (this.proc) this.proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", method }) + "\n");
  }
  async listTools() {
    const r = await this.request("tools/list", {}, 30000);
    return r.tools ?? [];
  }
  async callTool(name, args, timeoutMs) {
    const r = await this.request("tools/call", { name, arguments: args }, timeoutMs);
    let value = null;
    for (const c of r.content ?? []) {
      if (c.type === "text") { try { value = JSON.parse(c.text); } catch { value = c.text; } }
      if (c.type === "image") throw new Error("Unexpected image result in read-only Phase 2");
    }
    return { isError: !!r.isError, value };
  }
  close() {
    if (!this.proc) return;
    const p = this.proc;
    this.proc = null;
    try { p.stdin.end(); } catch {}
    setTimeout(() => { try { p.kill(); } catch {} }, 2000).unref();
  }
}

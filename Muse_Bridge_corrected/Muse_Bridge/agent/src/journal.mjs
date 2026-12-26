// Append-only execution journal. Every record is flushed to disk before the
// agent proceeds, so a crash leaves an accurate state history.
import fs from "node:fs";
import path from "node:path";

export function appendJournal(journalPath, record) {
  fs.mkdirSync(path.dirname(journalPath), { recursive: true });
  const line = JSON.stringify({ ts: new Date().toISOString(), ...record }) + "\n";
  const fd = fs.openSync(journalPath, "a");
  try {
    fs.writeSync(fd, line);
    fs.fsyncSync(fd);
  } finally { fs.closeSync(fd); }
}
export function readJournal(journalPath) {
  if (!fs.existsSync(journalPath)) return [];
  return fs.readFileSync(journalPath, "utf8")
    .split("\n").filter(Boolean)
    .map((l) => { try { return JSON.parse(l); } catch { return { state: "corrupt_record", raw: l }; } });
}
export function lastState(journalPath) {
  const records = readJournal(journalPath);
  return records.length ? records[records.length - 1].state : null;
}

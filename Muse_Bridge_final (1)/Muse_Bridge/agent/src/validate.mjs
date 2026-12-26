// Hardcoded read-only allowlist and strict argument validation.
// readOnlyHint annotations are never trusted as the security boundary.

export const ALLOWED_TOOLS = Object.freeze([
  "get_project", "get_comp", "get_layer", "list_properties", "get_keyframes",
  "find_effects", "get_text", "find_fonts", "list_markers", "review_motion", "get_camera",
]);

const int = (min, max) => ({ type: "int", min, max });
const num = (min, max) => ({ type: "num", min, max });
const str = (max) => ({ type: "str", max });
const bool = () => ({ type: "bool" });
const enm = (values) => ({ type: "enum", values });
const intArray = (maxItems) => ({ type: "intArray", maxItems });
const strArray = (maxItems, maxLen) => ({ type: "strArray", maxItems, maxLen });

// Explicit permitted parameters per tool. Anything not listed is rejected.
export const ARG_SPECS = Object.freeze({
  get_project: { name: str(200), type: enm(["comp", "footage", "folder"]), limit: int(1, 500), offset: int(0, 100000) },
  get_comp: { comp_id: int(1, 2147483647), name: str(200), kind: enm(["text", "shape", "solid", "footage", "precomp", "null", "adjustment", "camera", "light", "mesh"]), at: num(0, 86400), limit: int(1, 500), offset: int(0, 100000) },
  get_layer: { layer_id: int(1, 2147483647), layer_ids: intArray(100), time: num(0, 86400) },
  list_properties: { layer_id: int(1, 2147483647), group_path: strArray(10, 200), depth: int(1, 6), time: num(0, 86400), all: bool() },
  get_keyframes: { layer_id: int(1, 2147483647), path: strArray(10, 200), limit: int(1, 10000), offset: int(0, 1000000) },
  find_effects: { query: str(200), limit: int(1, 200), offset: int(0, 100000) },
  get_text: { layer_id: int(1, 2147483647), comp_id: int(1, 2147483647), time: num(0, 86400) },
  find_fonts: { query: str(200), limit: int(1, 200), offset: int(0, 100000) },
  list_markers: { comp_id: int(1, 2147483647), layer_id: int(1, 2147483647) },
  review_motion: { comp_id: int(1, 2147483647), layer_id: int(1, 2147483647), start: num(0, 86400), end: num(0, 86400) },
  get_camera: { comp_id: int(1, 2147483647), layer_id: int(1, 2147483647), time: num(0, 86400) },
});

const PATH_LIKE = /(^[a-zA-Z]:[\\/])|(\\\\)|(\.\.[\\/])|(^[\\/])|(https?:\/\/)/;
function checkString(v, max, label) {
  if (typeof v !== "string" || v.length > max) throw new Error(label + " must be a string up to " + max + " chars");
  if (PATH_LIKE.test(v)) throw new Error(label + " contains a path-like or URL value: rejected");
}
function checkValue(spec, v, label) {
  switch (spec.type) {
    case "int":
      if (!Number.isInteger(v) || v < spec.min || v > spec.max) throw new Error(label + " must be an integer in range");
      break;
    case "num":
      if (typeof v !== "number" || !Number.isFinite(v) || v < spec.min || v > spec.max) throw new Error(label + " must be a number in range");
      break;
    case "str": checkString(v, spec.max, label); break;
    case "bool": if (typeof v !== "boolean") throw new Error(label + " must be boolean"); break;
    case "enum": if (!spec.values.includes(v)) throw new Error(label + " is not a permitted value"); break;
    case "intArray":
      if (!Array.isArray(v) || v.length < 1 || v.length > spec.maxItems || !v.every((x) => Number.isInteger(x) && x >= 1))
        throw new Error(label + " must be an array of positive integers");
      break;
    case "strArray":
      if (!Array.isArray(v) || v.length < 1 || v.length > spec.maxItems) throw new Error(label + " must be a non-empty string array");
      v.forEach((x, i) => checkString(x, spec.maxLen, label + "[" + i + "]"));
      break;
    default: throw new Error("Unknown spec for " + label);
  }
}
export function validateToolCall(call) {
  if (!call || typeof call !== "object" || Array.isArray(call)) throw new Error("Tool call must be an object");
  const keys = Object.keys(call).sort();
  const allowed = ["arguments", "call_id", "expected_postconditions", "tool"];
  if (JSON.stringify(keys) !== JSON.stringify(allowed)) throw new Error("Tool call has unknown or missing fields");
  if (!/^[A-Za-z0-9][A-Za-z0-9_-]{2,80}$/.test(call.call_id)) throw new Error("call_id invalid");
  if (!ALLOWED_TOOLS.includes(call.tool)) throw new Error("Tool not in hardcoded allowlist: " + call.tool);
  if (!call.arguments || typeof call.arguments !== "object" || Array.isArray(call.arguments))
    throw new Error("arguments must be an object");
  const spec = ARG_SPECS[call.tool];
  for (const [k, v] of Object.entries(call.arguments)) {
    if (!(k in spec)) throw new Error("Unknown parameter for " + call.tool + ": " + k);
    checkValue(spec[k], v, call.tool + "." + k);
  }
  if (!Array.isArray(call.expected_postconditions) || !call.expected_postconditions.every((x) => typeof x === "string" && x.length <= 500))
    throw new Error("expected_postconditions invalid");
}
export function validateJob(job) {
  if (!job || typeof job !== "object" || Array.isArray(job)) throw new Error("Job must be an object");
  if (job.example_only === true) throw new Error("Example files are never executable jobs");
  const allowed = ["created_at", "example_only", "expected_outputs", "idempotency_key", "job_id", "job_manifest_sha256", "mode", "parent_version", "project_slug", "requested_tools", "schema_version", "timeout_seconds", "tool_calls", "version"];
  for (const k of Object.keys(job)) if (!allowed.includes(k)) throw new Error("Unknown job field: " + k);
  if (job.schema_version !== 1) throw new Error("schema_version must be 1");
  if (!/^[A-Za-z0-9][A-Za-z0-9_-]{7,127}$/.test(job.job_id ?? "")) throw new Error("job_id invalid");
  if (typeof job.idempotency_key !== "string" || job.idempotency_key.length < 16 || job.idempotency_key.length > 128)
    throw new Error("idempotency_key invalid");
  if (!/^[a-z0-9][a-z0-9_-]{1,80}$/.test(job.project_slug ?? "")) throw new Error("project_slug invalid");
  if (!/^v[0-9]{3,}$/.test(job.version ?? "")) throw new Error("version invalid");
  if (job.parent_version !== null && job.parent_version !== undefined && !/^v[0-9]{3,}$/.test(job.parent_version))
    throw new Error("parent_version invalid");
  if (job.mode !== "inspect") throw new Error("Phase 2 mode must be inspect");
  if (!Number.isFinite(Date.parse(job.created_at))) throw new Error("created_at invalid");
  if (!Array.isArray(job.requested_tools) || job.requested_tools.length < 1) throw new Error("requested_tools invalid");
  for (const t of job.requested_tools) if (!ALLOWED_TOOLS.includes(t)) throw new Error("Requested tool not allowed: " + t);
  if (!Array.isArray(job.tool_calls) || job.tool_calls.length < 1 || job.tool_calls.length > 100)
    throw new Error("tool_calls invalid");
  const callIds = new Set();
  for (const call of job.tool_calls) {
    validateToolCall(call);
    if (callIds.has(call.call_id)) throw new Error("Duplicate call_id: " + call.call_id);
    callIds.add(call.call_id);
    if (!job.requested_tools.includes(call.tool)) throw new Error("Tool call not in requested_tools: " + call.tool);
  }
  if (!Array.isArray(job.expected_outputs) || !job.expected_outputs.every((x) => typeof x === "string" && x.length <= 200 && !PATH_LIKE.test(x)))
    throw new Error("expected_outputs invalid");
  if (!Number.isInteger(job.timeout_seconds) || job.timeout_seconds < 5 || job.timeout_seconds > 300)
    throw new Error("timeout_seconds invalid");
  if (!/^[a-f0-9]{64}$/.test(job.job_manifest_sha256 ?? "")) throw new Error("job_manifest_sha256 invalid");
}
export function validateApprovalShape(a) {
  if (!a || typeof a !== "object" || Array.isArray(a)) throw new Error("Approval must be an object");
  if (a.example_only === true) throw new Error("Example approvals are never valid");
  const allowed = ["approval_id", "approved_at", "approved_tools", "example_only", "expires_at", "job_id", "job_manifest_sha256", "nonce", "schema_version", "signature", "signature_algorithm"];
  for (const k of Object.keys(a)) if (!allowed.includes(k)) throw new Error("Unknown approval field: " + k);
  if (a.schema_version !== 1) throw new Error("approval schema_version must be 1");
  if (a.signature_algorithm !== "HMAC-SHA256") throw new Error("signature_algorithm must be HMAC-SHA256");
  if (!/^[a-f0-9]{64}$/.test(a.signature ?? "")) throw new Error("signature invalid");
  if (!/^[a-f0-9]{64}$/.test(a.job_manifest_sha256 ?? "")) throw new Error("approval manifest hash invalid");
  if (typeof a.nonce !== "string" || a.nonce.length < 32 || a.nonce.length > 128) throw new Error("nonce invalid");
  if (!Array.isArray(a.approved_tools) || a.approved_tools.length < 1) throw new Error("approved_tools invalid");
  for (const t of a.approved_tools) if (!ALLOWED_TOOLS.includes(t)) throw new Error("Approved tool not allowed: " + t);
}

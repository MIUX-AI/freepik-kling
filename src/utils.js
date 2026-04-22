import crypto from "crypto";

export function hashText(input) {
  return crypto.createHash("sha256").update(String(input || "")).digest("hex");
}

export function maskApiKey(apiKey) {
  if (!apiKey) return "";
  const trimmed = apiKey.trim();
  if (trimmed.length <= 8) return `${trimmed.slice(0, 2)}***${trimmed.slice(-2)}`;
  return `${trimmed.slice(0, 4)}...${trimmed.slice(-4)}`;
}

export function encryptText(plain) {
  const secret = crypto
    .createHash("sha256")
    .update(process.env.DATABASE_URL || "local-dev-secret")
    .digest();

  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", secret, iv);
  const encrypted = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();

  return Buffer.concat([iv, tag, encrypted]).toString("base64");
}

export function decryptText(ciphertext) {
  const secret = crypto
    .createHash("sha256")
    .update(process.env.DATABASE_URL || "local-dev-secret")
    .digest();

  const buf = Buffer.from(ciphertext, "base64");
  const iv = buf.subarray(0, 12);
  const tag = buf.subarray(12, 28);
  const encrypted = buf.subarray(28);

  const decipher = crypto.createDecipheriv("aes-256-gcm", secret, iv);
  decipher.setAuthTag(tag);

  return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString("utf8");
}

export function safeJsonParse(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

export function nowPlusMs(ms) {
  return new Date(Date.now() + ms);
}

export function pickDeep(input, paths = []) {
  for (const path of paths) {
    const parts = path.split(".");
    let current = input;
    let ok = true;
    for (const part of parts) {
      if (current == null || !(part in current)) {
        ok = false;
        break;
      }
      current = current[part];
    }
    if (ok && current != null) return current;
  }
  return undefined;
}

export function normalizeRemoteStatus(payload) {
  const raw =
    pickDeep(payload, [
      "status",
      "data.status",
      "task_status",
      "data.task_status",
      "task.state",
      "data.task.state",
      "state"
    ]) || "";

  return String(raw).toLowerCase();
}

export function extractTaskId(payload) {
  return (
    pickDeep(payload, [
      "task_id",
      "data.task_id",
      "id",
      "data.id",
      "task.id",
      "data.task.id"
    ]) || null
  );
}

export function extractResultUrl(payload) {
  const direct =
    pickDeep(payload, [
      "result_url",
      "data.result_url",
      "video_url",
      "data.video_url",
      "data.url",
      "url"
    ]) || null;

  if (direct) return direct;

  const assets =
    pickDeep(payload, ["data.assets", "assets", "data.result.assets", "result.assets"]) || [];

  if (Array.isArray(assets)) {
    const found = assets.find((item) => item?.url || item?.video_url || item?.download_url);
    if (found) return found.url || found.video_url || found.download_url || null;
  }

  const generated =
    pickDeep(payload, ["generated", "data.generated", "result.generated", "data.result.generated"]) || [];

  if (Array.isArray(generated)) {
    const first = generated.find((item) => typeof item === "string" || item?.url || item?.video_url || item?.download_url);
    if (typeof first === "string") return first;
    if (first) return first.url || first.video_url || first.download_url || null;
  }

  return null;
}

export function normalizeTaskStatus(remoteStatus) {
  const s = String(remoteStatus || "").toLowerCase();

  if (!s) return "PROCESSING";
  if (["queued", "submitted", "created", "pending", "new"].includes(s)) return "SUBMITTED";
  if (["running", "processing", "in_progress", "working", "progress"].includes(s)) return "PROCESSING";
  if (["completed", "succeeded", "success", "done", "finished"].includes(s)) return "COMPLETED";
  if (["failed", "error", "cancelled", "canceled", "rejected"].includes(s)) return "FAILED";
  return "PROCESSING";
}

export function keyStatusFromHttp({ statusCode, bodyText = "" }) {
  const text = bodyText.toLowerCase();

  if (statusCode === 401 || statusCode === 403) return "INVALID";
  if (statusCode === 429) return "RATE_LIMITED";
  if (statusCode === 402 || /credit|quota|insufficient|payment required|out of credits/.test(text)) {
    return "LIKELY_EXHAUSTED";
  }
  if (statusCode >= 200 && statusCode < 300) return "HEALTHY";
  return "UNKNOWN";
}

export function generateLabel(index) {
  return `FP-KEY-${String(index).padStart(3, "0")}`;
}

export function sanitizeTask(task) {
  return {
    ...task,
    requestPayload: task.requestPayload || null,
    createResponsePayload: task.createResponsePayload || null,
    syncResponsePayload: task.syncResponsePayload || null,
    resultExpiresAt: task.resultExpiresAt || null,
    resultDeletedAt: task.resultDeletedAt || null
  };
}

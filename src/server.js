import express from "express";
import cors from "cors";
import morgan from "morgan";
import crypto from "crypto";
import path from "path";
import { fileURLToPath } from "url";
import { prisma } from "./db.js";
import { config } from "./config.js";
import { createMotionTask, getMotionTask } from "./freepik.js";
import { listCandidateKeys, markKeyFailure, markKeySuccess, testAllKeys, testSingleKey } from "./pool.js";
import {
  decryptText,
  encryptText,
  extractResultUrl,
  extractTaskId,
  generateLabel,
  hashText,
  maskApiKey,
  normalizeRemoteStatus,
  normalizeTaskStatus,
  sanitizeTask,
  keyStatusFromHttp
} from "./utils.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const publicDir = path.join(__dirname, "..", "public");

const app = express();
app.use(cors());
app.use(express.json({ limit: "50mb", verify: (req, _res, buf) => { req.rawBody = buf.toString("utf8"); } }));
app.use(morgan("dev"));

function normalizePublicUrl(url) {
  const value = String(url || "").trim();
  if (!value) return value;
  if (value.startsWith("http://tmpfiles.org/")) return value.replace("http://", "https://");
  return value;
}

function parseOptionalDate(value) {
  if (!value) return null;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return null;
  return date;
}

function isUserAccessActive(user, now = new Date()) {
  if (!user?.isEnabled) return false;
  if (user.accessStartsAt && new Date(user.accessStartsAt).getTime() > now.getTime()) return false;
  if (user.accessEndsAt && new Date(user.accessEndsAt).getTime() < now.getTime()) return false;
  return true;
}

function resultExpiryFromNow() {
  return new Date(Date.now() + config.resultUrlTtlMs);
}

function extractExpiryFromResultUrl(url) {
  const value = String(url || "");
  const match = value.match(/exp=(\d{10,})/);
  if (!match) return null;
  const timestamp = Number(match[1]);
  if (!Number.isFinite(timestamp)) return null;
  return new Date(timestamp * 1000);
}

function deriveResultInfo(task) {
  const fallbackUrl = normalizePublicUrl(
    task?.resultUrl ||
    extractResultUrl(task?.syncResponsePayload) ||
    extractResultUrl(task?.createResponsePayload)
  );
  const expiresAt = task?.resultExpiresAt || extractExpiryFromResultUrl(fallbackUrl);
  return { fallbackUrl, expiresAt };
}

function serializeKey(key) {
  if (!key) return null;
  return { ...key, apiKeyCiphertext: undefined };
}

function serializeUser(user) {
  if (!user) return null;
  return {
    id: user.id,
    name: user.name,
    accessKeyMasked: user.accessKeyMasked,
    isEnabled: user.isEnabled,
    accessStartsAt: user.accessStartsAt,
    accessEndsAt: user.accessEndsAt,
    notes: user.notes,
    lastLoginAt: user.lastLoginAt,
    createdAt: user.createdAt,
    updatedAt: user.updatedAt,
    taskCount: user._count?.tasks ?? user.taskCount ?? 0,
    isActiveNow: isUserAccessActive(user)
  };
}

function serializeTask(task) {
  const clean = sanitizeTask(task);
  const now = Date.now();
  const derived = deriveResultInfo(clean);
  const effectiveResultUrl = derived.fallbackUrl;
  const effectiveExpiry = derived.expiresAt;
  const expired = effectiveExpiry ? new Date(effectiveExpiry).getTime() <= now : false;
  return {
    ...clean,
    selectedKey: serializeKey(clean.selectedKey),
    owner: serializeUser(clean.owner),
    resultUrl: expired ? null : effectiveResultUrl,
    resultExpiresAt: effectiveExpiry,
    resultExpired: Boolean(clean.resultDeletedAt || expired),
    resultAvailable: Boolean(effectiveResultUrl && !expired)
  };
}

function buildWebhookUrl() {
  if (!config.appBaseUrl) return null;
  return `${config.appBaseUrl}/api/webhooks/freepik`;
}

function classifyCreateError(error) {
  const status = error?.status || 500;
  const bodyText = error?.bodyText || error?.message || "Task create failed";
  const keyStatus = keyStatusFromHttp({ statusCode: status, bodyText });
  const lowered = bodyText.toLowerCase();
  const nonRetriable =
    /invalid_params|only https urls are allowed|body\.image_url|body\.video_url|must be a valid url|required/.test(lowered);

  return { status, bodyText, keyStatus, nonRetriable };
}

async function findSessionByKey(key, { touchLogin = false } = {}) {
  const value = String(key || "").trim();
  if (!value) return null;

  if ((config.adminKey && value === config.adminKey) || (config.adminPass && value === config.adminPass)) {
    return {
      role: "admin",
      isAdmin: true,
      name: "Administrator",
      user: null
    };
  }

  const accessKeyHash = hashText(value);
  const user = await prisma.panelUser.findUnique({ where: { accessKeyHash } });
  if (!user || !isUserAccessActive(user)) return null;

  if (touchLogin) {
    await prisma.panelUser.update({
      where: { id: user.id },
      data: { lastLoginAt: new Date() }
    });
  }

  return {
    role: "user",
    isAdmin: false,
    name: user.name,
    user
  };
}

async function requireApiKeyAuth(req, res, next) {
  try {
    if (req.path === "/webhooks/freepik") return next();

    const key = req.headers["x-access-key"] || req.query.access_key || "";
    if (!key) return res.status(401).json({ ok: false, error: "Access key required" });

    const session = await findSessionByKey(key, { touchLogin: false });
    if (!session) return res.status(401).json({ ok: false, error: "Invalid or expired access key" });

    req.auth = session;
    next();
  } catch (error) {
    next(error);
  }
}

function requireAdmin(req, res, next) {
  if (!req.auth?.isAdmin) return res.status(403).json({ ok: false, error: "Admin access required" });
  next();
}

function taskAccessWhere(auth) {
  if (auth?.isAdmin) return {};
  return { ownerId: auth?.user?.id || "__no_user__" };
}

async function syncSingleTask(task) {
  if (!task?.freepikTaskId || !task?.selectedKeyId) return serializeTask(task);
  const key = await prisma.apiKey.findUnique({ where: { id: task.selectedKeyId } });
  if (!key) return serializeTask(task);

  const apiKey = decryptText(key.apiKeyCiphertext);
  try {
    const response = await getMotionTask({ apiKey, tier: task.tier, taskId: task.freepikTaskId });
    const payload = response.data;
    const remoteStatus = normalizeRemoteStatus(payload);
    const status = normalizeTaskStatus(remoteStatus);
    const resultUrl = normalizePublicUrl(extractResultUrl(payload));
    const completedAt = status === "COMPLETED" ? (task.completedAt || new Date()) : task.completedAt;
    const resultExpiresAt = resultUrl ? resultExpiryFromNow() : task.resultExpiresAt;

    await markKeySuccess(key.id);

    const updated = await prisma.videoTask.update({
      where: { id: task.id },
      data: {
        remoteStatus: remoteStatus || task.remoteStatus,
        status,
        resultUrl: resultUrl || task.resultUrl,
        resultExpiresAt,
        resultDeletedAt: resultUrl ? null : task.resultDeletedAt,
        syncResponsePayload: resultUrl ? payload : payload,
        errorMessage: status === "FAILED" ? JSON.stringify(payload).slice(0, 2000) : null,
        completedAt
      },
      include: { selectedKey: true, owner: true }
    });

    return serializeTask(updated);
  } catch (error) {
    const bodyText = error.bodyText || error.message || "Sync failed";
    await markKeyFailure(key.id, error.status || 500, bodyText);
    const updated = await prisma.videoTask.update({
      where: { id: task.id },
      data: { errorMessage: bodyText.slice(0, 2000) },
      include: { selectedKey: true, owner: true }
    });
    return serializeTask(updated);
  }
}

async function syncPendingTasks() {
  const tasks = await prisma.videoTask.findMany({
    where: {
      status: { in: ["SUBMITTED", "PROCESSING", "PENDING"] },
      freepikTaskId: { not: null }
    },
    orderBy: { updatedAt: "asc" },
    take: config.syncBatchSize,
    include: { selectedKey: true, owner: true }
  });

  for (const task of tasks) {
    await syncSingleTask(task);
  }
}

async function purgeExpiredResults() {
  const expired = await prisma.videoTask.findMany({
    where: {
      resultUrl: { not: null },
      resultExpiresAt: { lte: new Date() }
    },
    select: { id: true }
  });

  for (const task of expired) {
    await prisma.videoTask.update({
      where: { id: task.id },
      data: {
        resultUrl: null,
        syncResponsePayload: null,
        resultDeletedAt: new Date()
      }
    });
  }
}

async function backfillStoredResultUrls() {
  const candidates = await prisma.videoTask.findMany({
    where: {
      status: "COMPLETED",
      resultUrl: null,
      syncResponsePayload: { not: null }
    },
    take: 25
  });

  for (const task of candidates) {
    const derived = deriveResultInfo(task);
    if (!derived.fallbackUrl) continue;
    await prisma.videoTask.update({
      where: { id: task.id },
      data: {
        resultUrl: derived.fallbackUrl,
        resultExpiresAt: derived.expiresAt || resultExpiryFromNow(),
        resultDeletedAt: null
      }
    });
  }
}

setInterval(() => syncPendingTasks().catch((err) => console.error("[syncPendingTasks]", err)), config.pollIntervalMs);
setInterval(() => purgeExpiredResults().catch((err) => console.error("[purgeExpiredResults]", err)), config.cleanupIntervalMs);
setInterval(() => backfillStoredResultUrls().catch((err) => console.error("[backfillStoredResultUrls]", err)), config.cleanupIntervalMs);

app.post("/api/auth/validate", async (req, res) => {
  const { key } = req.body || {};
  if (!key) return res.status(400).json({ ok: false, error: "Key required" });

  const session = await findSessionByKey(key, { touchLogin: true });
  if (!session) return res.status(401).json({ ok: false, error: "Invalid or expired access key" });

  res.json({
    ok: true,
    role: session.role,
    name: session.name,
    user: serializeUser(session.user),
    adminUnlocked: session.isAdmin
  });
});

app.use("/api", requireApiKeyAuth);
app.use(express.static(publicDir));

app.post("/api/upload", async (req, res) => {
  try {
    const { filename, mimeType, data } = req.body || {};
    if (!data || !filename) return res.status(400).json({ ok: false, error: "filename and data required" });

    const buffer = Buffer.from(data, "base64");
    const boundary = `----FormBoundary${crypto.randomBytes(8).toString("hex")}`;
    const bodyParts = [
      Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${filename}"\r\nContent-Type: ${mimeType || "application/octet-stream"}\r\n\r\n`),
      buffer,
      Buffer.from(`\r\n--${boundary}--\r\n`)
    ];
    const formBody = Buffer.concat(bodyParts);

    const response = await fetch("https://tmpfiles.org/api/v1/upload", {
      method: "POST",
      headers: {
        "Content-Type": `multipart/form-data; boundary=${boundary}`,
        "Content-Length": String(formBody.length)
      },
      body: formBody
    });

    if (!response.ok) {
      const errText = await response.text();
      return res.status(500).json({ ok: false, error: `Upload failed: ${response.status} ${errText}` });
    }

    const result = await response.json();
    if (result?.status !== "success" || !result?.data?.url) {
      return res.status(500).json({ ok: false, error: "Upload failed: unexpected response", raw: result });
    }

    const rawUrl = normalizePublicUrl(result.data.url);
    const directUrl = rawUrl.replace("tmpfiles.org/", "tmpfiles.org/dl/");
    return res.json({ ok: true, url: directUrl, originalUrl: rawUrl });
  } catch (err) {
    console.error("[upload]", err);
    return res.status(500).json({ ok: false, error: err.message });
  }
});

app.get("/api/session", async (req, res) => {
  res.json({
    ok: true,
    session: {
      role: req.auth.role,
      name: req.auth.name,
      user: serializeUser(req.auth.user)
    }
  });
});

app.get("/api/health", async (_req, res) => {
  const [keyCount, taskCount, userCount] = await Promise.all([
    prisma.apiKey.count(),
    prisma.videoTask.count(),
    prisma.panelUser.count()
  ]);

  res.json({ ok: true, now: new Date().toISOString(), keyCount, taskCount, userCount });
});

app.get("/api/dashboard", async (req, res) => {
  if (req.auth.isAdmin) {
    const [keys, tasks, users] = await Promise.all([
      prisma.apiKey.findMany({ orderBy: { createdAt: "desc" } }),
      prisma.videoTask.findMany({ include: { selectedKey: true, owner: true }, orderBy: { createdAt: "desc" }, take: 100 }),
      prisma.panelUser.findMany({ include: { _count: { select: { tasks: true } } }, orderBy: { createdAt: "desc" } })
    ]);

    const summary = {
      keys: {
        total: keys.length,
        healthy: keys.filter((k) => k.status === "HEALTHY").length,
        cooldown: keys.filter((k) => k.status === "COOLDOWN").length,
        invalid: keys.filter((k) => k.status === "INVALID").length,
        likelyExhausted: keys.filter((k) => k.status === "LIKELY_EXHAUSTED").length,
        unknown: keys.filter((k) => k.status === "UNKNOWN").length,
        rateLimited: keys.filter((k) => k.status === "RATE_LIMITED").length
      },
      tasks: {
        total: tasks.length,
        active: tasks.filter((t) => ["PENDING", "SUBMITTED", "PROCESSING"].includes(t.status)).length,
        completed: tasks.filter((t) => t.status === "COMPLETED").length,
        failed: tasks.filter((t) => t.status === "FAILED").length
      },
      users: {
        total: users.length,
        active: users.filter((user) => isUserAccessActive(user)).length
      }
    };

    return res.json({
      session: { role: "admin", name: req.auth.name, user: null },
      summary,
      keys: keys.map(serializeKey),
      users: users.map(serializeUser),
      tasks: tasks.map(serializeTask)
    });
  }

  const tasks = await prisma.videoTask.findMany({
    where: { ownerId: req.auth.user.id },
    include: { selectedKey: true, owner: true },
    orderBy: { createdAt: "desc" },
    take: 100
  });

  const summary = {
    tasks: {
      total: tasks.length,
      active: tasks.filter((t) => ["PENDING", "SUBMITTED", "PROCESSING"].includes(t.status)).length,
      completed: tasks.filter((t) => t.status === "COMPLETED").length,
      failed: tasks.filter((t) => t.status === "FAILED").length
    }
  };

  res.json({
    session: { role: "user", name: req.auth.name, user: serializeUser(req.auth.user) },
    summary,
    tasks: tasks.map(serializeTask),
    resultUrlTtlMs: config.resultUrlTtlMs
  });
});

app.get("/api/tasks", async (req, res) => {
  const tasks = await prisma.videoTask.findMany({
    where: taskAccessWhere(req.auth),
    include: { selectedKey: true, owner: true },
    orderBy: { createdAt: "desc" },
    take: 100
  });
  res.json(tasks.map(serializeTask));
});

app.post("/api/tasks", async (req, res) => {
  const {
    title,
    tier = "PRO",
    image_url,
    video_url,
    prompt = "",
    character_orientation = "VIDEO",
    cfg_scale = 0.5,
    useInternalWebhook = true
  } = req.body || {};

  const normalizedImageUrl = normalizePublicUrl(image_url);
  const normalizedVideoUrl = normalizePublicUrl(video_url);
  if (!normalizedImageUrl || !normalizedVideoUrl) {
    return res.status(400).json({ ok: false, error: "image_url dan video_url wajib diisi." });
  }
  if (!/^https:\/\//i.test(normalizedImageUrl) || !/^https:\/\//i.test(normalizedVideoUrl)) {
    return res.status(400).json({ ok: false, error: "image_url dan video_url harus memakai HTTPS public URL." });
  }

  const candidates = await listCandidateKeys();
  if (!candidates.length) {
    return res.status(400).json({ ok: false, error: "Tidak ada API key aktif yang siap dipakai." });
  }

  const payload = {
    image_url: normalizedImageUrl,
    video_url: normalizedVideoUrl,
    prompt: prompt || undefined,
    character_orientation: String(character_orientation).toLowerCase() === "image" ? "image" : "video",
    cfg_scale: Number(cfg_scale)
  };
  const webhookUrl = useInternalWebhook && req.auth.isAdmin ? buildWebhookUrl() : null;
  if (webhookUrl) payload.webhook_url = webhookUrl;

  const task = await prisma.videoTask.create({
    data: {
      title: title || null,
      tier: String(tier).toUpperCase() === "STD" ? "STD" : "PRO",
      imageUrl: normalizedImageUrl,
      videoUrl: normalizedVideoUrl,
      prompt: prompt || null,
      characterOrientation: String(character_orientation).toUpperCase() === "IMAGE" ? "IMAGE" : "VIDEO",
      cfgScale: Number(cfg_scale),
      webhookEnabled: Boolean(webhookUrl),
      ownerId: req.auth.user?.id || null,
      requestPayload: payload,
      status: "PENDING"
    },
    include: { selectedKey: true, owner: true }
  });

  let lastFailure = "Task create failed";
  const attemptErrors = [];

  for (const candidate of candidates) {
    await prisma.videoTask.update({
      where: { id: task.id },
      data: { selectedKeyId: candidate.id }
    });

    try {
      const response = await createMotionTask({ apiKey: candidate.plainApiKey, tier: task.tier, payload });
      const data = response.data;
      const freepikTaskId = extractTaskId(data);
      const remoteStatus = normalizeRemoteStatus(data);
      const status = freepikTaskId ? "SUBMITTED" : "PROCESSING";
      await markKeySuccess(candidate.id);

      const updated = await prisma.videoTask.update({
        where: { id: task.id },
        data: {
          selectedKeyId: candidate.id,
          freepikTaskId,
          remoteStatus: remoteStatus || "submitted",
          status,
          createResponsePayload: data,
          errorMessage: null
        },
        include: { selectedKey: true, owner: true }
      });

      return res.json({ ok: true, task: serializeTask(updated) });
    } catch (error) {
      const details = classifyCreateError(error);
      lastFailure = details.bodyText;
      attemptErrors.push(`${candidate.label || candidate.apiKeyMasked}: ${details.bodyText.slice(0, 200)}`);
      await markKeyFailure(candidate.id, details.status, details.bodyText);

      if (details.nonRetriable) {
        break;
      }
    }
  }

  const updated = await prisma.videoTask.update({
    where: { id: task.id },
    data: {
      status: "FAILED",
      errorMessage: attemptErrors.length > 1 ? attemptErrors.join(" | ").slice(0, 2000) : lastFailure.slice(0, 2000)
    },
    include: { selectedKey: true, owner: true }
  });

  return res.status(500).json({ ok: false, error: lastFailure, task: serializeTask(updated) });
});

app.post("/api/tasks/:id/sync", requireAdmin, async (req, res) => {
  const task = await prisma.videoTask.findUnique({
    where: { id: req.params.id },
    include: { selectedKey: true, owner: true }
  });
  if (!task) return res.status(404).json({ ok: false, error: "Task not found" });

  const updated = await syncSingleTask(task);
  res.json({ ok: true, task: updated });
});

app.post("/api/tasks/sync-all", requireAdmin, async (_req, res) => {
  await syncPendingTasks();
  res.json({ ok: true });
});

app.get("/api/keys", requireAdmin, async (_req, res) => {
  const keys = await prisma.apiKey.findMany({ orderBy: { createdAt: "desc" } });
  res.json(keys.map(serializeKey));
});

app.post("/api/keys/import", requireAdmin, async (req, res) => {
  const raw = String(req.body.rawKeys || "");
  const labels = String(req.body.labels || "");
  const rows = raw.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  const labelRows = labels.split(/\r?\n/).map((line) => line.trim());
  const created = [];
  let baseIndex = (await prisma.apiKey.count()) + 1;

  for (let i = 0; i < rows.length; i++) {
    const apiKey = rows[i];
    const masked = maskApiKey(apiKey);
    const label = labelRows[i] || generateLabel(baseIndex++);
    const encrypted = encryptText(apiKey);
    const existing = await prisma.apiKey.findFirst({ where: { apiKeyMasked: masked } });
    if (existing) continue;
    const item = await prisma.apiKey.create({
      data: { label, apiKeyMasked: masked, apiKeyCiphertext: encrypted }
    });
    created.push(serializeKey(item));
  }

  res.json({ ok: true, createdCount: created.length, created });
});

app.post("/api/keys/test-all", requireAdmin, async (_req, res) => {
  const results = await testAllKeys({ concurrency: 5, tier: "PRO" });
  res.json({ ok: true, results });
});

app.post("/api/keys/:id/test", requireAdmin, async (req, res) => {
  const key = await prisma.apiKey.findUnique({ where: { id: req.params.id } });
  if (!key) return res.status(404).json({ ok: false, error: "Key not found" });
  const result = await testSingleKey(key, "PRO");
  res.json({ ok: true, result });
});

app.patch("/api/keys/:id/toggle", requireAdmin, async (req, res) => {
  const key = await prisma.apiKey.findUnique({ where: { id: req.params.id } });
  if (!key) return res.status(404).json({ ok: false, error: "Key not found" });

  const updated = await prisma.apiKey.update({
    where: { id: req.params.id },
    data: { isEnabled: !key.isEnabled }
  });
  res.json({ ok: true, key: serializeKey(updated) });
});

app.delete("/api/keys/:id", requireAdmin, async (req, res) => {
  await prisma.apiKey.delete({ where: { id: req.params.id } });
  res.json({ ok: true });
});

app.get("/api/admin/users", requireAdmin, async (_req, res) => {
  const users = await prisma.panelUser.findMany({
    include: { _count: { select: { tasks: true } } },
    orderBy: { createdAt: "desc" }
  });
  res.json(users.map(serializeUser));
});

app.post("/api/admin/users", requireAdmin, async (req, res) => {
  const { name, accessKey, accessStartsAt, accessEndsAt, notes = "", isEnabled = true } = req.body || {};
  if (!name || !accessKey) {
    return res.status(400).json({ ok: false, error: "name dan accessKey wajib diisi." });
  }

  const accessKeyHash = hashText(accessKey);
  const existing = await prisma.panelUser.findUnique({ where: { accessKeyHash } });
  if (existing) {
    return res.status(409).json({ ok: false, error: "Access key sudah dipakai user lain." });
  }

  const created = await prisma.panelUser.create({
    data: {
      name: String(name).trim(),
      accessKeyHash,
      accessKeyMasked: maskApiKey(accessKey),
      accessKeyCiphertext: encryptText(accessKey),
      accessStartsAt: parseOptionalDate(accessStartsAt),
      accessEndsAt: parseOptionalDate(accessEndsAt),
      notes: String(notes || "").trim() || null,
      isEnabled: Boolean(isEnabled)
    }
  });

  res.json({ ok: true, user: serializeUser(created) });
});

app.patch("/api/admin/users/:id", requireAdmin, async (req, res) => {
  const existing = await prisma.panelUser.findUnique({ where: { id: req.params.id } });
  if (!existing) return res.status(404).json({ ok: false, error: "User not found" });

  const { name, accessKey, accessStartsAt, accessEndsAt, notes, isEnabled } = req.body || {};
  const data = {
    name: name != null ? String(name).trim() : existing.name,
    accessStartsAt: accessStartsAt !== undefined ? parseOptionalDate(accessStartsAt) : existing.accessStartsAt,
    accessEndsAt: accessEndsAt !== undefined ? parseOptionalDate(accessEndsAt) : existing.accessEndsAt,
    notes: notes !== undefined ? (String(notes || "").trim() || null) : existing.notes,
    isEnabled: isEnabled !== undefined ? Boolean(isEnabled) : existing.isEnabled
  };

  if (accessKey) {
    const accessKeyHash = hashText(accessKey);
    const conflict = await prisma.panelUser.findFirst({
      where: { accessKeyHash, id: { not: req.params.id } }
    });
    if (conflict) {
      return res.status(409).json({ ok: false, error: "Access key sudah dipakai user lain." });
    }
    data.accessKeyHash = accessKeyHash;
    data.accessKeyMasked = maskApiKey(accessKey);
    data.accessKeyCiphertext = encryptText(accessKey);
  }

  const updated = await prisma.panelUser.update({
    where: { id: req.params.id },
    data
  });

  res.json({ ok: true, user: serializeUser(updated) });
});

app.delete("/api/admin/users/:id", requireAdmin, async (req, res) => {
  await prisma.panelUser.delete({ where: { id: req.params.id } });
  res.json({ ok: true });
});

app.post("/api/webhooks/freepik", async (req, res) => {
  try {
    if (config.webhookSecret) {
      const webhookId = req.headers["webhook-id"];
      const webhookTimestamp = req.headers["webhook-timestamp"];
      const signatureHeader = String(req.headers["webhook-signature"] || "");
      const contentToSign = `${webhookId}.${webhookTimestamp}.${req.rawBody || ""}`;
      const generatedSignature = crypto
        .createHmac("sha256", Buffer.from(config.webhookSecret, "utf8"))
        .update(contentToSign)
        .digest("base64");
      const signatures = signatureHeader.split(" ").filter(Boolean);
      const valid = signatures.some((part) => part.split(",")[1] === generatedSignature);
      if (!valid) return res.status(401).json({ ok: false, error: "Invalid webhook signature" });
    }

    const payload = req.body || {};
    const freepikTaskId = extractTaskId(payload);
    if (!freepikTaskId) return res.json({ ok: true, ignored: true, reason: "No task id found" });

    const task = await prisma.videoTask.findFirst({
      where: { freepikTaskId },
      include: { selectedKey: true, owner: true }
    });
    if (!task) return res.json({ ok: true, ignored: true, reason: "Task not found in database" });

    const remoteStatus = normalizeRemoteStatus(payload);
    const status = normalizeTaskStatus(remoteStatus);
    const resultUrl = normalizePublicUrl(extractResultUrl(payload));
    await prisma.videoTask.update({
      where: { id: task.id },
      data: {
        remoteStatus: remoteStatus || task.remoteStatus,
        status,
        syncResponsePayload: resultUrl ? payload : payload,
        resultUrl: resultUrl || task.resultUrl,
        resultExpiresAt: resultUrl ? resultExpiryFromNow() : task.resultExpiresAt,
        resultDeletedAt: resultUrl ? null : task.resultDeletedAt,
        completedAt: status === "COMPLETED" ? (task.completedAt || new Date()) : task.completedAt,
        errorMessage: status === "FAILED" ? JSON.stringify(payload).slice(0, 2000) : task.errorMessage
      }
    });

    res.json({ ok: true });
  } catch (error) {
    console.error("[webhook]", error);
    res.status(500).json({ ok: false, error: error.message });
  }
});

app.get("*", (_req, res) => res.sendFile(path.join(publicDir, "index.html")));

app.listen(config.port, async () => {
  console.log(`[freepik-kling-panel] running on http://0.0.0.0:${config.port}`);
});

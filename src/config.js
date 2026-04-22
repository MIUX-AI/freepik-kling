import dotenv from "dotenv";

dotenv.config();

export const config = {
  port: Number(process.env.PORT || 3000),
  databaseUrl: process.env.DATABASE_URL,
  appBaseUrl: (process.env.APP_BASE_URL || "").replace(/\/$/, ""),
  webhookSecret: process.env.FREEPIK_WEBHOOK_SECRET || "",
  pollIntervalMs: Number(process.env.POLL_INTERVAL_MS || 25000),
  syncBatchSize: Number(process.env.SYNC_BATCH_SIZE || 10),
  keyCooldownMs: Number(process.env.KEY_COOLDOWN_MS || 300000),
  requestTimeoutMs: Number(process.env.REQUEST_TIMEOUT_MS || 120000),
  resultUrlTtlMs: Number(process.env.RESULT_URL_TTL_MS || 3600000),
  cleanupIntervalMs: Number(process.env.CLEANUP_INTERVAL_MS || 60000),
  adminUser: process.env.ADMIN_USER || "",
  adminPass: process.env.ADMIN_PASS || "",
  adminKey: process.env.ADMIN_KEY || ""
};

if (!config.databaseUrl) {
  console.warn("[WARN] DATABASE_URL belum diisi.");
}

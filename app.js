"use strict";

const express = require("express");
const crypto = require("crypto");
const store = require("./neonStore");
const { createOfflineAccess } = require("./offlineAccess");
const {
  corsGuard,
  loadSecurityConfig,
  rateLimit,
  securityHeaders
} = require("./security");

const app = express();
const security = loadSecurityConfig({
  secretNames: ["OFFLINE_SIGNING_SECRET"],
  serviceName: "API Offline Vercel"
});
const SECRET = security.secret;
const offlineAccess = createOfflineAccess({ secret: SECRET });
const PUBLIC_URL = String(process.env.API_PUBLIC_URL || "").trim().replace(/\/$/, "");
if (security.isProduction && PUBLIC_URL && !/^https:\/\//i.test(PUBLIC_URL)) {
  throw new Error("[Security] API_PUBLIC_URL production wajib menggunakan HTTPS.");
}

app.set("trust proxy", 1);
app.disable("x-powered-by");
app.use(securityHeaders);
app.use(corsGuard(security.origins));
app.use(express.json({ limit: "5mb" }));
app.use(express.urlencoded({ extended: true, limit: "5mb" }));

// Rate limiter ini hanya abuse guard per-function instance. State penting aplikasi
// tidak bergantung kepadanya; seluruh state Sociabuzz ada di Neon.
app.use("/api", rateLimit({ windowMs: 5 * 60_000, max: 600, name: "api" }));
app.use("/webhook", rateLimit({ windowMs: 60_000, max: 240, name: "webhook" }));

const asyncRoute = (handler) => (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next);
const tokenHash = (token) => crypto.createHash("sha256").update(String(token || "")).digest("hex");
const safeId = (value) => String(value || "").replace(/[^a-zA-Z0-9_.:@-]/g, "").slice(0, 64) || "-";

function authToken(req) {
  return String(req.headers.authorization || "").replace(/^Bearer\s+/i, "").trim();
}

function stableWebhookKey(userId) {
  return crypto.createHmac("sha256", SECRET)
    .update(`sociabuzz-webhook:${String(userId || "")}`)
    .digest("hex")
    .slice(0, 48);
}

// Token login akun Eliana (server lisensi) tidak dikenal di sini. Baris database
// hanya dibuat oleh /register yang dibatasi per IP, bukan oleh route lain.
const requireSociabuzzAuth = asyncRoute(async (req, res, next) => {
  const id = offlineAccess.idFor(authToken(req));
  const user = id ? await store.getUser(id) : null;
  if (!user) return res.status(401).json({ success: false, code: "SOCIABUZZ_NOT_REGISTERED", message: "Aplikasi belum terdaftar di server Sociabuzz." });
  if (user.banned) return res.status(403).json({ success: false, code: "SOCIABUZZ_BLOCKED", message: "Akses Sociabuzz untuk aplikasi ini diblokir." });
  req.user = user;
  next();
});

function requestOrigin(req) {
  if (PUBLIC_URL) return PUBLIC_URL;
  const proto = String(req.headers["x-forwarded-proto"] || req.protocol || "https").split(",")[0].trim();
  const host = String(req.headers["x-forwarded-host"] || req.get("host") || "").split(",")[0].trim();
  return host ? `${proto}://${host}`.replace(/\/$/, "") : "";
}

function webhookUrl(req, user) {
  return `${requestOrigin(req)}/webhook/sociabuzz/${encodeURIComponent(user.id)}/${user.sociabuzz.webhookKey}`;
}

function sociabuzzConfig(req, user) {
  const config = user?.sociabuzz || {};
  return {
    url: webhookUrl(req, user),
    hasToken: Boolean(config.tokenHash),
    enabled: config.enabled !== false,
    updatedAt: config.updatedAt || null,
    lastWebhookAt: config.lastWebhookAt || null,
    lastWebhookStatus: config.lastWebhookStatus || null,
    lastWebhookError: config.lastWebhookError || null,
    lastTransactionId: config.lastTransactionId || null,
    lastAmountSettled: Number(config.lastAmountSettled) || 0
  };
}

function parseAmount(value) {
  if (typeof value === "number") return Number.isFinite(value) ? value : 0;
  const text = String(value ?? "").trim().replace(/[^0-9,.-]/g, "");
  if (!text) return 0;
  if (text.includes(",") && text.includes(".")) {
    return Number(text.lastIndexOf(",") > text.lastIndexOf(".")
      ? text.replace(/\./g, "").replace(",", ".")
      : text.replace(/,/g, "")) || 0;
  }
  if (/^-?\d{1,3}(\.\d{3})+$/.test(text) || /^-?\d{1,3}(,\d{3})+$/.test(text)) {
    return Number(text.replace(/[.,]/g, "")) || 0;
  }
  return Number(text.replace(",", ".")) || 0;
}

function unwrapWebhookBody(body = {}) {
  let value = body && typeof body === "object" ? body : {};
  for (const key of ["data", "payload", "donation"]) {
    if (typeof value[key] === "string") {
      try { value = { ...value, [key]: JSON.parse(value[key]) }; } catch {}
    }
  }
  return value;
}

function normalizeDonation(body = {}) {
  body = unwrapWebhookBody(body);
  const payload = body.data && typeof body.data === "object"
    ? body.data
    : body.payload && typeof body.payload === "object"
      ? body.payload
      : body.donation && typeof body.donation === "object"
        ? body.donation
        : body;
  const created = payload.created_at ? new Date(payload.created_at) : new Date();
  const amount = parseAmount(payload.amount_settled ?? payload.amount ?? 0);
  return {
    id: payload.unique_trx_id || payload.id || null,
    source: "sociabuzz",
    platform: "sociabuzz",
    title: "Sociabuzz Donation",
    name: payload.supporter || "Anonymous",
    email: payload.email_supporter || "",
    message: payload.message || "",
    media_type: payload.media_type || "",
    media_url: payload.media_url || "",
    amount_original: amount,
    amount_unique: parseAmount(payload.amount),
    amount_settled: amount,
    currency: payload.currency || "IDR",
    currency_settled: payload.currency_settled || "IDR",
    video_duration: Math.floor(amount / 200),
    tanggal: created.toLocaleDateString("id-ID"),
    jam: created.toLocaleTimeString("id-ID", { hour: "2-digit", minute: "2-digit" }),
    created_at: created.getTime(),
    item: payload.item || null,
    level: payload.level || null,
    vote: payload.vote || null,
    content: payload.content || null,
    raw: payload
  };
}

function eventKey(body) {
  const unwrapped = unwrapWebhookBody(body);
  const payload = unwrapped.data && typeof unwrapped.data === "object"
    ? unwrapped.data
    : unwrapped.payload && typeof unwrapped.payload === "object"
      ? unwrapped.payload
      : unwrapped.donation && typeof unwrapped.donation === "object"
        ? unwrapped.donation
        : unwrapped;

  const createdRaw = String(payload.created_at ?? unwrapped.created_at ?? "").trim();
  const createdMs = Date.parse(createdRaw);
  const createdKey = Number.isFinite(createdMs) ? String(createdMs) : createdRaw;
  const providerId = String(payload.id ?? unwrapped.id ?? "").trim();
  const amount = String(payload.amount_settled ?? payload.amount ?? "").trim();
  const supporter = String(payload.supporter ?? payload.name ?? "").trim().toLowerCase();
  if (createdKey) return `created:${createdKey}:${providerId}:${amount}:${supporter}`;

  const explicitTransactionId = String(
    payload.unique_trx_id ?? payload.transaction_id ?? payload.trx ??
    unwrapped.unique_trx_id ?? unwrapped.transaction_id ?? unwrapped.trx ?? ""
  ).trim();
  if (explicitTransactionId) return `trx:${explicitTransactionId}`;

  const serialized = JSON.stringify(payload || {});
  return serialized && serialized !== "{}"
    ? `payload:${crypto.createHash("sha256").update(serialized).digest("hex")}`
    : "";
}

function sanitizeWebhookPayload(body = {}) {
  const copy = JSON.parse(JSON.stringify(body || {}));
  for (const key of ["token", "webhook_token", "api_token"]) {
    if (Object.prototype.hasOwnProperty.call(copy, key)) copy[key] = "[redacted]";
  }
  return copy;
}

function writeSse(res, eventName, data) {
  if (res.writableEnded || res.destroyed) return false;
  try {
    if (eventName) res.write(`event: ${eventName}\n`);
    res.write(`data: ${JSON.stringify(data ?? {})}\n\n`);
    res.flush?.();
    return true;
  } catch {
    return false;
  }
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

app.get("/", (_req, res) => {
  res.json({
    ok: true,
    service: "eliana-api-offline",
    version: "1.1.0",
    runtime: "vercel-neon",
    sociabuzz: "webhook-neon-sse"
  });
});

app.get("/health", asyncRoute(async (_req, res) => {
  try {
    const database = await store.health();
    res.json({
      ok: true,
      service: "eliana-api-offline",
      version: "1.1.0",
      runtime: "vercel-neon",
      database
    });
  } catch (error) {
    res.status(503).json({
      ok: false,
      service: "eliana-api-offline",
      version: "1.1.0",
      runtime: "vercel-neon",
      error: { code: error.code || "DATABASE_ERROR", message: error.message }
    });
  }
}));

app.post(
  "/api/sociabuzz/offline/register",
  rateLimit({ windowMs: 15 * 60_000, max: 20, name: "sociabuzz-offline-register" }),
  asyncRoute(async (req, res) => {
    const id = offlineAccess.idFor(authToken(req));
    if (!id) return res.status(400).json({ success: false, code: "SOCIABUZZ_KEY_INVALID", message: "Kunci aplikasi tidak valid." });
    const user = await store.upsertUserFromClaims({ uid: id }, stableWebhookKey(id));
    if (user.banned) return res.status(403).json({ success: false, code: "SOCIABUZZ_BLOCKED", message: "Akses Sociabuzz untuk aplikasi ini diblokir." });
    res.json({ success: true, data: sociabuzzConfig(req, user) });
  })
);

app.get("/api/sociabuzz/webhook", requireSociabuzzAuth, asyncRoute(async (req, res) => {
  res.json({ success: true, data: sociabuzzConfig(req, req.user) });
}));

app.put("/api/sociabuzz/webhook", requireSociabuzzAuth, asyncRoute(async (req, res) => {
  const patch = {};
  const token = String(req.body?.token || "").trim();
  if (token) patch.tokenHash = tokenHash(token);
  if (req.body?.clearToken === true) patch.tokenHash = null;
  if (typeof req.body?.enabled === "boolean") patch.enabled = req.body.enabled;
  const user = await store.updateSociabuzzConfig(req.user.id, patch);
  res.json({ success: true, data: sociabuzzConfig(req, user || req.user) });
}));

app.get("/api/sociabuzz/events", requireSociabuzzAuth, asyncRoute(async (req, res) => {
  const after = String(req.query?.after || "").trim();
  if (!after) {
    const recent = await store.recentEvents(req.user.id, 50);
    res.json({
      success: true,
      data: {
        events: recent.map((item) => item.event),
        cursor: recent.at(-1)?.event?.id || null,
        cursorReset: false
      }
    });
    return;
  }
  const cursor = await store.resolveCursor(req.user.id, after);
  if (!cursor.found) {
    res.json({ success: true, data: { events: [], cursor: cursor.id || null, cursorReset: true } });
    return;
  }
  const rows = await store.eventsAfterSeq(req.user.id, cursor.seq, 50);
  res.json({
    success: true,
    data: {
      events: rows.map((item) => item.event),
      cursor: rows.at(-1)?.event?.id || after,
      cursorReset: false
    }
  });
}));

app.get("/api/sociabuzz/stream", requireSociabuzzAuth, asyncRoute(async (req, res) => {
  res.status(200);
  res.set({
    "Content-Type": "text/event-stream; charset=utf-8",
    "Cache-Control": "no-cache, no-transform",
    "Connection": "keep-alive",
    "X-Accel-Buffering": "no"
  });
  res.flushHeaders?.();

  const after = String(req.query?.after || "").trim();
  const streamMaxMs = Math.max(30_000, Math.min(220_000, Number(process.env.SOCIABUZZ_STREAM_MAX_MS || 180_000)));
  const pollMs = Math.max(500, Math.min(10_000, Number(process.env.SOCIABUZZ_STREAM_POLL_MS || 1500)));
  const startedAt = Date.now();
  let closed = false;
  let lastKeepAlive = Date.now();
  req.on("close", () => { closed = true; });
  res.on("close", () => { closed = true; });

  const resolved = await store.resolveCursor(req.user.id, after);
  let seq = resolved.seq || 0;

  if (after && resolved.found) {
    const missed = await store.eventsAfterSeq(req.user.id, seq, 50);
    for (const item of missed) {
      if (!writeSse(res, "donation", item.event)) { closed = true; break; }
      seq = item.seq;
    }
    writeSse(res, "ready", { cursor: missed.at(-1)?.event?.id || after, cursorReset: false });
  } else if (after && !resolved.found) {
    // Cursor sudah keluar dari queue 200 event. Jangan replay histori lama.
    writeSse(res, "ready", { cursor: resolved.id || null, cursorReset: true });
  } else {
    writeSse(res, "ready", { cursor: resolved.id || null, cursorReset: false });
  }

  while (!closed && !res.writableEnded && Date.now() - startedAt < streamMaxMs) {
    const rows = await store.eventsAfterSeq(req.user.id, seq, 50);
    if (rows.length) {
      for (const item of rows) {
        if (!writeSse(res, "donation", item.event)) { closed = true; break; }
        seq = item.seq;
      }
      continue;
    }
    if (Date.now() - lastKeepAlive >= 20_000) {
      try { res.write(`: keepalive ${Date.now()}\n\n`); res.flush?.(); } catch { closed = true; }
      lastKeepAlive = Date.now();
    }
    await sleep(pollMs);
  }

  if (!closed && !res.writableEnded) {
    writeSse(res, "reconnect", { reason: "function-window", afterMs: 250 });
    res.end();
  }
}));

async function handleWebhook(req, res, user) {
  const supplied = String(
    req.headers["sb-webhook-token"] ||
    req.headers["x-webhook-token"] ||
    req.headers.authorization ||
    req.query?.token ||
    req.body?.token ||
    ""
  ).replace(/^Bearer\s+/i, "").trim();

  if (user.banned) {
    await store.recordWebhookStatus(user.id, "blocked", { error: "Akun webhook diblokir." });
    return res.status(403).json({ success: false, message: "Akun webhook diblokir." });
  }
  if (user.sociabuzz?.enabled === false) {
    await store.recordWebhookStatus(user.id, "disabled", { error: "Penerimaan event Sociabuzz dinonaktifkan." });
    return res.status(403).json({ success: false, error: "Webhook disabled" });
  }
  if (!user.sociabuzz?.tokenHash || tokenHash(supplied) !== user.sociabuzz.tokenHash) {
    await store.recordWebhookStatus(user.id, "unauthorized", { error: "Token webhook tidak cocok." });
    return res.status(401).json({ success: false, error: "Unauthorized" });
  }

  const body = unwrapWebhookBody(req.body && typeof req.body === "object" ? req.body : {});
  const donation = normalizeDonation(body);
  if (!donation.name || donation.amount_settled <= 0) {
    await store.recordWebhookStatus(user.id, "invalid", {
      transactionId: donation.id,
      error: "amount_settled tidak valid."
    });
    return res.status(400).json({ success: false, error: "Invalid donation" });
  }

  const canonicalDonation = { ...donation, raw: undefined };
  const event = {
    id: crypto.randomUUID(),
    eventKey: eventKey(body) || null,
    receivedAt: new Date().toISOString(),
    payload: sanitizeWebhookPayload(body),
    donation: canonicalDonation
  };
  const queued = await store.queueSociabuzzEvent(user.id, event);
  await store.recordWebhookStatus(user.id, queued.duplicate ? "duplicate" : "queued", {
    transactionId: donation.id,
    amountSettled: donation.amount_settled
  });
  console.log(`[Sociabuzz] ${queued.duplicate ? "duplicate" : "queued"} user=${safeId(user.id)} transaction=${safeId(donation.id)} settled=${donation.amount_settled}`);
  return res.json({
    success: true,
    ...(queued.duplicate ? { duplicate: true } : { queued: true, id: queued.event.id }),
    data: donation
  });
}

app.post("/webhook/sociabuzz/:userId/:webhookKey", asyncRoute(async (req, res) => {
  const user = await store.getUser(req.params.userId);
  if (!user) {
    console.warn(`[Sociabuzz] Webhook user tidak ditemukan: ${safeId(req.params.userId)}`);
    return res.status(404).json({ success: false, message: "Webhook tidak ditemukan." });
  }
  if (String(req.params.webhookKey) !== String(user.sociabuzz?.webhookKey || "")) {
    console.warn(`[Sociabuzz] Webhook key tidak cocok untuk user: ${safeId(req.params.userId)}`);
    return res.status(404).json({ success: false, message: "Webhook tidak ditemukan." });
  }
  return handleWebhook(req, res, user);
}));

app.use((error, req, res, _next) => {
  console.error(`[API] ${req.method} ${req.originalUrl || req.url}:`, error);
  if (res.headersSent) {
    try { res.end(); } catch {}
    return;
  }
  const databaseError = /database|postgres|neon|connection|timeout/i.test(String(error?.message || ""));
  res.status(databaseError ? 503 : 500).json({
    success: false,
    code: error.code || (databaseError ? "DATABASE_UNAVAILABLE" : "INTERNAL_ERROR"),
    message: databaseError ? "Database API sementara tidak tersedia." : "Terjadi kesalahan pada API Server."
  });
});

module.exports = app;

"use strict";

const PLACEHOLDER_PATTERN = /(change[-_ ]?this|ganti[-_ ]?dengan|replace[-_ ]?me|example|default|secret123)/i;

function loadSecurityConfig({ secretNames, serviceName }) {
  const nodeEnv = String(process.env.NODE_ENV || "").trim().toLowerCase();
  if (!["production", "development", "test"].includes(nodeEnv)) {
    throw new Error(`[Security] NODE_ENV wajib diisi production, development, atau test untuk ${serviceName}.`);
  }
  if (nodeEnv !== "production" && String(process.env.ALLOW_NON_PRODUCTION || "").toLowerCase() !== "true") {
    throw new Error(`[Security] ${serviceName} wajib berjalan dengan NODE_ENV=production. Gunakan ALLOW_NON_PRODUCTION=true hanya untuk pengujian lokal.`);
  }

  const secretEntry = secretNames
    .map((name) => [name, String(process.env[name] || "").trim()])
    .find(([, value]) => value);
  if (!secretEntry) throw new Error(`[Security] ${secretNames[0]} wajib diisi; secret bawaan tidak lagi tersedia.`);
  const [secretName, secret] = secretEntry;
  if (secret.length < 32 || PLACEHOLDER_PATTERN.test(secret)) {
    throw new Error(`[Security] ${secretName} harus berupa secret acak minimal 32 karakter dan bukan placeholder.`);
  }

  const origins = String(process.env.CORS_ORIGINS || "")
    .split(",")
    .map((value) => value.trim().replace(/\/$/, ""))
    .filter(Boolean);
  // Boleh kosong: aplikasi desktop dan Sociabuzz tidak memakai browser, jadi semua
  // request dari halaman web ditolak.
  if (origins.includes("*")) throw new Error("[Security] CORS_ORIGINS tidak boleh menggunakan wildcard (*).");
  for (const origin of origins) {
    let parsed;
    try { parsed = new URL(origin); } catch { throw new Error(`[Security] Origin CORS tidak valid: ${origin}`); }
    const local = ["localhost", "127.0.0.1"].includes(parsed.hostname);
    if (nodeEnv === "production" && parsed.protocol !== "https:" && !local) {
      throw new Error(`[Security] Origin production wajib HTTPS: ${origin}`);
    }
  }
  return { nodeEnv, isProduction: nodeEnv === "production", secret, origins };
}

function corsGuard(origins) {
  const allowed = new Set(origins);
  return (req, res, next) => {
    const origin = String(req.get("origin") || "").replace(/\/$/, "");
    if (origin && !allowed.has(origin)) return res.status(403).json({ success: false, message: "Origin tidak diizinkan." });
    next();
  };
}

function securityHeaders(req, res, next) {
  res.set({
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Resource-Policy": "same-site"
  });
  next();
}

function rateLimit({ windowMs, max, name }) {
  const buckets = new Map();
  const cleanupEvery = Math.max(windowMs, 60_000);
  let lastCleanup = Date.now();
  return (req, res, next) => {
    const now = Date.now();
    if (now - lastCleanup >= cleanupEvery) {
      for (const [key, entry] of buckets) if (entry.resetAt <= now) buckets.delete(key);
      lastCleanup = now;
    }
    const key = `${name}:${req.ip || req.socket?.remoteAddress || "unknown"}`;
    let entry = buckets.get(key);
    if (!entry || entry.resetAt <= now) {
      entry = { count: 0, resetAt: now + windowMs };
      buckets.set(key, entry);
    }
    entry.count += 1;
    res.set({
      "RateLimit-Limit": String(max),
      "RateLimit-Remaining": String(Math.max(0, max - entry.count)),
      "RateLimit-Reset": String(Math.ceil(entry.resetAt / 1000))
    });
    if (entry.count > max) {
      const retryAfter = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
      res.set("Retry-After", String(retryAfter));
      return res.status(429).json({ success: false, message: "Terlalu banyak percobaan. Silakan coba lagi nanti." });
    }
    next();
  };
}

module.exports = { corsGuard, loadSecurityConfig, rateLimit, securityHeaders };

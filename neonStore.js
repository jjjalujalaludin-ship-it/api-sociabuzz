"use strict";

const { Pool } = require("pg");

let pool = null;
let schemaPromise = null;

function databaseUrl() {
  const value = String(process.env.DATABASE_URL || "").trim();
  if (!value) throw new Error("DATABASE_URL Neon wajib diisi.");
  return value;
}

function getPool() {
  if (pool) return pool;
  const requested = Number(process.env.PG_POOL_MAX || 1);
  const max = Math.max(1, Math.min(5, Number.isFinite(requested) ? Math.floor(requested) : 1));
  pool = new Pool({
    connectionString: databaseUrl(),
    max,
    idleTimeoutMillis: Math.max(5_000, Number(process.env.PG_IDLE_TIMEOUT_MS || 20_000)),
    connectionTimeoutMillis: Math.max(3_000, Number(process.env.PG_CONNECT_TIMEOUT_MS || 10_000)),
    allowExitOnIdle: true
  });
  pool.on("error", (error) => console.error("[Neon] idle client error:", error.message));
  return pool;
}

async function ensureSchema() {
  if (schemaPromise) return schemaPromise;
  schemaPromise = (async () => {
    const db = getPool();
    await db.query(`
      CREATE TABLE IF NOT EXISTS offline_sociabuzz_users (
        user_id VARCHAR(64) PRIMARY KEY,
        sub TEXT NOT NULL,
        email TEXT NULL,
        banned BOOLEAN NOT NULL DEFAULT FALSE,
        webhook_key VARCHAR(64) NOT NULL,
        token_hash CHAR(64) NULL,
        enabled BOOLEAN NOT NULL DEFAULT TRUE,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        last_webhook_at TIMESTAMPTZ NULL,
        last_webhook_status TEXT NULL,
        last_webhook_error TEXT NULL,
        last_transaction_id TEXT NULL,
        last_amount_settled DOUBLE PRECISION NOT NULL DEFAULT 0
      );

      CREATE INDEX IF NOT EXISTS idx_offline_sociabuzz_users_sub
        ON offline_sociabuzz_users (sub);

      CREATE TABLE IF NOT EXISTS offline_sociabuzz_events (
        seq BIGSERIAL PRIMARY KEY,
        event_id UUID NOT NULL UNIQUE,
        user_id VARCHAR(64) NOT NULL REFERENCES offline_sociabuzz_users(user_id) ON DELETE CASCADE,
        event_key TEXT NULL,
        received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        payload JSONB NOT NULL DEFAULT '{}'::jsonb,
        donation JSONB NOT NULL DEFAULT '{}'::jsonb
      );

      CREATE UNIQUE INDEX IF NOT EXISTS idx_offline_sociabuzz_events_dedup
        ON offline_sociabuzz_events (user_id, event_key)
        WHERE event_key IS NOT NULL;
      CREATE INDEX IF NOT EXISTS idx_offline_sociabuzz_events_user_seq
        ON offline_sociabuzz_events (user_id, seq DESC);

    `);
    return true;
  })().catch((error) => {
    schemaPromise = null;
    throw error;
  });
  return schemaPromise;
}

function rowToUser(row) {
  if (!row) return null;
  return {
    id: String(row.user_id || ""),
    sub: String(row.sub || row.user_id || ""),
    email: String(row.email || ""),
    banned: Boolean(row.banned),
    sociabuzz: {
      webhookKey: String(row.webhook_key || ""),
      tokenHash: row.token_hash ? String(row.token_hash) : "",
      enabled: row.enabled !== false,
      updatedAt: row.updated_at ? new Date(row.updated_at).toISOString() : null,
      lastWebhookAt: row.last_webhook_at ? new Date(row.last_webhook_at).toISOString() : null,
      lastWebhookStatus: row.last_webhook_status || null,
      lastWebhookError: row.last_webhook_error || null,
      lastTransactionId: row.last_transaction_id || null,
      lastAmountSettled: Number(row.last_amount_settled) || 0
    }
  };
}

function rowToEvent(row) {
  if (!row) return null;
  return {
    id: String(row.event_id),
    eventKey: row.event_key || null,
    receivedAt: new Date(row.received_at).toISOString(),
    payload: row.payload && typeof row.payload === "object" ? row.payload : {},
    donation: row.donation && typeof row.donation === "object" ? row.donation : {}
  };
}

async function upsertUserFromClaims(claims = {}, stableWebhookKey) {
  await ensureSchema();
  const id = String(claims.uid || claims.sub || "").trim();
  if (!id) throw new Error("Identitas akun tidak ditemukan.");
  const sub = String(claims.sub || id);
  const email = String(claims.email || "");
  const banned = Boolean(claims.banned);
  const webhookKey = String(stableWebhookKey || "").trim();
  if (!webhookKey) throw new Error("Webhook key tidak tersedia.");
  const { rows } = await getPool().query(
    `INSERT INTO offline_sociabuzz_users
      (user_id,sub,email,banned,webhook_key,enabled,updated_at)
     VALUES ($1,$2,$3,$4,$5,TRUE,NOW())
     ON CONFLICT (user_id) DO UPDATE SET
       sub=EXCLUDED.sub,
       email=EXCLUDED.email,
       webhook_key=COALESCE(NULLIF(offline_sociabuzz_users.webhook_key,''), EXCLUDED.webhook_key),
       updated_at=NOW()
     RETURNING *`,
    [id, sub, email || null, banned, webhookKey]
  );
  return rowToUser(rows[0]);
}

async function getUser(userId) {
  await ensureSchema();
  const { rows } = await getPool().query(
    "SELECT * FROM offline_sociabuzz_users WHERE user_id=$1 LIMIT 1",
    [String(userId || "").trim()]
  );
  return rowToUser(rows[0]);
}

async function updateSociabuzzConfig(userId, patch = {}) {
  await ensureSchema();
  const sets = [];
  const values = [];
  const push = (sql, value) => { values.push(value); sets.push(`${sql}=$${values.length}`); };
  if (Object.prototype.hasOwnProperty.call(patch, "tokenHash")) push("token_hash", patch.tokenHash || null);
  if (Object.prototype.hasOwnProperty.call(patch, "enabled")) push("enabled", Boolean(patch.enabled));
  if (!sets.length) return getUser(userId);
  values.push(String(userId || ""));
  const { rows } = await getPool().query(
    `UPDATE offline_sociabuzz_users SET ${sets.join(",")}, updated_at=NOW() WHERE user_id=$${values.length} RETURNING *`,
    values
  );
  return rowToUser(rows[0]);
}

async function recordWebhookStatus(userId, status, details = {}) {
  await ensureSchema();
  const transactionId = details.transactionId ? String(details.transactionId) : null;
  const amount = Number(details.amountSettled) > 0 ? Number(details.amountSettled) : null;
  const { rows } = await getPool().query(
    `UPDATE offline_sociabuzz_users SET
       last_webhook_at=NOW(),
       last_webhook_status=$2,
       last_webhook_error=$3,
       last_transaction_id=COALESCE($4,last_transaction_id),
       last_amount_settled=COALESCE($5,last_amount_settled),
       updated_at=NOW()
     WHERE user_id=$1
     RETURNING *`,
    [String(userId || ""), String(status || ""), details.error || null, transactionId, amount]
  );
  return rowToUser(rows[0]);
}

async function queueSociabuzzEvent(userId, event) {
  await ensureSchema();
  const db = getPool();
  const client = await db.connect();
  try {
    await client.query("BEGIN");
    const inserted = await client.query(
      `INSERT INTO offline_sociabuzz_events
        (event_id,user_id,event_key,received_at,payload,donation)
       VALUES ($1::uuid,$2,$3,$4,$5::jsonb,$6::jsonb)
       ON CONFLICT (user_id,event_key) WHERE event_key IS NOT NULL DO NOTHING
       RETURNING *`,
      [
        event.id,
        String(userId || ""),
        event.eventKey || null,
        new Date(event.receivedAt || Date.now()),
        JSON.stringify(event.payload || {}),
        JSON.stringify(event.donation || {})
      ]
    );
    if (!inserted.rows.length) {
      await client.query("ROLLBACK");
      return { duplicate: true, event: null };
    }
    await client.query(
      `DELETE FROM offline_sociabuzz_events
       WHERE user_id=$1
         AND seq NOT IN (
           SELECT seq FROM offline_sociabuzz_events
           WHERE user_id=$1
           ORDER BY seq DESC
           LIMIT 200
         )`,
      [String(userId || "")]
    );
    await client.query("COMMIT");
    return { duplicate: false, event: rowToEvent(inserted.rows[0]), seq: Number(inserted.rows[0].seq) };
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

async function latestCursor(userId) {
  await ensureSchema();
  const { rows } = await getPool().query(
    "SELECT seq,event_id FROM offline_sociabuzz_events WHERE user_id=$1 ORDER BY seq DESC LIMIT 1",
    [String(userId || "")]
  );
  return rows[0] ? { seq: Number(rows[0].seq), id: String(rows[0].event_id) } : { seq: 0, id: null };
}

async function resolveCursor(userId, eventId) {
  await ensureSchema();
  if (!eventId) return { found: true, ...(await latestCursor(userId)) };
  const { rows } = await getPool().query(
    "SELECT seq,event_id FROM offline_sociabuzz_events WHERE user_id=$1 AND event_id=$2::uuid LIMIT 1",
    [String(userId || ""), String(eventId)]
  ).catch((error) => {
    if (error?.code === "22P02") return { rows: [] };
    throw error;
  });
  if (rows[0]) return { found: true, seq: Number(rows[0].seq), id: String(rows[0].event_id) };
  const latest = await latestCursor(userId);
  return { found: false, seq: latest.seq, id: latest.id };
}

async function eventsAfterSeq(userId, afterSeq, limit = 50) {
  await ensureSchema();
  const max = Math.max(1, Math.min(100, Number(limit) || 50));
  const { rows } = await getPool().query(
    `SELECT * FROM offline_sociabuzz_events
     WHERE user_id=$1 AND seq>$2
     ORDER BY seq ASC
     LIMIT $3`,
    [String(userId || ""), Number(afterSeq) || 0, max]
  );
  return rows.map((row) => ({ seq: Number(row.seq), event: rowToEvent(row) }));
}

async function recentEvents(userId, limit = 50) {
  await ensureSchema();
  const max = Math.max(1, Math.min(100, Number(limit) || 50));
  const { rows } = await getPool().query(
    `SELECT * FROM (
       SELECT * FROM offline_sociabuzz_events
       WHERE user_id=$1
       ORDER BY seq DESC
       LIMIT $2
     ) recent
     ORDER BY seq ASC`,
    [String(userId || ""), max]
  );
  return rows.map((row) => ({ seq: Number(row.seq), event: rowToEvent(row) }));
}

async function health() {
  const startedAt = Date.now();
  await ensureSchema();
  await getPool().query("SELECT 1 AS ok");
  return { ready: true, latencyMs: Date.now() - startedAt };
}

module.exports = {
  ensureSchema,
  eventsAfterSeq,
  getUser,
  health,
  latestCursor,
  queueSociabuzzEvent,
  recentEvents,
  recordWebhookStatus,
  resolveCursor,
  rowToEvent,
  rowToUser,
  updateSociabuzzConfig,
  upsertUserFromClaims
};

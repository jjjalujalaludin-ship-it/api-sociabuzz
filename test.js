"use strict";

// Menjalankan app.js sungguhan di port acak dengan penyimpanan tiruan di memori.
const assert = require("assert");
const crypto = require("crypto");
const path = require("path");

const SECRET = crypto.randomBytes(32).toString("hex");
Object.assign(process.env, {
  NODE_ENV: "test", ALLOW_NON_PRODUCTION: "true", OFFLINE_SIGNING_SECRET: SECRET, CORS_ORIGINS: "",
  API_PUBLIC_URL: "https://api.test"
});

const users = new Map();
const events = [];
const fakeStore = {
  async upsertUserFromClaims(claims, webhookKey) {
    const id = String(claims.uid || claims.sub);
    if (!users.has(id)) users.set(id, { id, banned: false, sociabuzz: { webhookKey, tokenHash: "", enabled: true } });
    return users.get(id);
  },
  async getUser(id) { return users.get(id) || null; },
  async updateSociabuzzConfig(id, patch) { Object.assign(users.get(id).sociabuzz, patch); return users.get(id); },
  async recordWebhookStatus() {},
  async queueSociabuzzEvent(userId, event) { events.push({ userId, event }); return { duplicate: false, event }; },
  async recentEvents(userId) { return events.filter((item) => item.userId === userId).map(({ event }) => ({ event })); }
};
require.cache[path.join(__dirname, "neonStore.js")] = { id: "store", loaded: true, exports: fakeStore };

function load() {
  delete require.cache[require.resolve("./app")];
  return new Promise((resolve) => {
    const server = require("./app").listen(0, "127.0.0.1", () => resolve({
      close: () => new Promise((done) => server.close(done)),
      async call(method, route, { token, body } = {}) {
        const response = await fetch(`http://127.0.0.1:${server.address().port}${route}`, {
          method,
          headers: { "Content-Type": "application/json", Connection: "close", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
          ...(body ? { body: JSON.stringify(body) } : {})
        });
        return { status: response.status, ...(await response.json()) };
      }
    }));
  });
}
const register = (api, token) => api.call("POST", "/api/sociabuzz/offline/register", { token });
const newKey = () => `sbz_${crypto.randomBytes(32).toString("hex")}`;
const part = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
function accountToken(uid) {
  const head = `${part({ alg: "HS256" })}.${part({ uid })}`;
  return `${head}.${crypto.createHmac("sha256", SECRET).update(head).digest("base64url")}`;
}

(async () => {
  let api = await load();

  // Kunci yang bukan 256-bit acak, dan token akun Eliana, ditolak tanpa membuat data.
  for (const bad of [undefined, "sbz_123", accountToken("akun-1")]) assert.equal((await register(api, bad)).status, 400);
  const token = newKey();
  assert.equal((await api.call("GET", "/api/sociabuzz/webhook")).status, 401);
  assert.equal((await api.call("GET", "/api/sociabuzz/webhook", { token })).code, "SOCIABUZZ_NOT_REGISTERED");
  assert.equal(users.size, 0);

  // Link langsung jadi, tetap sama saat daftar ulang, dan berbeda tiap aplikasi.
  const first = await register(api, token);
  assert.equal(first.status, 200);
  assert.match(first.data.url, /^https:\/\/api\.test\/webhook\/sociabuzz\/offline-[a-f0-9]{40}\/[a-f0-9]{48}$/);
  assert.equal((await register(api, token)).data.url, first.data.url);
  assert.equal((await api.call("GET", "/api/sociabuzz/webhook", { token })).data.url, first.data.url);
  const other = newKey();
  assert.notEqual((await register(api, other)).data.url, first.data.url);
  assert.ok(!JSON.stringify([...users]).includes(token), "Kunci aplikasi tidak boleh tersimpan di server.");

  // Alur donasi lengkap.
  assert.equal((await api.call("PUT", "/api/sociabuzz/webhook", { token, body: { token: "rahasia-sociabuzz" } })).data.hasToken, true);
  const hook = new URL(first.data.url).pathname;
  const donation = { id: "trx-1", supporter: "Penonton", amount_settled: 25000, created_at: "2026-12-30T10:00:00Z" };
  assert.equal((await api.call("POST", hook, { token: "salah", body: donation })).status, 401);
  assert.equal((await api.call("POST", hook, { token: "rahasia-sociabuzz", body: donation })).status, 200);
  assert.equal((await api.call("GET", "/api/sociabuzz/events", { token })).data.events.length, 1);

  assert.equal((await api.call("GET", "/api/sociabuzz/events", { token: other })).data.events.length, 0);

  // Blokir satu pengguna: webhook, akses, dan daftar ulang ditolak; yang lain tetap jalan.
  users.get(hook.split("/")[3]).banned = true;
  assert.equal((await api.call("GET", "/api/sociabuzz/webhook", { token })).status, 403);
  assert.equal((await register(api, token)).status, 403);
  assert.equal((await api.call("POST", hook, { token: "rahasia-sociabuzz", body: donation })).status, 403);
  assert.equal((await api.call("GET", "/api/sociabuzz/webhook", { token: other })).status, 200);

  // Pendaftaran massal dari satu IP dibatasi.
  let limited = 0;
  for (let index = 0; index < 25; index += 1) if ((await register(api, newKey())).status === 429) limited += 1;
  assert.ok(limited > 0);
  await api.close();
  console.log("API Server offline (Sociabuzz, link webhook otomatis): OK");
  process.exit(0);
})().catch((error) => { console.error(error); process.exit(1); });

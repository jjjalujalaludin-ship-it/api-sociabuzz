# Eliana API Server Offline v1.1.0

Server Sociabuzz khusus aplikasi **Eliana Interaktif Offline**. Terpisah total dari API Server utama dan License Server: project Vercel, database, dan secret sendiri. Tidak punya login akun maupun API key YouTube.

## Pasang di Vercel
1. Buat database Neon baru, salin connection string *pooled*. Tabel dibuat otomatis.
2. Buat repo GitHub baru (private) dari folder ini, lalu import sebagai project baru di Vercel. Framework: Other.
3. Isi Environment Variables (lihat `.env.example`):
   - `NODE_ENV` = `production`
   - `OFFLINE_SIGNING_SECRET` = secret acak baru. Buat dengan: `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`
   - `DATABASE_URL` = connection string dari langkah 1
   - `API_PUBLIC_URL` = URL project ini
4. Deploy, lalu buka `/health`. Normalnya `ok: true`.
5. Isi URL project di `build-endpoints.json` aplikasi, bagian `offline.sociabuzzApiUrl`, lalu build ulang.

## Link webhook
- Dibuat otomatis saat pengguna membuka pengaturan Sociabuzz di aplikasi offline. Tidak perlu akun atau kode.
- Satu data aplikasi = satu link. Link tetap sama selama data aplikasi tidak dihapus.
- Semua orang yang punya aplikasi offline bisa mendapat link. Pendaftaran dibatasi 20 kali per 15 menit per IP (per instance Vercel).
- Blokir satu pengguna lewat SQL Editor Neon, memakai id `offline-...` di link webhook-nya: `UPDATE offline_sociabuzz_users SET banned = TRUE WHERE user_id = 'offline-...';`
- Jangan ganti `OFFLINE_SIGNING_SECRET` setelah dipakai: semua link webhook akan berubah.

## Endpoint
- `POST /api/sociabuzz/offline/register`: daftarkan kunci acak milik aplikasi
- `GET|PUT /api/sociabuzz/webhook`, `GET /api/sociabuzz/events`, `GET /api/sociabuzz/stream`
- `POST /webhook/sociabuzz/:userId/:webhookKey`: diisi di Sociabuzz

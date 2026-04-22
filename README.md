# Freepik Kling 3 Motion Control Panel

Panel web sederhana untuk deploy di **Pterodactyl / Pterodayctl** sebagai aplikasi Node tunggal.  
Fokusnya khusus untuk **Kling 3 Motion Control** di Freepik, dengan:

- pool ratusan API key
- bulk import key
- test / health check key
- rotasi key otomatis
- cooldown saat rate limit
- penandaan key invalid / kemungkinan kredit habis
- penyimpanan task ke **Neon Postgres** via **Prisma**
- frontend modern, ringan, dan sinkron dengan backend
- webhook Freepik + polling fallback

## Catatan penting

1. **Freepik Kling 3 Motion Control mewajibkan `image_url` dan `video_url` yang publik**, bukan file lokal/private.  
   Jadi versi baseline ini memakai **URL publik** untuk image dan video.
2. Dokumentasi Freepik yang tersedia saat ini **tidak menampilkan endpoint resmi untuk membaca saldo kredit per API key**.  
   Karena itu panel ini memakai status praktis:
   - `healthy`
   - `rate_limited`
   - `invalid`
   - `likely_exhausted`
   - `cooldown`
   - `unknown`

   `likely_exhausted` ditentukan dari pola error respons API, bukan saldo resmi.
3. Ini baseline yang sengaja dibuat **ringan dan mudah dipasang** di hosting panel Node.  
   Untuk produksi besar, idealnya nanti ditambah:
   - login session/JWT
   - queue worker terpisah
   - object storage publik untuk upload file
   - audit log lebih lengkap
   - upload langsung ke storage/CDN

## Endpoint Freepik yang dipakai

- `POST /v1/ai/video/kling-v3-motion-control-pro`
- `POST /v1/ai/video/kling-v3-motion-control-std`
- `GET /v1/ai/video/kling-v3-motion-control-pro/{task-id}`
- `GET /v1/ai/video/kling-v3-motion-control-std/{task-id}`
- `GET /v1/ai/video/kling-v3-motion-control-pro`
- `GET /v1/ai/video/kling-v3-motion-control-std`

## Setup cepat

```bash
npm install
cp .env.example .env
```

Isi `.env`:

```env
DATABASE_URL="postgresql://..."
APP_BASE_URL="https://domain-anda.com"
FREEPIK_WEBHOOK_SECRET="isi jika pakai webhook signing"
ADMIN_USER=admin
ADMIN_PASS=passwordku
```

Lalu generate Prisma dan push schema:

```bash
npm run prisma:generate
npm run prisma:push
```

Jalankan:

```bash
npm run dev
```

Buka:

```bash
http://localhost:3000
```

## Deploy di Pterodactyl

Startup command contoh:

```bash
npm install && npx prisma generate && npx prisma db push && npm start
```

Rekomendasi environment:

- Node 20+
- Memory minimal 256MB, lebih aman 512MB
- Tambahkan domain / reverse proxy jika ingin webhook Freepik masuk

## Alur pakai

1. Import banyak API key lewat panel.
2. Klik **Test All Keys** untuk cek health awal.
3. Buat task Kling Motion Control:
   - image URL publik
   - reference video URL publik
   - tier: pro / std
   - orientation: video / image
   - cfg scale
   - optional prompt
4. Backend memilih key terbaik yang aktif.
5. Task tersimpan ke Neon DB.
6. Status task diupdate dari webhook atau polling.

## Struktur project

```text
freepik-kling-panel/
├─ prisma/
│  └─ schema.prisma
├─ public/
│  ├─ index.html
│  ├─ styles.css
│  └─ app.js
├─ src/
│  ├─ server.js
│  ├─ db.js
│  ├─ freepik.js
│  ├─ pool.js
│  ├─ config.js
│  └─ utils.js
├─ .env.example
├─ package.json
└─ README.md
```

## Catatan keamanan

Jika `ADMIN_USER` dan `ADMIN_PASS` diisi, panel memakai basic auth sederhana.
Untuk produksi, lebih bagus diganti auth session/JWT + RBAC.

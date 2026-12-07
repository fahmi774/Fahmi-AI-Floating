# Fahmi AI — One-time KEY server

Backend Node.js + SQLite untuk generator 50 KEY dan validasi aktivasi satu kali.

## Fitur
- Admin dapat membuat batch 1–500 KEY (default dashboard: 50).
- Prefix default `FAHMI`, kode acak 24 karakter.
- Random dibuat dengan `crypto.randomInt`.
- Database hanya menyimpan SHA-256 hash KEY, bukan plaintext.
- KEY hanya dapat diaktifkan sekali; update dilakukan dalam transaksi SQLite.
- Aktivasi terikat pada `deviceId`.
- Admin dapat melihat status dan mencabut KEY yang belum dipakai.
- Rate limit pada endpoint admin dan aktivasi.

## Jalankan lokal
1. Pasang Node.js 20 atau lebih baru.
2. Salin `.env.example` menjadi `.env`.
3. Isi `ADMIN_TOKEN` dengan secret acak minimal 32 karakter. Contoh membuat secret:
   `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`
4. Jalankan:
   `npm install`
   `npm start`
5. Buka `http://localhost:3000`, masukkan ADMIN_TOKEN.
6. Tekan Generate KEY. Simpan/unduh file TXT saat muncul. Plaintext tidak dapat dilihat kembali.

## Deploy
Deploy ke server Node.js yang mendukung penyimpanan disk persisten. Atur `ADMIN_TOKEN` dan `DB_FILE` sebagai environment variables. Gunakan HTTPS di belakang reverse proxy. Jangan gunakan filesystem sementara untuk SQLite.

## API
### Generate batch (admin)
`POST /api/admin/keys/generate`
Header: `Authorization: Bearer <ADMIN_TOKEN>`
Body:
```json
{"count":50,"prefix":"FAHMI","length":24}
```
Plaintext KEY dikembalikan satu kali.

### List status (admin)
`GET /api/admin/keys`

### Cabut KEY unused (admin)
`POST /api/admin/keys/:id/revoke`

### Aktivasi (aplikasi)
`POST /api/activate`
```json
{"key":"FAHMI-...24KARAKTER...","deviceId":"stable-installation-id"}
```
Simpan `activationToken` yang dikembalikan dengan aman pada Android Keystore. Jangan simpan ADMIN_TOKEN di APK.

### Verifikasi aktivasi
`POST /api/verify`
```json
{"activationToken":"...","deviceId":"stable-installation-id"}
```

## Penting untuk integrasi Android
- APK hanya memanggil `/api/activate` dan `/api/verify`.
- Jangan pernah menaruh ADMIN_TOKEN atau kredensial database di APK.
- Gunakan HTTPS.
- Buat `deviceId` instalasi acak saat pertama kali aplikasi dibuka, simpan dengan Android Keystore/penyimpanan privat. Hindari memakai IMEI/serial perangkat.
- Untuk produksi, tambahkan backup database, monitoring, audit log, dan kebijakan pemulihan perangkat.
- Server ini adalah backend KEY; belum termasuk aplikasi Android Overlay/Accessibility atau integrasi model AI.

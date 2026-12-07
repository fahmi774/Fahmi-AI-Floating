const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const Database = require("better-sqlite3");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const app = express();
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "10kb" }));

const PORT = Number(process.env.PORT || 3000);
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || "";
const DB_FILE = process.env.DB_FILE || "./data/fahmi.sqlite";

if (ADMIN_TOKEN.length < 32) {
  console.error("ADMIN_TOKEN wajib diisi dan minimal 32 karakter. Salin .env.example ke .env lalu ganti nilainya.");
  process.exit(1);
}
fs.mkdirSync(path.dirname(path.resolve(DB_FILE)), { recursive: true });

const db = new Database(DB_FILE);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.exec(`
CREATE TABLE IF NOT EXISTS keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  key_hash TEXT NOT NULL UNIQUE,
  prefix TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'UNUSED' CHECK(status IN ('UNUSED','USED','REVOKED')),
  created_at TEXT NOT NULL,
  used_at TEXT,
  device_hash TEXT
);
CREATE TABLE IF NOT EXISTS activations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  key_id INTEGER NOT NULL UNIQUE REFERENCES keys(id),
  activation_token_hash TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL
);
`);

const sha256 = (s) => crypto.createHash("sha256").update(s).digest("hex");
const now = () => new Date().toISOString();
const adminLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 100, standardHeaders: true, legacyHeaders: false });
const activationLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false });

function requireAdmin(req, res, next) {
  const supplied = (req.get("authorization") || "").replace(/^Bearer\s+/i, "");
  const a = Buffer.from(supplied);
  const b = Buffer.from(ADMIN_TOKEN);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  next();
}

function randomKey(prefix, length) {
  // rejection sampling via randomInt menghindari modulo bias.
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let body = "";
  for (let i = 0; i < length; i++) body += alphabet[crypto.randomInt(alphabet.length)];
  return `${prefix}-${body}`;
}

app.get("/", (_req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

// Admin membuat batch key. Plaintext hanya dikembalikan sekali dan tidak disimpan di database.
app.post("/api/admin/keys/generate", adminLimiter, requireAdmin, (req, res) => {
  const count = Number(req.body.count ?? 50);
  const prefix = String(req.body.prefix ?? "FAHMI").trim().toUpperCase();
  const length = Number(req.body.length ?? 24);

  if (!Number.isInteger(count) || count < 1 || count > 500) {
    return res.status(400).json({ error: "Jumlah harus 1 sampai 500." });
  }
  if (!/^[A-Z][A-Z0-9]{1,11}$/.test(prefix)) {
    return res.status(400).json({ error: "Prefix hanya huruf/angka, 2-12 karakter." });
  }
  if (!Number.isInteger(length) || length < 16 || length > 48) {
    return res.status(400).json({ error: "Panjang kode acak harus 16 sampai 48." });
  }

  const insert = db.prepare(
    "INSERT INTO keys (key_hash, prefix, status, created_at) VALUES (?, ?, 'UNUSED', ?)"
  );
  const created = [];
  const createBatch = db.transaction(() => {
    for (let i = 0; i < count; i++) {
      let key;
      // Konflik hash sangat tidak mungkin; tetap retry jika terjadi.
      for (let tries = 0; tries < 5; tries++) {
        key = randomKey(prefix, length);
        try {
          insert.run(sha256(key), prefix, now());
          created.push(key);
          break;
        } catch (e) {
          if (!String(e.message).includes("UNIQUE")) throw e;
        }
      }
      if (!created[i]) throw new Error("Gagal membuat key unik, silakan ulangi.");
    }
  });

  try {
    createBatch();
    res.json({
      message: `${created.length} KEY berhasil dibuat. Simpan sekarang; plaintext tidak bisa dilihat lagi.`,
      count: created.length,
      prefix,
      randomLength: length,
      keys: created
    });
  } catch (e) {
    res.status(500).json({ error: "Gagal membuat batch KEY." });
  }
});

// Dashboard hanya menerima metadata, bukan hash atau plaintext key.
app.get("/api/admin/keys", adminLimiter, requireAdmin, (_req, res) => {
  const rows = db.prepare(`
    SELECT id, prefix, status, created_at AS createdAt, used_at AS usedAt
    FROM keys ORDER BY id DESC LIMIT 500
  `).all();
  const counts = db.prepare(`
    SELECT status, COUNT(*) AS count FROM keys GROUP BY status
  `).all();
  res.json({ counts, keys: rows });
});

app.post("/api/admin/keys/:id/revoke", adminLimiter, requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: "ID tidak valid." });
  const result = db.prepare(
    "UPDATE keys SET status='REVOKED' WHERE id=? AND status='UNUSED'"
  ).run(id);
  if (!result.changes) return res.status(409).json({ error: "KEY tidak ditemukan atau sudah digunakan." });
  res.json({ message: "KEY berhasil dicabut." });
});

// Aktivasi atomik: dua permintaan bersamaan tidak bisa memakai KEY yang sama.
app.post("/api/activate", activationLimiter, (req, res) => {
  const key = String(req.body.key || "").trim().toUpperCase();
  const deviceId = String(req.body.deviceId || "").trim();

  if (!/^FAHMI-[A-HJ-NP-Z2-9]{24}$/.test(key)) {
    return res.status(400).json({ error: "Format KEY tidak valid." });
  }
  if (deviceId.length < 8 || deviceId.length > 200) {
    return res.status(400).json({ error: "deviceId tidak valid." });
  }

  const activate = db.transaction(() => {
    const row = db.prepare("SELECT id, status FROM keys WHERE key_hash=?").get(sha256(key));
    if (!row) return { error: "KEY tidak ditemukan." };
    if (row.status !== "UNUSED") return { error: "KEY sudah digunakan atau dicabut." };

    const activationToken = crypto.randomBytes(32).toString("base64url");
    const update = db.prepare(`
      UPDATE keys SET status='USED', used_at=?, device_hash=?
      WHERE id=? AND status='UNUSED'
    `).run(now(), sha256(deviceId), row.id);

    if (update.changes !== 1) return { error: "KEY sudah digunakan." };

    db.prepare(
      "INSERT INTO activations (key_id, activation_token_hash, created_at) VALUES (?, ?, ?)"
    ).run(row.id, sha256(activationToken), now());

    return { activationToken };
  });

  try {
    const result = activate();
    if (result.error) return res.status(409).json({ error: result.error });
    res.json({
      success: true,
      message: "Aktivasi berhasil. Simpan token aktivasi dengan aman.",
      activationToken: result.activationToken
    });
  } catch (_e) {
    res.status(500).json({ error: "Terjadi kesalahan server." });
  }
});

// Aplikasi memeriksa token aktivasi pada setiap pembukaan. Token tidak mengaktifkan KEY baru.
app.post("/api/verify", activationLimiter, (req, res) => {
  const token = String(req.body.activationToken || "");
  const deviceId = String(req.body.deviceId || "").trim();
  if (token.length < 32 || token.length > 200 || deviceId.length < 8 || deviceId.length > 200) {
    return res.status(400).json({ valid: false, error: "Data tidak valid." });
  }
  const row = db.prepare(`
    SELECT k.device_hash
    FROM activations a JOIN keys k ON k.id=a.key_id
    WHERE a.activation_token_hash=? AND k.status='USED'
  `).get(sha256(token));

  const valid = !!row && row.device_hash === sha256(deviceId);
  res.json({ valid });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Fahmi AI KEY server berjalan di port ${PORT}`);
});

/**
 * Smith & Bliss Wedding — Secure Upload & Static Server
 * Zero external dependencies (uses Node.js built-in http, fs, path, crypto).
 *
 * Modes:
 *  1. Supabase Cloud Storage mode (when SUPABASE_URL & SUPABASE_SERVICE_ROLE_KEY are set in .env)
 *     -> Issues short-lived Supabase Signed Upload URLs; browser uploads directly to private bucket.
 *  2. Local / Self-Hosted Storage mode (default when Supabase env vars are unset)
 *     -> Issues short-lived HMAC-signed upload URLs; streams files safely to ./wedding-uploads/.
 */

const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { URL } = require("url");

// Load .env if present
const ROOT_DIR = __dirname;
const envPath = path.join(ROOT_DIR, ".env");
if (fs.existsSync(envPath)) {
  const lines = fs.readFileSync(envPath, "utf8").split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eq = trimmed.indexOf("=");
    if (eq > 0) {
      const k = trimmed.slice(0, eq).trim();
      const v = trimmed.slice(eq + 1).trim();
      if (!process.env[k]) process.env[k] = v;
    }
  }
}

const PORT = Number(process.env.PORT || 3000);
const TOKEN_SECRET = process.env.UPLOAD_TOKEN_SECRET || crypto.randomBytes(32).toString("hex");
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";
const SUPABASE_URL = (process.env.SUPABASE_URL || "").replace(/\/$/, "");
const SUPABASE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
const SUPABASE_BUCKET = process.env.SUPABASE_BUCKET || "wedding-uploads";
const USE_SUPABASE = Boolean(SUPABASE_URL && SUPABASE_KEY);

const UPLOADS_ROOT = path.join(ROOT_DIR, "wedding-uploads", "smith-bliss-wedding");
const ALLOWED_CATEGORIES = new Set(["mehendi", "sangeet", "wedding-ceremony", "reception", "other-moments"]);

const PHOTO_MIMES = new Set(["image/jpeg", "image/jpg", "image/png", "image/webp", "image/heic", "image/heif"]);
const VIDEO_MIMES = new Set(["video/mp4", "video/quicktime", "video/webm"]);
const MAX_PHOTO_BYTES = 25 * 1024 * 1024;          // 25 MB per photo
const MAX_VIDEO_BYTES = 250 * 1024 * 1024;         // 250 MB per video
const MAX_TOTAL_STORAGE_BYTES = 1024 * 1024 * 1024 * 1024; // 1 TB total storage quota

const STATIC_MIMES = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".png": "image/png",
  ".webp": "image/webp",
  ".svg": "image/svg+xml",
  ".mp3": "audio/mpeg",
  ".mp4": "video/mp4",
  ".ics": "text/calendar; charset=utf-8"
};

function ensureDir(dirPath) {
  fs.mkdirSync(dirPath, { recursive: true });
}

function sanitizeFilename(name) {
  const base = path.basename(String(name || "upload")).replace(/[^a-zA-Z0-9._-]/g, "_");
  return base.slice(0, 120) || "file";
}

function signToken(payloadObj) {
  const data = Buffer.from(JSON.stringify(payloadObj)).toString("base64url");
  const sig = crypto.createHmac("sha256", TOKEN_SECRET).update(data).digest("base64url");
  return `${data}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes(".")) return null;
  const [data, sig] = token.split(".");
  const expected = crypto.createHmac("sha256", TOKEN_SECRET).update(data).digest("base64url");
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  try {
    const payload = JSON.parse(Buffer.from(data, "base64url").toString("utf8"));
    if (!payload.exp || Date.now() > payload.exp) return null;
    return payload;
  } catch {
    return null;
  }
}

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization"
};

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    ...CORS_HEADERS,
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store"
  });
  res.end(body);
}

function getUsedStorageBytes() {
  if (!fs.existsSync(UPLOADS_ROOT)) return 0;
  let total = 0;
  for (const cat of fs.readdirSync(UPLOADS_ROOT)) {
    const catDir = path.join(UPLOADS_ROOT, cat);
    if (!fs.statSync(catDir).isDirectory()) continue;
    for (const f of fs.readdirSync(catDir)) {
      if (f.endsWith(".meta.json")) continue;
      try {
        total += fs.statSync(path.join(catDir, f)).size;
      } catch { /* ignore */ }
    }
  }
  return total;
}

function readJsonBody(req, limitBytes = 32 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > limitBytes) {
        reject(new Error("Request body too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}"));
      } catch {
        reject(new Error("Invalid JSON"));
      }
    });
    req.on("error", reject);
  });
}

function validateUploadRequest({ filename, mimeType, size, category }) {
  const mime = String(mimeType || "").toLowerCase();
  const isPhoto = PHOTO_MIMES.has(mime);
  const isVideo = VIDEO_MIMES.has(mime);
  if (!isPhoto && !isVideo) {
    return { error: "Unsupported file format. Please choose JPG, PNG, WEBP, HEIC, MP4, MOV, or WEBM." };
  }
  const numSize = Number(size);
  if (!Number.isFinite(numSize) || numSize <= 0) {
    return { error: "Empty or invalid file size." };
  }
  const maxBytes = isPhoto ? MAX_PHOTO_BYTES : MAX_VIDEO_BYTES;
  if (numSize > maxBytes) {
    return { error: `This file is too large. Maximum allowed size is ${isPhoto ? "25 MB" : "250 MB"}.` };
  }
  const safeCat = ALLOWED_CATEGORIES.has(category) ? category : "other-moments";
  const safeName = sanitizeFilename(filename);
  const uniqueId = crypto.randomUUID ? crypto.randomUUID() : crypto.randomBytes(8).toString("hex");
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const objectKey = `smith-bliss-wedding/${safeCat}/${stamp}_${uniqueId}_${safeName}`;
  return { mime, isPhoto, numSize, safeCat, safeName, objectKey };
}

async function createSupabaseSignedUpload(objectKey) {
  const endpoint = `${SUPABASE_URL}/storage/v1/object/upload/sign/${SUPABASE_BUCKET}/${objectKey}`;
  const resp = await fetch(endpoint, {
    method: "POST",
    headers: {
      "Authorization": `Bearer ${SUPABASE_KEY}`,
      "apikey": SUPABASE_KEY,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ upsert: false })
  });
  if (!resp.ok) {
    const text = await resp.text();
    throw new Error(`Supabase sign error (${resp.status}): ${text}`);
  }
  const data = await resp.json();
  const signedPath = data.url || data.signedURL;
  return signedPath.startsWith("http") ? signedPath : `${SUPABASE_URL}/storage/v1${signedPath}`;
}

function collectMetadataList() {
  if (!fs.existsSync(UPLOADS_ROOT)) return [];
  const items = [];
  for (const cat of fs.readdirSync(UPLOADS_ROOT)) {
    const catDir = path.join(UPLOADS_ROOT, cat);
    if (!fs.statSync(catDir).isDirectory()) continue;
    for (const f of fs.readdirSync(catDir)) {
      if (!f.endsWith(".meta.json")) continue;
      try {
        items.push(JSON.parse(fs.readFileSync(path.join(catDir, f), "utf8")));
      } catch { /* skip malformed */ }
    }
  }
  return items.sort((a, b) => (b.uploadedAt || "").localeCompare(a.uploadedAt || ""));
}

const server = http.createServer(async (req, res) => {
  if (req.method === "OPTIONS") {
    res.writeHead(204, CORS_HEADERS);
    return res.end();
  }

  const reqUrl = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  const pathname = reqUrl.pathname;

  // Health / Storage Mode check
  if (req.method === "GET" && pathname === "/api/uploads/status") {
    const usedBytes = USE_SUPABASE ? 0 : getUsedStorageBytes();
    return sendJson(res, 200, {
      ok: true,
      storageProvider: USE_SUPABASE ? "supabase" : "local",
      quotaBytes: MAX_TOTAL_STORAGE_BYTES,
      usedBytes
    });
  }

  // Step 1: Request signed upload permission
  if (req.method === "POST" && pathname === "/api/uploads/request") {
    try {
      const body = await readJsonBody(req);
      const v = validateUploadRequest(body);
      if (v.error) return sendJson(res, 400, { error: v.error });

      if (!USE_SUPABASE) {
        const usedBytes = getUsedStorageBytes();
        if (usedBytes + v.numSize > MAX_TOTAL_STORAGE_BYTES) {
          return sendJson(res, 507, { error: "1 TB wedding storage quota reached." });
        }
      }

      if (USE_SUPABASE) {
        const uploadUrl = await createSupabaseSignedUpload(v.objectKey);
        return sendJson(res, 200, {
          provider: "supabase",
          uploadMethod: "PUT",
          uploadUrl,
          objectKey: v.objectKey,
          category: v.safeCat
        });
      }

      const token = signToken({
        objectKey: v.objectKey,
        category: v.safeCat,
        originalName: String(body.filename || v.safeName).slice(0, 200),
        mimeType: v.mime,
        expectedSize: v.numSize,
        maxBytes: v.isPhoto ? MAX_PHOTO_BYTES : MAX_VIDEO_BYTES,
        exp: Date.now() + 15 * 60 * 1000
      });

      const proto = String(req.headers["x-forwarded-proto"] || "http").split(",")[0].trim();
      const baseOrigin = `${proto}://${req.headers.host || `localhost:${PORT}`}`;
      return sendJson(res, 200, {
        provider: "local",
        uploadMethod: "PUT",
        uploadUrl: `${baseOrigin}/api/uploads/direct?token=${encodeURIComponent(token)}`,
        objectKey: v.objectKey,
        category: v.safeCat
      });
    } catch (err) {
      return sendJson(res, 400, { error: err.message || "Invalid upload request" });
    }
  }

  // Step 2: Direct signed PUT stream to local wedding-uploads storage
  if (req.method === "PUT" && pathname === "/api/uploads/direct") {
    const token = reqUrl.searchParams.get("token");
    const payload = verifyToken(token);
    if (!payload) {
      return sendJson(res, 403, { error: "Invalid or expired upload permission." });
    }

    const relKey = payload.objectKey.replace(/^smith-bliss-wedding\//, "");
    const destPath = path.resolve(UPLOADS_ROOT, relKey);
    if (!destPath.startsWith(UPLOADS_ROOT)) {
      return sendJson(res, 403, { error: "Invalid upload destination." });
    }
    ensureDir(path.dirname(destPath));

    let received = 0;
    let aborted = false;
    const writeStream = fs.createWriteStream(destPath, { flags: "wx" });

    req.on("data", (chunk) => {
      if (aborted) return;
      received += chunk.length;
      if (received > payload.maxBytes) {
        aborted = true;
        writeStream.destroy();
        fs.unlink(destPath, () => {});
        sendJson(res, 413, { error: "File exceeds maximum allowed size." });
        req.destroy();
      }
    });

    req.pipe(writeStream);

    writeStream.on("finish", () => {
      if (aborted) return;
      if (received === 0) {
        fs.unlink(destPath, () => {});
        return sendJson(res, 400, { error: "Empty file rejected." });
      }
      const deleteNonce = crypto.randomBytes(24).toString("hex");
      const deleteTokenHash = crypto.createHash("sha256").update(deleteNonce).digest("hex");
      const meta = {
        originalFilename: payload.originalName,
        storageKey: payload.objectKey,
        mimeType: payload.mimeType,
        size: received,
        category: payload.category,
        uploadedAt: new Date().toISOString(),
        status: "uploaded",
        deleteTokenHash
      };
      fs.writeFileSync(`${destPath}.meta.json`, JSON.stringify(meta, null, 2));
      const deleteToken = signToken({
        action: "delete",
        objectKey: payload.objectKey,
        nonce: deleteNonce,
        exp: Date.now() + 7 * 24 * 60 * 60 * 1000
      });
      sendJson(res, 200, { ok: true, metadata: meta, deleteToken });
    });

    writeStream.on("error", (err) => {
      if (aborted) return;
      aborted = true;
      fs.unlink(destPath, () => {});
      sendJson(res, 500, { error: "Storage write failed: " + err.message });
    });
    return;
  }

  // Step 3: Owner-only delete of an uploaded file using its signed deleteToken
  if (req.method === "DELETE" && pathname === "/api/uploads/item") {
    const token = reqUrl.searchParams.get("token");
    const payload = verifyToken(token);
    if (!payload || payload.action !== "delete" || !payload.objectKey || !payload.nonce) {
      return sendJson(res, 403, { error: "Unauthorized: invalid or expired delete permission." });
    }

    const relKey = payload.objectKey.replace(/^smith-bliss-wedding\//, "");
    const destPath = path.resolve(UPLOADS_ROOT, relKey);
    const metaPath = `${destPath}.meta.json`;
    if (!destPath.startsWith(UPLOADS_ROOT) || !fs.existsSync(metaPath)) {
      return sendJson(res, 404, { error: "Uploaded file not found." });
    }

    try {
      const meta = JSON.parse(fs.readFileSync(metaPath, "utf8"));
      const providedHash = crypto.createHash("sha256").update(String(payload.nonce)).digest("hex");
      if (
        !meta.deleteTokenHash ||
        providedHash.length !== meta.deleteTokenHash.length ||
        !crypto.timingSafeEqual(Buffer.from(providedHash), Buffer.from(meta.deleteTokenHash))
      ) {
        return sendJson(res, 403, { error: "Unauthorized: you can only remove files you uploaded." });
      }

      if (fs.existsSync(destPath)) fs.unlinkSync(destPath);
      if (fs.existsSync(metaPath)) fs.unlinkSync(metaPath);
      return sendJson(res, 200, { ok: true, deletedKey: payload.objectKey });
    } catch (err) {
      return sendJson(res, 500, { error: "Could not delete file: " + err.message });
    }
  }

  // Private Admin Endpoint (requires ADMIN_PASSWORD)
  if (req.method === "GET" && pathname === "/api/admin/uploads") {
    if (!ADMIN_PASSWORD) {
      return sendJson(res, 403, { error: "Admin access disabled (ADMIN_PASSWORD not configured)." });
    }
    const auth = req.headers.authorization || "";
    if (auth !== `Bearer ${ADMIN_PASSWORD}`) {
      return sendJson(res, 401, { error: "Unauthorized" });
    }
    const items = collectMetadataList();
    return sendJson(res, 200, { total: items.length, items });
  }

  // Static File Serving (index.html & assets/)
  if (req.method === "GET") {
    const safeRel = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
    // Never serve wedding-uploads, .env, or server.js publicly
    if (safeRel.startsWith("wedding-uploads") || safeRel.startsWith(".env") || safeRel === "server.js") {
      res.writeHead(403);
      return res.end("Forbidden");
    }
    const filePath = path.resolve(ROOT_DIR, safeRel);
    if (!filePath.startsWith(ROOT_DIR) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      res.writeHead(404);
      return res.end("Not Found");
    }
    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, { "Content-Type": STATIC_MIMES[ext] || "application/octet-stream" });
    fs.createReadStream(filePath).pipe(res);
    return;
  }

  res.writeHead(405);
  res.end("Method Not Allowed");
});

server.listen(PORT, () => {
  console.log(`Smith & Bliss Wedding Server running at http://localhost:${PORT}`);
  console.log(`Upload Storage Mode: ${USE_SUPABASE ? "Supabase Cloud Storage" : "Local Storage (./wedding-uploads/smith-bliss-wedding/)"}`);
});

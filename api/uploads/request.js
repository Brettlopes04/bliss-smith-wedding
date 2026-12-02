const crypto = require("crypto");
const path = require("path");

const ALLOWED_CATEGORIES = new Set(["mehendi", "sangeet", "wedding-ceremony", "reception", "other-moments"]);
const PHOTO_MIMES = new Set(["image/jpeg", "image/jpg", "image/png", "image/webp", "image/heic", "image/heif"]);
const VIDEO_MIMES = new Set(["video/mp4", "video/quicktime", "video/webm"]);
const MAX_PHOTO_BYTES = 25 * 1024 * 1024;
const MAX_VIDEO_BYTES = 250 * 1024 * 1024;

function sanitizeFilename(name) {
  const base = path.basename(String(name || "upload")).replace(/[^a-zA-Z0-9._-]/g, "_");
  return base.slice(0, 120) || "file";
}

function signDeleteToken(objectKey, secret) {
  const payload = { action: "delete", objectKey, exp: Date.now() + 7 * 24 * 60 * 60 * 1000 };
  const data = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = crypto.createHmac("sha256", secret).update(data).digest("base64url");
  return `${data}.${sig}`;
}

module.exports = async (req, res) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  if (req.method === "OPTIONS") return res.status(204).end();
  if (req.method !== "POST") return res.status(405).json({ error: "Method Not Allowed" });

  const SUPABASE_URL = (process.env.SUPABASE_URL || "").replace(/\/$/, "");
  const SUPABASE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
  const SUPABASE_BUCKET = process.env.SUPABASE_BUCKET || "wedding-uploads";
  const TOKEN_SECRET = process.env.UPLOAD_TOKEN_SECRET || SUPABASE_KEY;

  if (!SUPABASE_URL || !SUPABASE_KEY) {
    return res.status(500).json({ error: "Cloud storage not configured. Set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY in Vercel." });
  }

  const body = typeof req.body === "string" ? JSON.parse(req.body || "{}") : (req.body || {});
  const mime = String(body.mimeType || "").toLowerCase();
  const isPhoto = PHOTO_MIMES.has(mime);
  const isVideo = VIDEO_MIMES.has(mime);
  if (!isPhoto && !isVideo) {
    return res.status(400).json({ error: "Unsupported file format. Please choose JPG, PNG, WEBP, HEIC, MP4, MOV, or WEBM." });
  }

  const size = Number(body.size);
  const maxBytes = isPhoto ? MAX_PHOTO_BYTES : MAX_VIDEO_BYTES;
  if (!Number.isFinite(size) || size <= 0 || size > maxBytes) {
    return res.status(400).json({ error: `Invalid file size. Maximum allowed is ${isPhoto ? "25 MB" : "250 MB"}.` });
  }

  const safeCat = ALLOWED_CATEGORIES.has(body.category) ? body.category : "other-moments";
  const safeName = sanitizeFilename(body.filename);
  const uniqueId = crypto.randomUUID ? crypto.randomUUID() : crypto.randomBytes(8).toString("hex");
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const objectKey = `smith-bliss-wedding/${safeCat}/${stamp}_${uniqueId}_${safeName}`;

  const signEndpoint = `${SUPABASE_URL}/storage/v1/object/upload/sign/${SUPABASE_BUCKET}/${objectKey}`;
  const resp = await fetch(signEndpoint, {
    method: "POST",
    headers: {
      "Authorization": `Bearer ${SUPABASE_KEY}`,
      "apikey": SUPABASE_KEY,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ upsert: false })
  });

  if (!resp.ok) {
    const errText = await resp.text();
    return res.status(502).json({ error: `Supabase sign error (${resp.status}): ${errText}` });
  }

  const data = await resp.json();
  const signedPath = data.url || data.signedURL;
  const uploadUrl = signedPath.startsWith("http") ? signedPath : `${SUPABASE_URL}/storage/v1${signedPath}`;

  return res.status(200).json({
    provider: "supabase",
    uploadMethod: "PUT",
    uploadUrl,
    objectKey,
    category: safeCat,
    deleteToken: signDeleteToken(objectKey, TOKEN_SECRET)
  });
};

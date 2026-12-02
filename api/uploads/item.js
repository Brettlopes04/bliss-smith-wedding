const crypto = require("crypto");

function verifyDeleteToken(token, secret) {
  if (!token || !token.includes(".")) return null;
  const [data, sig] = token.split(".");
  const expected = crypto.createHmac("sha256", secret).update(data).digest("base64url");
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  try {
    const payload = JSON.parse(Buffer.from(data, "base64url").toString("utf8"));
    if (payload.action !== "delete" || !payload.objectKey || Date.now() > payload.exp) return null;
    return payload;
  } catch {
    return null;
  }
}

module.exports = async (req, res) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "DELETE, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  if (req.method === "OPTIONS") return res.status(204).end();
  if (req.method !== "DELETE") return res.status(405).json({ error: "Method Not Allowed" });

  const SUPABASE_URL = (process.env.SUPABASE_URL || "").replace(/\/$/, "");
  const SUPABASE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
  const SUPABASE_BUCKET = process.env.SUPABASE_BUCKET || "wedding-uploads";
  const TOKEN_SECRET = process.env.UPLOAD_TOKEN_SECRET || SUPABASE_KEY;

  const payload = verifyDeleteToken(req.query.token, TOKEN_SECRET);
  if (!payload) return res.status(403).json({ error: "Unauthorized: invalid or expired delete permission." });

  const delResp = await fetch(`${SUPABASE_URL}/storage/v1/object/${SUPABASE_BUCKET}/${payload.objectKey}`, {
    method: "DELETE",
    headers: {
      "Authorization": `Bearer ${SUPABASE_KEY}`,
      "apikey": SUPABASE_KEY
    }
  });

  if (!delResp.ok) {
    const txt = await delResp.text();
    return res.status(502).json({ error: `Could not delete from storage: ${txt}` });
  }

  return res.status(200).json({ ok: true, deletedKey: payload.objectKey });
};

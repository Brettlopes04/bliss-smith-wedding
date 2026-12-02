module.exports = async (req, res) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, OPTIONS");
  if (req.method === "OPTIONS") return res.status(204).end();

  const hasSupabase = Boolean(process.env.SUPABASE_URL && process.env.SUPABASE_SERVICE_ROLE_KEY);
  res.status(200).json({
    ok: true,
    platform: "vercel",
    storageProvider: hasSupabase ? "supabase" : "unconfigured",
    quotaBytes: 1024 * 1024 * 1024 * 1024
  });
};

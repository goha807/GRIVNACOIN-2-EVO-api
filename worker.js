const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, PUT, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, X-Telegram-Init-Data",
  "Access-Control-Max-Age": "86400"
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...cors }
  });
}

function hex(bytes) {
  return [...new Uint8Array(bytes)].map(b => b.toString(16).padStart(2, "0")).join("");
}

async function hmac(keyBytes, message) {
  const key = await crypto.subtle.importKey(
    "raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message)));
}

async function verifyTelegram(initData, botToken) {
  if (!initData || !botToken) return null;
  const params = new URLSearchParams(initData);
  const receivedHash = params.get("hash");
  const authDate = Number(params.get("auth_date"));
  if (!receivedHash || !authDate) return null;

  // Reject stale Telegram launch payloads (24 hours).
  if (!Number.isFinite(authDate) || Math.abs(Date.now() / 1000 - authDate) > 86400) return null;

  params.delete("hash");
  params.delete("signature");
  const dataCheckString = [...params.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");

  const secretKey = await hmac(new TextEncoder().encode(botToken), "WebAppData");
  const calculatedHash = hex(await hmac(secretKey, dataCheckString));
  if (calculatedHash.length !== receivedHash.length) return null;

  let mismatch = 0;
  for (let i = 0; i < calculatedHash.length; i++) {
    mismatch |= calculatedHash.charCodeAt(i) ^ receivedHash.charCodeAt(i);
  }
  if (mismatch !== 0) return null;

  try {
    const user = JSON.parse(params.get("user") || "null");
    return user && user.id ? user : null;
  } catch {
    return null;
  }
}

async function supabaseRequest(env, path, method = "GET", body) {
  const url = `${env.SUPABASE_URL.replace(/\/$/, "")}/rest/v1/${path}`;
  const response = await fetch(url, {
    method,
    headers: {
      "apikey": env.SUPABASE_SERVICE_ROLE_KEY,
      "Authorization": `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
      "Content-Type": "application/json",
      "Prefer": "resolution=merge-duplicates,return=minimal"
    },
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  if (!response.ok) {
    const detail = await response.text();
    console.error("Supabase error", response.status, detail);
    throw new Error("Database request failed");
  }
  if (response.status === 204 || method === "POST") return null;
  return response.json();
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return new Response(null, { headers: cors });
    const url = new URL(request.url);
    if (url.pathname === "/") return json({ service: "Grivnacoin API", ok: true });
    if (url.pathname !== "/api/state") return json({ error: "Not found" }, 404);
    if (!["GET", "PUT"].includes(request.method)) return json({ error: "Method not allowed" }, 405);

    try {
      const initData = request.headers.get("X-Telegram-Init-Data") || "";
      const user = await verifyTelegram(initData, env.TELEGRAM_BOT_TOKEN);
      if (!user) return json({ error: "Telegram authorization failed. Reopen the Mini App." }, 401);

      const id = encodeURIComponent(String(user.id));
      if (request.method === "GET") {
        const rows = await supabaseRequest(
          env, `grivnacoin_profiles?telegram_id=eq.${id}&select=state&limit=1`
        );
        return json({ state: rows && rows.length ? rows[0].state : null });
      }

      const raw = await request.text();
      if (raw.length > 200000) return json({ error: "Save is too large" }, 413);
      let payload;
      try { payload = JSON.parse(raw); } catch { return json({ error: "Invalid JSON" }, 400); }
      if (!payload || !payload.state || typeof payload.state !== "object" || Array.isArray(payload.state)) {
        return json({ error: "Invalid save data" }, 400);
      }

      await supabaseRequest(env, "grivnacoin_profiles?on_conflict=telegram_id", "POST", {
        telegram_id: user.id,
        telegram_username: user.username || null,
        state: payload.state,
        updated_at: new Date().toISOString()
      });
      return json({ ok: true });
    } catch (error) {
      console.error(error);
      return json({ error: "Server/database error" }, 500);
    }
  }
};

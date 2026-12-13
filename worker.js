const json = (d, s = 200) =>
  new Response(JSON.stringify(d), {
    status: s,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });

async function sha(s) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
}

async function authed(req, env) {
  const pass = env.ADMIN_PASSWORD || "";
  if (!pass) return false;
  const a = await sha(pass);
  const b = await sha(req.headers.get("x-admin-password") || "");
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (!url.pathname.startsWith("/api/")) return env.ASSETS.fetch(req);
    const path = url.pathname.slice(5);

    if (req.method === "GET" && path === "content") {
      return json((await env.KV.get("content", "json")) ?? {});
    }

    if (req.method === "GET" && path.startsWith("img/")) {
      const key = path.slice(4);
      if (!/^[a-f0-9-]{36}$/.test(key)) return new Response("Not found", { status: 404 });
      const data = await env.KV.get("img:" + key, "arrayBuffer");
      if (!data) return new Response("Not found", { status: 404 });
      return new Response(data, {
        headers: { "content-type": "image/jpeg", "cache-control": "public, max-age=31536000, immutable" },
      });
    }

    if (req.method === "POST") {
      if (!(await authed(req, env))) {
        await new Promise((r) => setTimeout(r, 800));
        return json({ error: "Неверный пароль" }, 401);
      }
      if (path === "login") return json({ ok: true });

      if (path === "content") {
        const body = await req.json();
        const clean = {};
        for (const [k, v] of Object.entries(body || {})) {
          if (/^[\w-]{1,60}$/.test(k) && typeof v === "string" && v.length < 5000) clean[k] = v;
        }
        await env.KV.put("content", JSON.stringify(clean));
        return json({ ok: true });
      }

      if (path === "img") {
        const buf = await req.arrayBuffer();
        if (!buf.byteLength || buf.byteLength > 5000000) return json({ error: "Файл пустой или больше 5 МБ" }, 413);
        const key = crypto.randomUUID();
        await env.KV.put("img:" + key, buf);
        return json({ url: "/api/img/" + key });
      }
    }
    return json({ error: "Not found" }, 404);
  },
};

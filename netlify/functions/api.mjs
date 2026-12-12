import { getStore } from "@netlify/blobs";
import { timingSafeEqual } from "node:crypto";

const json = (d, s = 200) =>
  new Response(JSON.stringify(d), {
    status: s,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });

function authed(req) {
  const pass = Netlify.env.get("ADMIN_PASSWORD") || "";
  const a = Buffer.from(pass);
  const b = Buffer.from(req.headers.get("x-admin-password") || "");
  return a.length > 0 && a.length === b.length && timingSafeEqual(a, b);
}

export default async (req) => {
  const path = new URL(req.url).pathname.replace(/^\/api\/?/, "");
  const site = getStore({ name: "site", consistency: "strong" });
  const imgs = getStore({ name: "images", consistency: "strong" });

  if (req.method === "GET" && path === "content") {
    return json((await site.get("content", { type: "json" })) ?? {});
  }

  if (req.method === "GET" && path.startsWith("img/")) {
    const key = path.slice(4);
    if (!/^[a-f0-9-]{36}$/.test(key)) return new Response("Not found", { status: 404 });
    const data = await imgs.get(key, { type: "arrayBuffer" });
    if (!data) return new Response("Not found", { status: 404 });
    return new Response(data, {
      headers: { "content-type": "image/jpeg", "cache-control": "public, max-age=31536000, immutable" },
    });
  }

  if (req.method === "POST") {
    if (!authed(req)) {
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
      await site.setJSON("content", clean);
      return json({ ok: true });
    }

    if (path === "img") {
      const buf = await req.arrayBuffer();
      if (!buf.byteLength || buf.byteLength > 5_000_000) return json({ error: "Файл пустой или больше 5 МБ" }, 413);
      const key = crypto.randomUUID();
      await imgs.set(key, buf);
      return json({ url: "/api/img/" + key });
    }
  }
  return json({ error: "Not found" }, 404);
};

export const config = { path: "/api/*" };

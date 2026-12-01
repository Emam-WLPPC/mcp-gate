// Minimal OAuth 2.1 gate in front of a bearer-protected MCP server.
// Stateless: client ids, codes and tokens are HMAC-signed. No dependencies.
const http = require("http");
const https = require("https");
const crypto = require("crypto");
const { URL } = require("url");

const PORT = process.env.PORT || 8080;
const PUBLIC_URL = (process.env.PUBLIC_URL || "").replace(/\/$/, "");
const UPSTREAM_URL = process.env.UPSTREAM_URL; // e.g. https://host/mcp
const UPSTREAM_TOKEN = process.env.UPSTREAM_TOKEN;
const LOGIN_PASSWORD = process.env.LOGIN_PASSWORD;
const SECRET = process.env.SIGNING_SECRET;
const ALLOWED_REDIRECTS = (process.env.ALLOWED_REDIRECTS ||
  "https://claude.ai/api/mcp/auth_callback,https://claude.com/api/mcp/auth_callback")
  .split(",").map((s) => s.trim()).filter(Boolean);

for (const [k, v] of Object.entries({ PUBLIC_URL, UPSTREAM_URL, UPSTREAM_TOKEN, LOGIN_PASSWORD, SECRET })) {
  if (!v) { console.error("Missing env " + k); process.exit(1); }
}

const b64u = (b) => Buffer.from(b).toString("base64url");
const sign = (obj) => {
  const p = b64u(JSON.stringify(obj));
  const s = crypto.createHmac("sha256", SECRET).update(p).digest("base64url");
  return p + "." + s;
};
const verify = (tok, type) => {
  if (typeof tok !== "string" || tok.split(".").length !== 2) return null;
  const [p, s] = tok.split(".");
  const exp = crypto.createHmac("sha256", SECRET).update(p).digest("base64url");
  const a = Buffer.from(s), b = Buffer.from(exp);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  let o; try { o = JSON.parse(Buffer.from(p, "base64url").toString()); } catch { return null; }
  if (o.t !== type || !o.exp || o.exp < Date.now() / 1000) return null;
  return o;
};
const now = () => Math.floor(Date.now() / 1000);
const redirectOk = (u) => ALLOWED_REDIRECTS.includes(u);

const used = new Set(); // single-use codes (in memory)
const attempts = new Map(); // ip -> [timestamps]
const tooMany = (ip) => {
  const t = (attempts.get(ip) || []).filter((x) => x > Date.now() - 10 * 60 * 1000);
  attempts.set(ip, t);
  return t.length >= 5;
};

const json = (res, code, obj, extra = {}) => {
  res.writeHead(code, { "content-type": "application/json", "cache-control": "no-store", ...extra });
  res.end(JSON.stringify(obj));
};
const readBody = (req) => new Promise((resolve) => {
  let d = ""; req.on("data", (c) => { d += c; if (d.length > 1e5) req.destroy(); });
  req.on("end", () => resolve(d));
});
const parseForm = (s) => Object.fromEntries(new URLSearchParams(s));
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const metaProtected = () => ({
  resource: PUBLIC_URL + "/mcp",
  authorization_servers: [PUBLIC_URL],
  bearer_methods_supported: ["header"],
});
const metaAuth = () => ({
  issuer: PUBLIC_URL,
  authorization_endpoint: PUBLIC_URL + "/authorize",
  token_endpoint: PUBLIC_URL + "/token",
  registration_endpoint: PUBLIC_URL + "/register",
  response_types_supported: ["code"],
  grant_types_supported: ["authorization_code", "refresh_token"],
  code_challenge_methods_supported: ["S256"],
  token_endpoint_auth_methods_supported: ["none"],
});

function loginPage(q, err) {
  const hidden = ["client_id", "redirect_uri", "code_challenge", "state"]
    .map((k) => `<input type="hidden" name="${k}" value="${esc(q[k] || "")}">`).join("");
  return `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in</title><body style="font-family:system-ui;max-width:360px;margin:15vh auto;padding:0 16px">
<h2>WhatsApp connector</h2><p>Enter the password to connect.</p>
${err ? `<p style="color:#b00">${esc(err)}</p>` : ""}
<form method="post" action="/authorize">${hidden}
<input type="password" name="password" autofocus required style="width:100%;padding:8px;margin:8px 0">
<button style="padding:8px 16px">Connect</button></form></body>`;
}

function validAuthParams(q) {
  const c = verify(q.client_id, "client");
  if (!c) return "Unknown client";
  if (!redirectOk(q.redirect_uri) || !c.ru.includes(q.redirect_uri)) return "Redirect not allowed";
  if (!q.code_challenge) return "PKCE required";
  return null;
}

const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, PUBLIC_URL);
  const path = u.pathname;
  try {
    if (path === "/healthz") return json(res, 200, { ok: true });

    if (path.startsWith("/.well-known/oauth-protected-resource")) return json(res, 200, metaProtected());
    if (path.startsWith("/.well-known/oauth-authorization-server") ||
        path.startsWith("/.well-known/openid-configuration")) return json(res, 200, metaAuth());

    if (path === "/register" && req.method === "POST") {
      let body = {}; try { body = JSON.parse(await readBody(req)); } catch {}
      const ru = (body.redirect_uris || []).filter(redirectOk);
      if (!ru.length) return json(res, 400, { error: "invalid_redirect_uri" });
      const client_id = sign({ t: "client", ru, exp: now() + 3600 * 24 * 365 });
      return json(res, 201, {
        client_id, redirect_uris: ru, token_endpoint_auth_method: "none",
        grant_types: ["authorization_code", "refresh_token"], response_types: ["code"],
        client_name: body.client_name || "client",
      });
    }

    if (path === "/authorize" && req.method === "GET") {
      const q = Object.fromEntries(u.searchParams);
      const bad = validAuthParams(q);
      if (bad) { res.writeHead(400); return res.end(bad); }
      res.writeHead(200, { "content-type": "text/html", "cache-control": "no-store" });
      return res.end(loginPage(q));
    }

    if (path === "/authorize" && req.method === "POST") {
      const f = parseForm(await readBody(req));
      const bad = validAuthParams(f);
      if (bad) { res.writeHead(400); return res.end(bad); }
      const ip = (req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim();
      if (tooMany(ip)) { res.writeHead(429, { "content-type": "text/html" }); return res.end(loginPage(f, "Too many tries. Wait 10 minutes.")); }
      const a = Buffer.from(crypto.createHash("sha256").update(f.password || "").digest());
      const b = Buffer.from(crypto.createHash("sha256").update(LOGIN_PASSWORD).digest());
      if (!crypto.timingSafeEqual(a, b)) {
        attempts.get(ip).push(Date.now());
        res.writeHead(401, { "content-type": "text/html" });
        return res.end(loginPage(f, "Wrong password."));
      }
      const code = sign({ t: "code", cid: f.client_id, ru: f.redirect_uri, ch: f.code_challenge, exp: now() + 300, n: crypto.randomUUID() });
      const r = new URL(f.redirect_uri);
      r.searchParams.set("code", code);
      if (f.state) r.searchParams.set("state", f.state);
      res.writeHead(302, { location: r.toString() });
      return res.end();
    }

    if (path === "/token" && req.method === "POST") {
      const raw = await readBody(req);
      const ct = req.headers["content-type"] || "";
      const f = ct.includes("json") ? JSON.parse(raw || "{}") : parseForm(raw);
      const mk = () => ({
        access_token: sign({ t: "access", exp: now() + 3600 }),
        refresh_token: sign({ t: "refresh", exp: now() + 3600 * 24 * 90 }),
        token_type: "Bearer", expires_in: 3600,
      });
      if (f.grant_type === "authorization_code") {
        const c = verify(f.code, "code");
        if (!c || used.has(c.n)) return json(res, 400, { error: "invalid_grant" });
        if (c.ru !== f.redirect_uri || c.cid !== f.client_id) return json(res, 400, { error: "invalid_grant" });
        const ch = crypto.createHash("sha256").update(f.code_verifier || "").digest("base64url");
        if (ch !== c.ch) return json(res, 400, { error: "invalid_grant" });
        used.add(c.n); setTimeout(() => used.delete(c.n), 600000);
        return json(res, 200, mk());
      }
      if (f.grant_type === "refresh_token") {
        if (!verify(f.refresh_token, "refresh")) return json(res, 400, { error: "invalid_grant" });
        return json(res, 200, mk());
      }
      return json(res, 400, { error: "unsupported_grant_type" });
    }

    if (path === "/mcp" || path.startsWith("/mcp/")) {
      const h = req.headers.authorization || "";
      const tok = h.startsWith("Bearer ") ? h.slice(7) : "";
      if (!verify(tok, "access")) {
        return json(res, 401, { error: "unauthorized" }, {
          "www-authenticate": `Bearer resource_metadata="${PUBLIC_URL}/.well-known/oauth-protected-resource"`,
        });
      }
      const up = new URL(UPSTREAM_URL);
      const headers = { ...req.headers, host: up.host, authorization: "Bearer " + UPSTREAM_TOKEN };
      const lib = up.protocol === "https:" ? https : http;
      const p = lib.request({
        protocol: up.protocol, hostname: up.hostname, port: up.port || undefined,
        path: up.pathname + u.search, method: req.method, headers,
      }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); });
      p.on("error", () => { if (!res.headersSent) res.writeHead(502); res.end(); });
      res.on("close", () => p.destroy());
      req.pipe(p);
      return;
    }

    res.writeHead(404); res.end("Not found");
  } catch (e) {
    console.error(e);
    if (!res.headersSent) res.writeHead(500);
    res.end();
  }
});
server.listen(PORT, () => console.log("gate listening on " + PORT));

// Cloudflare Pages Function: handles every /api/* request.
// Needs: D1 binding named DB (database kian) and a secret named SECRET.

const ORIGIN = "https://kianalburo-max.github.io";
const enc = new TextEncoder();

const TABLES = {
  members: {
    fields: ["first_name", "last_name", "email", "phone", "address"],
    required: ["first_name", "last_name"],
  },
  books: {
    fields: ["title", "author", "genre", "isbn", "copies_available"],
    required: ["title"],
  },
};

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": ORIGIN,
    "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
  };
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", ...corsHeaders() },
  });
}

const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const b64url = (buf) => b64(buf).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64url = (s) => unb64(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));

// ---------- passwords ----------
async function derive(password, salt) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  return crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" }, key, 256);
}

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return b64(salt) + ":" + b64(await derive(password, salt));
}

async function checkPassword(password, stored) {
  if (!stored) return false;
  const [saltB64, hashB64] = stored.split(":");
  const bits = await derive(password, unb64(saltB64));
  return b64(bits) === hashB64;
}

// ---------- tokens ----------
async function hmacKey(env) {
  return crypto.subtle.importKey("raw", enc.encode(env.SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

async function makeToken(env, user) {
  const payload = btoa(JSON.stringify({ id: user.id, username: user.username, exp: Date.now() + 12 * 3600 * 1000 }));
  const sig = await crypto.subtle.sign("HMAC", await hmacKey(env), enc.encode(payload));
  return payload + "." + b64url(sig);
}

async function authUser(request, env) {
  const header = request.headers.get("Authorization") || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  const [payload, sig] = token.split(".");
  if (!payload || !sig) return null;
  const ok = await crypto.subtle.verify("HMAC", await hmacKey(env), unb64url(sig), enc.encode(payload));
  if (!ok) return null;
  const data = JSON.parse(atob(payload));
  return data.exp > Date.now() ? data : null;
}

// ---------- members and books ----------
async function crud(env, table, id, request, url) {
  const { fields, required } = TABLES[table];
  const method = request.method;

  if (method === "GET") {
    const q = url.searchParams.get("q");
    if (id) {
      const row = await env.DB.prepare(`SELECT * FROM ${table} WHERE id = ?`).bind(id).first();
      return row ? json(row) : json({ error: "Not found" }, 404);
    }
    if (q) {
      const where = fields.map((f) => `${f} LIKE ?1`).join(" OR ");
      const { results } = await env.DB.prepare(`SELECT * FROM ${table} WHERE ${where} ORDER BY id DESC`).bind(`%${q}%`).all();
      return json(results);
    }
    const { results } = await env.DB.prepare(`SELECT * FROM ${table} ORDER BY id DESC`).all();
    return json(results);
  }

  if (method === "POST") {
    const body = await request.json();
    for (const f of required) if (!body[f]) return json({ error: `${f} is required` }, 400);
    const cols = fields.filter((f) => body[f] !== undefined);
    const res = await env.DB.prepare(
      `INSERT INTO ${table} (${cols.join(",")}) VALUES (${cols.map(() => "?").join(",")})`
    ).bind(...cols.map((c) => body[c])).run();
    return json({ id: res.meta.last_row_id }, 201);
  }

  if (method === "PUT" && id) {
    const body = await request.json();
    const cols = fields.filter((f) => body[f] !== undefined);
    if (!cols.length) return json({ error: "Nothing to update" }, 400);
    await env.DB.prepare(`UPDATE ${table} SET ${cols.map((c) => `${c} = ?`).join(",")} WHERE id = ?`)
      .bind(...cols.map((c) => body[c]), id).run();
    return json({ ok: true });
  }

  if (method === "DELETE" && id) {
    await env.DB.prepare(`DELETE FROM ${table} WHERE id = ?`).bind(id).run();
    return json({ ok: true });
  }

  return json({ error: "Method not allowed" }, 405);
}

// ---------- librarians ----------
async function librarians(env, id, request) {
  const method = request.method;
  const SAFE = "id, first_name, last_name, email, phone, username";

  if (method === "GET") {
    if (id) {
      const row = await env.DB.prepare(`SELECT ${SAFE} FROM librarians WHERE id = ?`).bind(id).first();
      return row ? json(row) : json({ error: "Not found" }, 404);
    }
    const { results } = await env.DB.prepare(`SELECT ${SAFE} FROM librarians ORDER BY id DESC`).all();
    return json(results);
  }

  if (method === "POST") {
    const b = await request.json();
    if (!b.first_name || !b.last_name) return json({ error: "Name is required" }, 400);
    if (!b.password || b.password.length < 6) return json({ error: "Password must be 6+ characters" }, 400);
    const hash = await hashPassword(b.password);
    const res = await env.DB.prepare(
      "INSERT INTO librarians (first_name, last_name, email, phone, username, password_hash) VALUES (?,?,?,?,?,?)"
    ).bind(b.first_name, b.last_name, b.email ?? null, b.phone ?? null, b.username ?? null, hash).run();
    return json({ id: res.meta.last_row_id }, 201);
  }

  if (method === "PUT" && id) {
    const b = await request.json();
    const sets = [];
    const vals = [];
    for (const f of ["first_name", "last_name", "email", "phone", "username"]) {
      if (b[f] !== undefined) { sets.push(`${f} = ?`); vals.push(b[f]); }
    }
    if (b.password) {
      if (b.password.length < 6) return json({ error: "Password must be 6+ characters" }, 400);
      sets.push("password_hash = ?");
      vals.push(await hashPassword(b.password));
    }
    if (!sets.length) return json({ error: "Nothing to update" }, 400);
    await env.DB.prepare(`UPDATE librarians SET ${sets.join(",")} WHERE id = ?`).bind(...vals, id).run();
    return json({ ok: true });
  }

  if (method === "DELETE" && id) {
    await env.DB.prepare("DELETE FROM librarians WHERE id = ?").bind(id).run();
    return json({ ok: true });
  }

  return json({ error: "Method not allowed" }, 405);
}

// ---------- router ----------
async function route(request, env) {
  const url = new URL(request.url);
  const parts = url.pathname.split("/").filter(Boolean);
  const [, resource, id] = parts;

  if (resource === "login" && request.method === "POST") {
    const { username, password } = await request.json();
    const user = await env.DB.prepare("SELECT id, username, password_hash FROM librarians WHERE username = ?")
      .bind(username).first();
    if (!user || !(await checkPassword(password || "", user.password_hash))) {
      return json({ error: "Invalid username or password" }, 401);
    }
    return json({ token: await makeToken(env, user), username: user.username });
  }

  if (resource === "setup" && request.method === "POST") {
    const row = await env.DB.prepare("SELECT COUNT(*) AS n FROM librarians WHERE password_hash IS NOT NULL").first();
    if (row.n > 0) return json({ error: "Setup already done" }, 403);
    const { id: libId, username, password } = await request.json();
    if (!libId || !username || !password || password.length < 6) {
      return json({ error: "id, username and a 6+ character password are required" }, 400);
    }
    await env.DB.prepare("UPDATE librarians SET username = ?, password_hash = ? WHERE id = ?")
      .bind(username, await hashPassword(password), libId).run();
    return json({ ok: true });
  }

  const user = await authUser(request, env);
  if (!user) return json({ error: "Unauthorized" }, 401);

  if (TABLES[resource]) return crud(env, resource, id, request, url);
  if (resource === "librarians") return librarians(env, id, request);

  return json({ error: "Not found" }, 404);
}

export async function onRequest({ request, env }) {
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders() });
  try {
    return await route(request, env);
  } catch (e) {
    return json({ error: e.message }, 500);
  }
}
// ============================================================
// SOC TRAINER SERVER — zero-dependency Node (>= 22.5)
// Serves the frontend + a JSON API
// ============================================================
import http from "node:http";
import { readFileSync, existsSync, createReadStream, statSync } from "node:fs";
import path from "node:path";

// ─── .env loader (no deps) ───────────────────────────────────
const ROOT = path.join(import.meta.dirname, "..");
const envFile = path.join(ROOT, ".env");
if (existsSync(envFile)) {
  for (const line of readFileSync(envFile, "utf8").split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
    if (m && !(m[1] in process.env)) process.env[m[1]] = m[2].replace(/^["']|["']$/g, "");
  }
}

const { db, now } = await import("./db.js");
const Auth = await import("./auth.js");
const Intel = await import("./intel.js");
const { aiEnabled, groqChat } = await import("./ai.js");
const { generateIncident } = await import("./casegen.js");
const {
  buildEvaluationPrompt, buildEvaluationMessage, RESPONSE_MODES, CATEGORY_LABELS, DIFFICULTY_LABELS,
  buildStructuredEvaluationPrompt, validateEvaluationReport, renderEvaluationReport,
} = await import("../prompts.js");

// ─── NEW: Case Loader + generated-log parser ────────────────
const { listCases, loadCase } = await import("./case_loader.js");
const { buildCaseFromManifest } = await import("./log_parser.js");

const PORT = parseInt(process.env.PORT || "8090", 10);
const ALLOW_GUEST = process.env.ALLOW_GUEST !== "false";
const ALLOW_REGISTER = process.env.ALLOW_REGISTER !== "false";

const DIFFS = new Set(["tier1", "tier2", "tier3", "apt"]);
const CATS = new Set(Object.keys(CATEGORY_LABELS));
const MODES = new Set(Object.keys(RESPONSE_MODES));

// ─── per-IP/user rate limits (in-memory sliding window) ──────
const buckets = new Map();
function limit(key, max, windowMs) {
  const t = now();
  const hits = (buckets.get(key) || []).filter((x) => t - x < windowMs);
  if (hits.length >= max) throw Auth.httpErr(429, "Rate limit — slow down.");
  hits.push(t);
  buckets.set(key, hits);
}

// ─── helpers ─────────────────────────────────────────────────
function send(res, status, body, headers = {}) {
  const data = JSON.stringify(body);
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...headers });
  res.end(data);
}
function readBody(req, maxBytes = 64_000) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > maxBytes) { reject(Auth.httpErr(413, "Payload too large.")); req.destroy(); return; }
      chunks.push(c);
    });
    req.on("end", () => {
      try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : {}); }
      catch { reject(Auth.httpErr(400, "Malformed JSON body.")); }
    });
    req.on("error", reject);
  });
}
const ip = (req) => (req.socket.remoteAddress || "?").replace(/^::ffff:/, "");
function requireUser(req) {
  const user = Auth.sessionUser(req);
  if (!user) throw Auth.httpErr(401, "Sign in required.");
  return user;
}

const entryFromRow = (r) => ({
  score: r.score, accuracy: r.accuracy, grade: r.grade,
  responseTime: r.response_time, findingsStat: r.findings_stat, falsePins: r.false_pins || 0,
  scenario: r.scenario, evaluation: r.evaluation, userPlan: r.user_plan,
  modeId: r.mode, category: r.category, difficulty: r.difficulty,
  categoryLabel: CATEGORY_LABELS[r.category] || r.category,
  difficultyLabel: DIFFICULTY_LABELS[r.difficulty] || r.difficulty,
  timestamp: new Date(r.created_at).toLocaleString("en-GB", { hour12: false }),
});

// ─── API routes ──────────────────────────────────────────────
const routes = {
  "GET /api/health": async (req, res) => {
    send(res, 200, {
      ok: true, mode: "managed",
      features: { ai: aiEnabled(), ...Intel.intelFeatures() },
      allowGuest: ALLOW_GUEST, allowRegister: ALLOW_REGISTER,
    });
  },

  // ==================== NEW: GENERATED CASES ====================
  "GET /api/cases": async (req, res) => {
    try {
      const cases = await listCases();
      send(res, 200, cases);
    } catch (err) {
      console.error("List cases error:", err);
      send(res, 500, { error: "Failed to list cases" });
    }
  },

  "GET /api/cases/:caseId": async (req, res) => {
    const caseId = req.params?.caseId || req.url.split('/').pop();
    try {
      const data = await loadCase(caseId);
      // transform raw logs + manifest into a board-ready case object
      const caseObj = buildCaseFromManifest(data.manifest, data.logs, caseId);
      send(res, 200, { manifest: data.manifest, caseObj });
    } catch (err) {
      console.error("Load case error:", err);
      send(res, 404, { error: err.message || "Case not found" });
    }
  },

  "POST /api/auth/register": async (req, res) => {
    if (!ALLOW_REGISTER) throw Auth.httpErr(403, "Registration is disabled — ask your administrator.");
    Auth.throttleLogin(ip(req));
    const { username, password, name } = await readBody(req);
    const user = Auth.createUser(username, password, name);
    const token = Auth.createSession(user.id);
    send(res, 201, { user }, { "Set-Cookie": Auth.sessionCookie(token, req) });
  },

  "POST /api/auth/login": async (req, res) => {
    Auth.throttleLogin(ip(req));
    const { username, password } = await readBody(req);
    const user = Auth.verifyUser(username, password);
    const token = Auth.createSession(user.id);
    send(res, 200, { user }, { "Set-Cookie": Auth.sessionCookie(token, req) });
  },

  "POST /api/auth/logout": async (req, res) => {
    Auth.destroySession(Auth.readCookie(req, "soc_session"));
    send(res, 200, { ok: true }, { "Set-Cookie": Auth.clearCookie(req) });
  },

  "GET /api/me": async (req, res) => {
    const user = requireUser(req);
    send(res, 200, { user });
  },

  "POST /api/scenario": async (req, res) => {
    const user = requireUser(req);
    limit(`scen:${user.id}`, 6, 60_000);
    const { difficulty, category } = await readBody(req);
    if (!DIFFS.has(difficulty) || !CATS.has(category)) throw Auth.httpErr(400, "Invalid difficulty or category.");
    let result;
    try { result = await generateIncident(difficulty, category); }
    catch (err) {
      if (err.code === "NO_AI") throw Auth.httpErr(503, "NO_AI");
      throw Auth.httpErr(502, err.message || "Scenario generation failed.");
    }
    db.prepare("INSERT INTO scenarios (user_id, category, difficulty, seed, scenario, case_json, created_at) VALUES (?,?,?,?,?,?,?)")
      .run(user.id, category, difficulty, JSON.stringify(result.seed || null), result.scenario, result.caseObj ? JSON.stringify(result.caseObj) : null, now());
    send(res, 200, result);
  },

  "POST /api/evaluate": async (req, res) => {
    const user = requireUser(req);
    limit(`eval:${user.id}`, 6, 60_000);
    const { mode, scenario, plan } = await readBody(req, 128_000);
    if (!MODES.has(mode)) throw Auth.httpErr(400, "Invalid mode.");
    if (typeof plan !== "string" || plan.trim().length < 50) throw Auth.httpErr(400, "Response too short.");
    if (typeof scenario !== "string" || !scenario.trim()) throw Auth.httpErr(400, "Missing scenario.");
    const message = buildEvaluationMessage(scenario.slice(0, 30_000), plan.slice(0, 16_000), mode);
    try {
      try {
        const text = await groqChat({
          system: buildStructuredEvaluationPrompt(mode),
          user: message, json: true, temperature: 0.2, maxTokens: 2200,
        });
        const report = validateEvaluationReport(JSON.parse(text), mode);
        if (report) return send(res, 200, { evaluation: renderEvaluationReport(report), report });
        console.warn("[evaluate] structured report failed validation — falling back to freetext");
      } catch (err) {
        if (err.code === "NO_AI") throw err;
        console.warn("[evaluate] structured grading failed:", err.message);
      }
      const evaluation = await groqChat({ system: buildEvaluationPrompt(mode), user: message, maxTokens: 2000 });
      send(res, 200, { evaluation });
    } catch (err) {
      if (err.code === "NO_AI") throw Auth.httpErr(503, "NO_AI");
      throw Auth.httpErr(502, err.message || "Evaluation failed.");
    }
  },

  "POST /api/attempts": async (req, res) => {
    const user = requireUser(req);
    limit(`save:${user.id}`, 10, 60_000);
    const b = await readBody(req, 128_000);
    const modeOk = MODES.has(b.modeId) || b.modeId === "assessment";
    if (!CATS.has(b.category) || !DIFFS.has(b.difficulty) || !modeOk) throw Auth.httpErr(400, "Invalid attempt fields.");
    const score = Math.max(0, Math.min(10, parseFloat(b.score) || 0));
    const diffBonus = { tier1: 10, tier2: 25, tier3: 45, apt: 70 }[b.difficulty] || 0;
    const invXP = Math.max(0, Math.min(150, parseInt(b.invXP, 10) || 0));
    const gained = Math.round(score * 30 + diffBonus) + invXP;
    let report = null;
    if (b.report && typeof b.report === "object") {
      try { report = JSON.stringify(b.report).slice(0, 20_000); } catch { report = null; }
    }
    db.prepare(
      "INSERT INTO attempts (user_id, category, difficulty, mode, score, accuracy, grade, response_time, findings_stat, false_pins, xp_gained, scenario, evaluation, user_plan, report, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
    ).run(
      user.id, b.category, b.difficulty, b.modeId, score,
      b.accuracy == null ? null : Math.max(0, Math.min(10, parseFloat(b.accuracy) || 0)),
      String(b.grade || "").slice(0, 2) || null,
      Math.max(0, parseInt(b.responseTime, 10) || 0),
      String(b.findingsStat || "").slice(0, 12),
      Math.max(0, Math.min(99, parseInt(b.falsePins, 10) || 0)),
      gained, String(b.scenario || "").slice(0, 30_000),
      String(b.evaluation || "").slice(0, 30_000), String(b.userPlan || "").slice(0, 16_000),
      report, now()
    );
    db.prepare("UPDATE users SET xp = xp + ? WHERE id = ?").run(gained, user.id);
    const xp = db.prepare("SELECT xp FROM users WHERE id = ?").get(user.id).xp;
    send(res, 201, { gained, xp });
  },

  "GET /api/attempts": async (req, res) => {
    const user = requireUser(req);
    const rows = db.prepare("SELECT * FROM attempts WHERE user_id = ? ORDER BY created_at DESC LIMIT 100").all(user.id);
    send(res, 200, { attempts: rows.map(entryFromRow), xp: user.xp });
  },

  "DELETE /api/attempts": async (req, res) => {
    const user = requireUser(req);
    db.prepare("DELETE FROM attempts WHERE user_id = ?").run(user.id);
    send(res, 200, { ok: true });
  },

  "GET /api/intel": async (req, res) => {
    const user = requireUser(req);
    limit(`intel:${user.id}`, 4, 60_000);
    const q = new URL(req.url, "http://x").searchParams.get("q") || "";
    try { send(res, 200, await Intel.vtLookup(q)); }
    catch (err) {
      if (err.code === "NO_VT") throw Auth.httpErr(503, "NO_VT");
      throw Auth.httpErr(err.status || 502, err.message);
    }
  },

  "GET /api/leaderboard": async (req, res) => {
    requireUser(req);
    const rows = db.prepare(`
      SELECT u.name, u.xp,
             COUNT(a.id) AS ops,
             ROUND(AVG(a.score), 1) AS avg
      FROM users u LEFT JOIN attempts a ON a.user_id = u.id
      GROUP BY u.id ORDER BY u.xp DESC LIMIT 10
    `).all();
    send(res, 200, { leaderboard: rows });
  },
};

// ─── static frontend (same origin → no CORS) ─────────────────
const MIME = {
  ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8", ".json": "application/json",
  ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon",
  ".woff2": "font/woff2", ".md": "text/markdown; charset=utf-8",
};
const BLOCKED = /^\/(server|data|node_modules|\.env|\.git|\.claude)(\/|$)/;

function serveStatic(req, res, pathname) {
  if (BLOCKED.test(pathname) || pathname.includes("..")) { send(res, 404, { error: "Not found." }); return; }
  let file = path.join(ROOT, pathname === "/" ? "index.html" : pathname.slice(1));
  if (!existsSync(file) || !statSync(file).isFile()) { send(res, 404, { error: "Not found." }); return; }
  const type = MIME[path.extname(file).toLowerCase()] || "application/octet-stream";
  res.writeHead(200, {
    "Content-Type": type,
    "Cache-Control": pathname === "/" || file.endsWith("index.html") ? "no-cache" : "max-age=300",
  });
  createReadStream(file).pipe(res);
}

// match Express-style ":param" routes (the flat router only does exact keys)
function matchParamRoute(method, pathname) {
  const reqSegs = pathname.split("/");
  for (const rk of Object.keys(routes)) {
    const sp = rk.indexOf(" ");
    if (rk.slice(0, sp) !== method) continue;
    const segs = rk.slice(sp + 1).split("/");
    if (segs.length !== reqSegs.length) continue;
    const params = {};
    let ok = true;
    for (let i = 0; i < segs.length; i++) {
      if (segs[i].startsWith(":")) params[segs[i].slice(1)] = decodeURIComponent(reqSegs[i]);
      else if (segs[i] !== reqSegs[i]) { ok = false; break; }
    }
    if (ok) return { handler: routes[rk], params };
  }
  return { handler: null, params: {} };
}

// ─── server ──────────────────────────────────────────────────
const server = http.createServer(async (req, res) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");

  const url = new URL(req.url, "http://x");
  const key = `${req.method} ${url.pathname}`;

  try {
    if (url.pathname.startsWith("/api/")) {
      limit(`api:${ip(req)}`, 120, 60_000);
      let handler = routes[key], params = {};
      if (!handler) ({ handler, params } = matchParamRoute(req.method, url.pathname));
      if (!handler) throw Auth.httpErr(404, "Unknown endpoint.");
      req.params = params;
      await handler(req, res);
    } else if (req.method === "GET" || req.method === "HEAD") {
      serveStatic(req, res, url.pathname);
    } else {
      throw Auth.httpErr(405, "Method not allowed.");
    }
  } catch (err) {
    const status = err.status || 500;
    if (status >= 500) console.error(`[server] ${key}:`, err.message);
    if (!res.headersSent) send(res, status, { error: err.message || "Server error." });
    else res.end();
  }
});

server.listen(PORT, () => {
  const f = { ai: aiEnabled(), ...Intel.intelFeatures() };
  console.log(`SOC Trainer server → http://localhost:${PORT}`);
  console.log(`  AI grading (Groq): ${f.ai ? "ON" : "OFF — set GROQ_API_KEY"}`);
  console.log(`  VirusTotal proxy:  ${f.vt ? "ON" : "OFF — set VT_API_KEY"}`);
  console.log(`  Intel seeds:       KEV ON · ThreatFox ${f.threatfox ? "ON" : "OFF"} · OTX ${f.otx ? "ON" : "OFF"}`);
  console.log(`  Registration:      ${ALLOW_REGISTER ? "open" : "closed"} · Guests: ${ALLOW_GUEST ? "allowed" : "blocked"}`);
});
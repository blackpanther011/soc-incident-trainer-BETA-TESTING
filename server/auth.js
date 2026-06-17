// ============================================================
// SOC TRAINER SERVER — Auth
// Real server-side accounts:
//   - scrypt password hashing (memory-hard, node:crypto built-in)
//   - opaque session tokens; only the SHA-256 of a token is stored,
//     so a leaked DB cannot be replayed into live sessions
//   - HttpOnly + SameSite=Strict cookies
//   - per-IP login throttling against credential stuffing
// ============================================================
import crypto from "node:crypto";
import { db, now, purgeExpiredSessions } from "./db.js";

const SESSION_TTL_MS = (parseInt(process.env.SESSION_TTL_HOURS || "72", 10) || 72) * 3600_000;
const SCRYPT_OPTS = { N: 16384, r: 8, p: 1 };
const USERNAME_RE = /^[a-zA-Z0-9_.-]{3,24}$/;
const COOKIE = "soc_session";

// ─── password hashing ────────────────────────────────────────
function hashPassword(password, saltHex) {
  const salt = Buffer.from(saltHex, "hex");
  return crypto.scryptSync(password, salt, 64, SCRYPT_OPTS).toString("hex");
}

export function createUser(username, password, name) {
  username = String(username || "").trim();
  if (!USERNAME_RE.test(username)) throw httpErr(400, "Callsign: 3–24 chars, letters/digits/._- only.");
  if (typeof password !== "string" || password.length < 8) throw httpErr(400, "Passcode must be at least 8 characters.");
  if (password.length > 128) throw httpErr(400, "Passcode too long.");
  const exists = db.prepare("SELECT id FROM users WHERE username = ?").get(username);
  if (exists) throw httpErr(409, "That callsign is already registered.");
  const salt = crypto.randomBytes(16).toString("hex");
  const passHash = hashPassword(password, salt);
  // first registered user becomes the admin
  const count = db.prepare("SELECT COUNT(*) AS n FROM users").get().n;
  const role = count === 0 ? "admin" : "analyst";
  const res = db.prepare(
    "INSERT INTO users (username, name, pass_hash, salt, role, created_at) VALUES (?, ?, ?, ?, ?, ?)"
  ).run(username, String(name || username).slice(0, 48), passHash, salt, role, now());
  return getUser(Number(res.lastInsertRowid));
}

export function verifyUser(username, password) {
  const row = db.prepare("SELECT * FROM users WHERE username = ?").get(String(username || "").trim());
  // hash even when the user is unknown so timing doesn't leak existence
  const salt = row ? row.salt : crypto.randomBytes(16).toString("hex");
  const candidate = hashPassword(String(password || ""), salt);
  if (!row) throw httpErr(401, "Invalid callsign or passcode.");
  const a = Buffer.from(candidate, "hex"), b = Buffer.from(row.pass_hash, "hex");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) throw httpErr(401, "Invalid callsign or passcode.");
  return publicUser(row);
}

export function getUser(id) {
  const row = db.prepare("SELECT * FROM users WHERE id = ?").get(id);
  return row ? publicUser(row) : null;
}

function publicUser(row) {
  return { id: row.id, username: row.username, name: row.name, role: row.role, xp: row.xp };
}

// ─── sessions ────────────────────────────────────────────────
const sha256 = (s) => crypto.createHash("sha256").update(s).digest("hex");

export function createSession(userId) {
  purgeExpiredSessions();
  const token = crypto.randomBytes(32).toString("base64url");
  db.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
    .run(sha256(token), userId, now() + SESSION_TTL_MS);
  return token;
}

export function destroySession(token) {
  if (token) db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(sha256(token));
}

export function sessionUser(req) {
  const token = readCookie(req, COOKIE);
  if (!token) return null;
  const row = db.prepare(
    "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ?"
  ).get(sha256(token), now());
  return row ? publicUser(row) : null;
}

// ─── cookies ─────────────────────────────────────────────────
export function readCookie(req, name) {
  const header = req.headers.cookie || "";
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i > -1 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}

export function sessionCookie(token, req) {
  const secure = req.headers["x-forwarded-proto"] === "https" ? "; Secure" : "";
  return `${COOKIE}=${token}; HttpOnly; Path=/; SameSite=Strict; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}${secure}`;
}

export function clearCookie(req) {
  return `${COOKIE}=; HttpOnly; Path=/; SameSite=Strict; Max-Age=0`;
}

// ─── login throttle (per IP, in-memory) ──────────────────────
const loginHits = new Map();
export function throttleLogin(ip) {
  const t = now();
  const hits = (loginHits.get(ip) || []).filter((x) => t - x < 60_000);
  if (hits.length >= 5) throw httpErr(429, "Too many attempts — wait a minute and try again.");
  hits.push(t);
  loginHits.set(ip, hits);
}

// ─── error helper shared by routes ───────────────────────────
export function httpErr(status, message) {
  const e = new Error(message);
  e.status = status;
  return e;
}

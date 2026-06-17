// ============================================================
// SOC TRAINER SERVER — Database (node:sqlite, zero deps)
// One SQLite file holds users, sessions, attempts, generated
// scenarios, and the threat-intel cache.
// ============================================================
import { DatabaseSync } from "node:sqlite";
import { mkdirSync } from "node:fs";
import path from "node:path";

const DATA_DIR = process.env.DATA_DIR || path.join(import.meta.dirname, "..", "data");
mkdirSync(DATA_DIR, { recursive: true });

export const db = new DatabaseSync(path.join(DATA_DIR, "soc-trainer.db"));

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS users (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    username   TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name       TEXT NOT NULL,
    pass_hash  TEXT NOT NULL,
    salt       TEXT NOT NULL,
    role       TEXT NOT NULL DEFAULT 'analyst',
    xp         INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS attempts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    category      TEXT NOT NULL,
    difficulty    TEXT NOT NULL,
    mode          TEXT NOT NULL,
    score         REAL NOT NULL,
    accuracy      REAL,
    grade         TEXT,
    response_time INTEGER,
    findings_stat TEXT,
    false_pins    INTEGER NOT NULL DEFAULT 0,
    xp_gained     INTEGER NOT NULL DEFAULT 0,
    scenario      TEXT NOT NULL,
    evaluation    TEXT NOT NULL,
    user_plan     TEXT NOT NULL,
    report        TEXT,
    created_at    INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_attempts_user ON attempts(user_id, created_at DESC);

  CREATE TABLE IF NOT EXISTS scenarios (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER REFERENCES users(id) ON DELETE SET NULL,
    category   TEXT NOT NULL,
    difficulty TEXT NOT NULL,
    seed       TEXT,
    scenario   TEXT NOT NULL,
    case_json  TEXT,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS intel_cache (
    k          TEXT PRIMARY KEY,
    payload    TEXT NOT NULL,
    fetched_at INTEGER NOT NULL
  );
`);

// ─── migrations for databases created by earlier versions ───
for (const sql of [
  "ALTER TABLE attempts ADD COLUMN false_pins INTEGER NOT NULL DEFAULT 0",
  "ALTER TABLE attempts ADD COLUMN report TEXT",
]) {
  try { db.exec(sql); } catch { /* column already exists */ }
}

// ─── tiny helpers ────────────────────────────────────────────
export const now = () => Date.now();

export function cacheGet(key, maxAgeMs) {
  const row = db.prepare("SELECT payload, fetched_at FROM intel_cache WHERE k = ?").get(key);
  if (!row) return null;
  if (now() - row.fetched_at > maxAgeMs) return null;
  try { return JSON.parse(row.payload); } catch { return null; }
}

export function cacheSet(key, value) {
  db.prepare(
    "INSERT INTO intel_cache (k, payload, fetched_at) VALUES (?, ?, ?) " +
    "ON CONFLICT(k) DO UPDATE SET payload = excluded.payload, fetched_at = excluded.fetched_at"
  ).run(key, JSON.stringify(value), now());
}

export function purgeExpiredSessions() {
  db.prepare("DELETE FROM sessions WHERE expires_at < ?").run(now());
}

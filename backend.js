// ============================================================
// SOC TRAINER v5 — Backend bridge
// Detects a managed server at the same origin (/api/health).
//   Managed  → server accounts, server-side Groq grading,
//              real-intel scenario seeding, VT proxy, team board.
//   Absent   → the app runs exactly as before (demo / BYO keys).
// One frontend, three deployment tiers.
// ============================================================

async function api(path, { method = "GET", body, timeout = 90_000 } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);
  let res;
  try {
    res = await fetch(path, {
      method,
      headers: body ? { "Content-Type": "application/json" } : undefined,
      body: body ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    });
  } catch (err) {
    const e = new Error(err.name === "AbortError" ? "Server request timed out." : "Cannot reach the training server.");
    e.code = "NETWORK";
    throw e;
  } finally { clearTimeout(timer); }

  let data = null;
  try { data = await res.json(); } catch { /* tolerated below */ }
  if (!res.ok) {
    const msg = data?.error || `Server error [${res.status}].`;
    const e = new Error(msg === "NO_AI" || msg === "NO_VT" ? msg : msg);
    e.status = res.status;
    if (msg === "NO_AI" || msg === "NO_VT") e.code = msg;
    if (res.status === 401) e.code = e.code || "UNAUTH";
    throw e;
  }
  return data ?? {};
}

export const Backend = {
  managed: false,
  features: {},
  allowGuest: true,
  allowRegister: true,
  user: null, // signed-in server user {id, username, name, role, xp}

  /** Probe for a same-origin server. Fast and silent when absent. */
  async detect() {
    try {
      const h = await api("/api/health", { timeout: 2500 });
      if (h?.ok && h.mode === "managed") {
        this.managed = true;
        this.features = h.features || {};
        this.allowGuest = h.allowGuest !== false;
        this.allowRegister = h.allowRegister !== false;
      }
    } catch { this.managed = false; }
    return this.managed;
  },

  async me() {
    try { const r = await api("/api/me", { timeout: 6000 }); this.user = r.user; return r.user; }
    catch { this.user = null; return null; }
  },

  async login(username, password) {
    const r = await api("/api/auth/login", { method: "POST", body: { username, password }, timeout: 15_000 });
    this.user = r.user; return r.user;
  },

  async register(username, password) {
    const r = await api("/api/auth/register", { method: "POST", body: { username, password }, timeout: 15_000 });
    this.user = r.user; return r.user;
  },

  async logout() {
    try { await api("/api/auth/logout", { method: "POST", timeout: 6000 }); } catch { /* session dies anyway */ }
    this.user = null;
  },

  generateScenario(difficulty, category) {
    return api("/api/scenario", { method: "POST", body: { difficulty, category }, timeout: 120_000 });
  },

  evaluate(mode, scenario, plan) {
    return api("/api/evaluate", { method: "POST", body: { mode, scenario, plan }, timeout: 120_000 });
  },

  saveAttempt(entry) {
    return api("/api/attempts", { method: "POST", body: entry, timeout: 15_000 });
  },

  history() { return api("/api/attempts", { timeout: 15_000 }); },
  clearHistory() { return api("/api/attempts", { method: "DELETE", timeout: 15_000 }); },
  intel(q) { return api(`/api/intel?q=${encodeURIComponent(q)}`, { timeout: 30_000 }); },
  leaderboard() { return api("/api/leaderboard", { timeout: 15_000 }); },
};

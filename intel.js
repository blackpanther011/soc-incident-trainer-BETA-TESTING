// ============================================================
// SOC TRAINER v5 — Threat Intel Module (VirusTotal v3)
// Live IOC lookups with the visitor's own VT API key.
// - Key stays in the tab, sent only to virustotal.com
// - Client-side rate limit (~4/min, matching VT's free tier)
// - Results cached per indicator for the session
// - Board entities keep their curated/simulated intel; this
//   module adds LIVE lookups for real-world practice.
// NOTE: if VirusTotal ever blocks browser CORS, lookups fail
// gracefully with a clear message — the trainer keeps working.
// ============================================================

import { checkRateLimit } from "./security.js";
import { Backend } from "./backend.js";

const TIMEOUT_MS = 20_000;
const cache = new Map();
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

// Derive per-feed readings from a single case verdict so the enrichment
// panel reads like checking several intel sources. Deterministic; a case
// may override with an explicit intel.sources array.
function synthSources(e, i) {
  const v = i.verdict, mal = v === "malicious", susp = v === "suspicious";
  const out = [{ name: "VirusTotal", verdict: v, detail: i.score ? `${i.score}` : mal ? "flagged" : susp ? "suspicious" : "0 detections" }];
  if (e.type === "ip") out.push({ name: "AbuseIPDB", verdict: v, detail: mal ? "abuse confidence 96%" : susp ? "abuse confidence 45%" : "abuse confidence 0%" });
  out.push({ name: "ThreatFox", verdict: mal ? "malicious" : susp ? "suspicious" : "clean", detail: mal ? (i.family ? `listed · ${i.family}` : "listed IOC") : "no records" });
  return out;
}

// ─── Indicator classification (handles defanged input) ──────
export function classifyIndicator(raw) {
  const v = String(raw || "").trim().replace(/\[\.\]/g, ".").replace(/^hxxps?:\/\//i, "");
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(v)) return { type: "ip", value: v };
  if (/^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i.test(v)) return { type: "hash", value: v.toLowerCase() };
  if (/^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/i.test(v)) return { type: "domain", value: v.toLowerCase() };
  return null;
}

const VT_API = {
  ip:     (v) => `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(v)}`,
  domain: (v) => `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(v)}`,
  hash:   (v) => `https://www.virustotal.com/api/v3/files/${encodeURIComponent(v)}`,
};
const VT_GUI = {
  ip:     (v) => `https://www.virustotal.com/gui/ip-address/${encodeURIComponent(v)}`,
  domain: (v) => `https://www.virustotal.com/gui/domain/${encodeURIComponent(v)}`,
  hash:   (v) => `https://www.virustotal.com/gui/file/${encodeURIComponent(v)}`,
};

async function vtFetch(key, ind) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  let response;
  try {
    response = await fetch(VT_API[ind.type](ind.value), {
      headers: { "x-apikey": key },
      signal: controller.signal,
    });
  } catch (err) {
    if (err.name === "AbortError") throw new Error("VirusTotal timed out — try again.");
    throw new Error("Could not reach VirusTotal (network or browser CORS restriction).");
  } finally { clearTimeout(timer); }

  if (response.status === 401 || response.status === 403) throw new Error("VirusTotal rejected the API key.");
  if (response.status === 404) return { found: false, ind };
  if (response.status === 429) throw new Error("VirusTotal quota exceeded — free tier is 4 lookups/min.");
  if (!response.ok) throw new Error(`VirusTotal error [${response.status}].`);

  let data;
  try { data = await response.json(); } catch (_) { throw new Error("VirusTotal returned an unreadable response."); }
  const attr = data?.data?.attributes;
  if (!attr) throw new Error("Unexpected VirusTotal response shape.");

  const s = attr.last_analysis_stats || {};
  const malicious = s.malicious || 0, suspicious = s.suspicious || 0;
  const total = malicious + suspicious + (s.harmless || 0) + (s.undetected || 0);
  return {
    found: true, ind, malicious, suspicious, total,
    reputation: attr.reputation ?? null,
    tags: (attr.tags || []).slice(0, 4),
    link: VT_GUI[ind.type](ind.value),
  };
}

export const Intel = {
  getKey: () => document.getElementById("vtKey")?.value.trim() || "",

  async lookup(raw) {
    const ind = classifyIndicator(raw);
    if (!ind) throw new Error("Enter a valid IP, domain, or MD5/SHA1/SHA256 hash.");
    const cacheKey = `${ind.type}:${ind.value}`;
    if (cache.has(cacheKey)) return cache.get(cacheKey);

    // Managed range: the server proxies VT with its own key and cache.
    if (Backend.user && Backend.features.vt) {
      try {
        const result = await Backend.intel(ind.value);
        cache.set(cacheKey, result);
        return result;
      } catch (err) {
        if (err.code !== "NO_VT") throw err; // real errors surface; NO_VT falls through
      }
    }

    const key = this.getKey();
    if (!key) throw new Error("NOKEY");
    checkRateLimit("vt_lookup", 16_000); // ≈4/min, mirrors VT free tier
    const result = await vtFetch(key, ind);
    cache.set(cacheKey, result);
    return result;
  },

  // ── HTML fragments ─────────────────────────────────────────
  /** Multi-source reputation card from entity.intel (no key needed).
   *  Powers Tier-2 enrichment: click an IOC → corroborate across feeds,
   *  then decide. Sources are synthesised from the case verdict unless the
   *  case authors an explicit intel.sources array. */
  simBlock(e) {
    const i = e.intel;
    if (!i) return "";
    const vcls = (v) => v === "malicious" ? "bad" : v === "suspicious" ? "warn" : "ok";
    const srcs = Array.isArray(i.sources) && i.sources.length ? i.sources : synthSources(e, i);
    const rows = srcs.map((s) => `<div class="isrc ${vcls(s.verdict)}">
      <span class="isrc-name">${esc(s.name)}</span>
      <span class="isrc-verdict">${esc(String(s.verdict || "—").toUpperCase())}</span>
      <span class="isrc-detail mono">${esc(s.detail || "")}</span>
    </div>`).join("");
    return `<div class="intel-sec sim">
      <div class="insp-sec">Reputation · multi-source</div>
      <div class="intel-multi ${vcls(i.verdict)}">
        ${rows}
        ${i.note ? `<div class="isim-note">${esc(i.note)}</div>` : ""}
        ${i.seen ? `<div class="isim-seen mono">${esc(i.seen)}</div>` : ""}
      </div></div>`;
  },

  /** Live-lookup block for an inspector entity (ip/domain only). */
  entityBlock(e) {
    const raw = e.type === "ip" || e.type === "domain" ? e.label : null;
    if (!raw || !classifyIndicator(raw)) return "";
    return `<div class="intel-sec">
      <div class="insp-sec">Live Intel · VirusTotal</div>
      <button class="intel-go" data-ind="${esc(raw)}">▶ Query <span class="mono">${esc(raw)}</span></button>
      <div class="intel-out"></div>
    </div>`;
  },

  /** Manual lookup tool for the idle inspector panel. */
  idleBlock() {
    return `<div class="intel-sec idle">
      <div class="insp-sec">Threat Intel Lookup · VirusTotal</div>
      <form class="intel-form">
        <input class="input" placeholder="Any IP, domain or file hash…" spellcheck="false" maxlength="80" />
        <button type="submit" class="intel-go solo">Query</button>
      </form>
      <div class="intel-out"></div>
      <div class="intel-note">Practice real lookups on real-world IOCs. Board entities are scenario data — live VT may have no record of them, and that's the lesson.</div>
    </div>`;
  },

  /** Wire all intel controls inside a container (idempotent per render). */
  wire(container) {
    if (!container) return;
    container.querySelectorAll(".intel-go[data-ind]").forEach((b) => {
      b.onclick = () => this._run(b.dataset.ind, b.closest(".intel-sec").querySelector(".intel-out"), b);
    });
    const form = container.querySelector(".intel-form");
    if (form) {
      form.onsubmit = (e) => {
        e.preventDefault();
        this._run(form.querySelector("input").value, form.closest(".intel-sec").querySelector(".intel-out"), form.querySelector(".intel-go"));
      };
    }
  },

  async _run(raw, out, btn) {
    if (!out) return;
    if (btn) btn.disabled = true;
    out.innerHTML = `<div class="intel-loading">Querying VirusTotal…</div>`;
    try {
      const r = await this.lookup(raw);
      out.innerHTML = this.render(r);
    } catch (err) {
      out.innerHTML = err.message === "NOKEY"
        ? `<div class="intel-hint">Add a free VirusTotal API key on the Setup screen to run live lookups.</div>`
        : `<div class="intel-err">⚠ ${esc(err.message)}</div>`;
    } finally { if (btn) btn.disabled = false; }
  },

  render(r) {
    if (!r.found) {
      return `<div class="intel-card"><span class="intel-verdict none">NO RECORD</span>
        <span class="intel-detail">VirusTotal has never seen <span class="mono">${esc(r.ind.value)}</span>. For scenario IOCs that's expected — for a real alert, unknown ≠ safe.</span></div>`;
    }
    const cls = r.malicious >= 5 ? "bad" : r.malicious + r.suspicious > 0 ? "sus" : "ok";
    const label = cls === "bad" ? "MALICIOUS" : cls === "sus" ? "SUSPICIOUS" : "UNDETECTED";
    return `<div class="intel-card">
      <span class="intel-verdict ${cls}">${label}</span>
      <span class="intel-stat mono">${r.malicious}/${r.total} engines</span>
      ${r.reputation != null ? `<span class="intel-stat mono">rep ${r.reputation}</span>` : ""}
      ${r.tags.length ? `<span class="intel-tags">${r.tags.map((t) => `<i>${esc(t)}</i>`).join("")}</span>` : ""}
      <a class="intel-link" href="${esc(r.link)}" target="_blank" rel="noopener noreferrer">Open in VT ↗</a>
    </div>`;
  },
};

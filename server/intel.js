// ============================================================
// SOC TRAINER SERVER — Threat Intel Pipeline
// Pulls REAL threat data to seed scenarios and answer lookups:
//   - CISA KEV  (no key)  actively-exploited CVEs, refreshed daily
//   - ThreatFox (opt key) fresh real IOCs with malware context
//   - OTX       (opt key) AlienVault pulse IOCs
//   - VirusTotal proxy (opt key) cached lookups for the board
// Every source is cached in SQLite and optional — the trainer
// degrades gracefully when feeds or keys are missing.
// ============================================================
import { cacheGet, cacheSet } from "./db.js";

const DAY = 86_400_000;
const VT_KEY = () => process.env.VT_API_KEY || "";
const OTX_KEY = () => process.env.OTX_API_KEY || "";
const TF_KEY = () => process.env.THREATFOX_API_KEY || "";

export const intelFeatures = () => ({
  vt: !!VT_KEY(), otx: !!OTX_KEY(), threatfox: !!TF_KEY(), kev: true,
});

async function fetchJSON(url, options = {}, timeoutMs = 20_000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...options, signal: controller.signal });
    if (!res.ok) throw new Error(`[${res.status}] ${url}`);
    return await res.json();
  } finally { clearTimeout(timer); }
}

// ─── CISA KEV — real, actively exploited CVEs ────────────────
export async function kevEntries() {
  const cached = cacheGet("kev", DAY);
  if (cached) return cached;
  try {
    const data = await fetchJSON("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", {}, 30_000);
    const entries = (data.vulnerabilities || [])
      .slice(-250) // most recent additions
      .map((v) => ({
        cve: v.cveID, vendor: v.vendorProject, product: v.product,
        name: v.vulnerabilityName, desc: v.shortDescription,
        dateAdded: v.dateAdded, ransomware: v.knownRansomwareCampaignUse === "Known",
      }));
    cacheSet("kev", entries);
    return entries;
  } catch { return cacheGet("kev", Infinity) || []; } // stale beats nothing
}

// ─── ThreatFox — fresh real IOCs ─────────────────────────────
export async function threatfoxIOCs() {
  if (!TF_KEY()) return [];
  const cached = cacheGet("threatfox", 6 * 3600_000);
  if (cached) return cached;
  try {
    const data = await fetchJSON("https://threatfox-api.abuse.ch/api/v1/", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Auth-Key": TF_KEY() },
      body: JSON.stringify({ query: "get_iocs", days: 3 }),
    });
    const iocs = (data.data || []).slice(0, 120).map((x) => ({
      indicator: x.ioc, type: x.ioc_type,                 // e.g. ip:port, domain, sha256_hash
      malware: x.malware_printable || x.malware, tags: x.tags || [],
      confidence: x.confidence_level,
    }));
    cacheSet("threatfox", iocs);
    return iocs;
  } catch { return cacheGet("threatfox", Infinity) || []; }
}

// ─── OTX pulses — community intel ────────────────────────────
export async function otxIOCs() {
  if (!OTX_KEY()) return [];
  const cached = cacheGet("otx", 6 * 3600_000);
  if (cached) return cached;
  try {
    const data = await fetchJSON("https://otx.alienvault.com/api/v1/pulses/activity?limit=10", {
      headers: { "X-OTX-API-KEY": OTX_KEY() },
    });
    const iocs = [];
    for (const pulse of data.results || []) {
      for (const ind of (pulse.indicators || []).slice(0, 8)) {
        iocs.push({
          indicator: ind.indicator, type: ind.type,        // IPv4, domain, FileHash-SHA256…
          malware: pulse.name, tags: pulse.tags || [],
        });
      }
    }
    cacheSet("otx", iocs.slice(0, 120));
    return iocs.slice(0, 120);
  } catch { return cacheGet("otx", Infinity) || []; }
}

// ─── Seed builder: real material for one scenario ────────────
const pick = (arr) => arr[Math.floor(Math.random() * arr.length)];

const CATEGORY_KEV_HINTS = {
  ransomware: (k) => k.ransomware,
  web: (k) => /SQL|inject|deserial|upload|traversal|web|server|RCE|remote code/i.test(k.name + " " + k.desc),
  cloud: (k) => /cloud|VPN|gateway|appliance|auth bypass|SAML|OAuth/i.test(k.name + " " + k.desc),
  supply_chain: (k) => /update|library|plugin|package|firmware/i.test(k.name + " " + k.desc),
  apt: () => true,
  insider: () => false, // insider scenarios are behavioral, not CVE-driven
};

export async function buildSeed(category) {
  const [kev, tf, otx] = await Promise.all([kevEntries(), threatfoxIOCs(), otxIOCs()]);

  const filter = CATEGORY_KEV_HINTS[category] || (() => true);
  const pool = kev.filter(filter);
  // insider incidents are behavioral — never CVE-driven
  const cve = category === "insider" ? null : pool.length ? pick(pool) : kev.length ? pick(kev) : null;

  // prefer ThreatFox (fresher), pad with OTX; normalize types
  const rawIocs = [...tf, ...otx];
  const ips = [], domains = [], hashes = [];
  for (const x of rawIocs) {
    const t = String(x.type || "").toLowerCase();
    const v = String(x.indicator || "");
    if (t.includes("ip") && ips.length < 2) ips.push({ value: v.split(":")[0], context: x.malware });
    else if (t.includes("domain") && domains.length < 2) domains.push({ value: v, context: x.malware });
    else if (t.includes("sha256") && hashes.length < 1) hashes.push({ value: v, context: x.malware });
    if (ips.length >= 2 && domains.length >= 2 && hashes.length >= 1) break;
  }

  const seed = { cve, iocs: { ips, domains, hashes }, live: !!(cve || ips.length || domains.length) };
  return seed;
}

/** Render the seed as prompt text the scenario generator injects. */
export function seedPromptBlock(seed) {
  if (!seed?.live) return "";
  const lines = ["REAL THREAT INTELLIGENCE SEED (weave these REAL indicators into the incident naturally):"];
  if (seed.cve) {
    lines.push(`- Exploited vulnerability (CISA KEV, real): ${seed.cve.cve} — ${seed.cve.name} (${seed.cve.vendor} ${seed.cve.product}). ${seed.cve.desc}`);
  }
  for (const ip of seed.iocs.ips) lines.push(`- Real malicious IP: ${ip.value}${ip.context ? ` (associated: ${ip.context})` : ""}`);
  for (const d of seed.iocs.domains) lines.push(`- Real malicious domain: ${d.value}${d.context ? ` (associated: ${d.context})` : ""}`);
  for (const h of seed.iocs.hashes) lines.push(`- Real malware SHA256: ${h.value}${h.context ? ` (family: ${h.context})` : ""}`);
  lines.push("Use these EXACT values as the attacker infrastructure/payload in the logs, IOC list, and evidence. Internal victim hosts remain fictional RFC 1918.");
  return lines.join("\n");
}

// ─── VirusTotal proxy with cache ─────────────────────────────
const VT_API = {
  ip: (v) => `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(v)}`,
  domain: (v) => `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(v)}`,
  hash: (v) => `https://www.virustotal.com/api/v3/files/${encodeURIComponent(v)}`,
};
const VT_GUI = {
  ip: (v) => `https://www.virustotal.com/gui/ip-address/${v}`,
  domain: (v) => `https://www.virustotal.com/gui/domain/${v}`,
  hash: (v) => `https://www.virustotal.com/gui/file/${v}`,
};

export function classifyIndicator(raw) {
  const v = String(raw || "").trim().replace(/\[\.\]/g, ".").replace(/^hxxps?:\/\//i, "");
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(v)) return { type: "ip", value: v };
  if (/^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i.test(v)) return { type: "hash", value: v.toLowerCase() };
  if (/^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/i.test(v)) return { type: "domain", value: v.toLowerCase() };
  return null;
}

export async function vtLookup(raw) {
  if (!VT_KEY()) { const e = new Error("NO_VT"); e.code = "NO_VT"; throw e; }
  const ind = classifyIndicator(raw);
  if (!ind) { const e = new Error("Enter a valid IP, domain, or file hash."); e.status = 400; throw e; }

  const cacheKey = `vt:${ind.type}:${ind.value}`;
  const cached = cacheGet(cacheKey, DAY); // detection ratios move slowly; cache hard to protect quota
  if (cached) return cached;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20_000);
  let res;
  try {
    res = await fetch(VT_API[ind.type](ind.value), { headers: { "x-apikey": VT_KEY() }, signal: controller.signal });
  } catch {
    const e = new Error("Could not reach VirusTotal."); e.status = 502; throw e;
  } finally { clearTimeout(timer); }

  if (res.status === 404) { const out = { found: false, ind }; cacheSet(cacheKey, out); return out; }
  if (res.status === 401 || res.status === 403) { const e = new Error("Server VirusTotal key was rejected."); e.status = 502; throw e; }
  if (res.status === 429) { const e = new Error("VirusTotal quota exhausted — try again shortly."); e.status = 429; throw e; }
  if (!res.ok) { const e = new Error(`VirusTotal error [${res.status}].`); e.status = 502; throw e; }

  const data = await res.json().catch(() => null);
  const attr = data?.data?.attributes;
  if (!attr) { const e = new Error("Unexpected VirusTotal response."); e.status = 502; throw e; }
  const s = attr.last_analysis_stats || {};
  const malicious = s.malicious || 0, suspicious = s.suspicious || 0;
  const out = {
    found: true, ind, malicious, suspicious,
    total: malicious + suspicious + (s.harmless || 0) + (s.undetected || 0),
    reputation: attr.reputation ?? null,
    tags: (attr.tags || []).slice(0, 4),
    link: VT_GUI[ind.type](ind.value),
  };
  cacheSet(cacheKey, out);
  return out;
}

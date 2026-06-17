// ============================================================
// SOC TRAINER — Tier-1/2 curated drill boards (difficulty axis §2)
// Tier 1 (triage): small noisy single-alert; fast verdict.
// Tier 2 (enrichment): extract IOCs + cross-reference (simulated VT
//   carried on entity.intel) before deciding.
// `views` restricts the board to the raw log + evidence (no answer-
// shaped attack-chain). Keys live in assessment-data.js.
// ============================================================

// Tier-1 boards expose only the raw signal — no attack-chain / network
// / process tabs that would leak structure the analyst should derive.
const TRIAGE_VIEWS = ["timeline", "evidence", "graph"];

// ─── TP · account takeover (impossible travel + rogue MFA) ──────
const triage_identity = {
  id: "triage_identity", codename: "FALSE DAWN", title: "Triage · Impossible-Travel Login",
  org: "Helios Capital", views: TRIAGE_VIEWS,
  summary: "Okta fired Impossible Travel on m.chen — a Boston login and a Lagos login four minutes apart, then a new MFA device and a mailbox forwarding rule.",
  brief: "It's 08:10. One alert, no context yet. Read the rows, make the call — real takeover, authorized, or noise — and cite what decides it.",
  severity: { score: "7.0", label: "HIGH", frac: .70, color: "var(--orange)" },
  stats: [
    { k: "Alert", v: "Impossible Travel", i: "var(--orange)" },
    { k: "Account", v: "m.chen", i: "var(--cyan)" },
    { k: "Gap", v: "4 min", i: "var(--red)" },
    { k: "Verdict", v: "PENDING", i: "var(--amber)" },
  ],
  entities: [
    { id: "mchen", type: "account", label: "m.chen", sub: "Finance · Treasury", risk: "high", meta: { note: "Subject of the alert" } },
    { id: "ip_boston", type: "ip", label: "73.12.40.8", sub: "Boston home IP", risk: "low", meta: { geo: "US · Boston", note: "m.chen's normal location" } },
    { id: "ip_lagos", type: "ip", label: "102.89.34.17", sub: "Lagos exit", risk: "critical", meta: { geo: "NG · Lagos", note: "Second login, 4 min later" } },
    { id: "mfadev", type: "file", label: "New MFA device", sub: "Android · enrolled 08:05", risk: "high", meta: { note: "Self-enrolled from the Lagos IP" } },
    { id: "fwdrule", type: "file", label: "Inbox forward rule", sub: "→ external Gmail", risk: "critical", meta: { note: "Matches wire/invoice mail" } },
  ],
  findings: [],
  evidence: [
    { id: "e1", time: "08:00:12", source: "Okta", host: "—", event: "LOGIN", detail: "Successful login m.chen from 73.12.40.8 (Boston) — routine morning sign-in", iocs: ["mchen", "ip_boston"], sev: "a", finding: null },
    { id: "e2", time: "08:04:30", source: "Okta", host: "—", event: "LOGIN", detail: "Successful login m.chen from 102.89.34.17 (Lagos, NG) — 4 min after a Boston login", iocs: ["mchen", "ip_lagos"], sev: "r", finding: null },
    { id: "e3", time: "08:05:10", source: "Okta", host: "—", event: "MFA", detail: "New MFA device (Android) self-enrolled for m.chen from 102.89.34.17", iocs: ["mchen", "mfadev"], sev: "r", finding: null },
    { id: "e4", time: "08:06:40", source: "O365", host: "—", event: "RULE", detail: "Inbox rule created: forward mail matching 'wire|invoice|payment' → chenpersonal@gmail.com, then mark read", iocs: ["mchen", "fwdrule"], sev: "r", finding: null },
    { id: "e5", time: "07:55:00", source: "VPN", host: "—", event: "CONNECT", detail: "m.chen VPN connect from 73.12.40.8 (Boston) — normal", iocs: ["mchen", "ip_boston"], sev: "a", finding: null },
    { id: "e6", time: "08:20:00", source: "SharePoint", host: "—", event: "ACCESS", detail: "m.chen opened 'Vendor Banking Details.xlsx'", iocs: ["mchen"], sev: "o", finding: null },
    { id: "e7", time: "09:02:00", source: "Helpdesk", host: "—", event: "TICKET", detail: "m.chen: 'I'm in Boston all week and never enrolled a new phone'", iocs: ["mchen"], sev: "a", finding: null },
  ],
};

// ─── BENIGN TP · authorized vulnerability scanner ───────────────
const triage_scan = {
  id: "triage_scan", codename: "LOUD NEIGHBOUR", title: "Triage · Subnet-Wide Scan",
  org: "Northwind Logistics", views: TRIAGE_VIEWS,
  summary: "The IDS raised 4,300 port-scan and failed-auth alerts across 10.20.0.0/16, all from 10.20.50.9 in twenty minutes — looks like an internal sweep.",
  brief: "Pager's buzzing. Before you escalate to the on-call and isolate 10.20.50.9, decide what this actually is — and prove it.",
  severity: { score: "5.5", label: "ELEVATED", frac: .55, color: "var(--amber)" },
  stats: [
    { k: "Alert", v: "Network Scan", i: "var(--orange)" },
    { k: "Source", v: "10.20.50.9", i: "var(--cyan)" },
    { k: "Events", v: "4,300", i: "var(--orange)" },
    { k: "Verdict", v: "PENDING", i: "var(--amber)" },
  ],
  entities: [
    { id: "scanner", type: "host", label: "10.20.50.9", sub: "VULN-SCAN-01", risk: "med", meta: { note: "Source of the sweep" } },
    { id: "subnet", type: "host", label: "10.20.0.0/16", sub: "Corp subnet", risk: "low", meta: { note: "Scan targets" } },
    { id: "chgticket", type: "file", label: "CHG-4471", sub: "Change ticket", risk: "clean", meta: { note: "Authorized scan window" } },
  ],
  findings: [],
  evidence: [
    { id: "e1", time: "02:00:03", source: "IDS", host: "subnet", event: "SCAN", detail: "TCP SYN sweep 10.20.50.9 → 10.20.0.0/16 — 4,300 ports probed in 20 min", iocs: ["scanner", "subnet"], sev: "r", finding: null },
    { id: "e2", time: "02:01:40", source: "IDS", host: "subnet", event: "AUTH", detail: "~900 failed-authentication events across many hosts, all sourced from 10.20.50.9", iocs: ["scanner"], sev: "o", finding: null },
    { id: "e3", time: "01:58:00", source: "Change", host: "—", event: "CHG-4471", detail: "Authorized monthly Nessus credentialed scan, window 02:00–04:00, source host vuln-scan-01 (10.20.50.9)", iocs: ["scanner", "chgticket"], sev: "g", finding: null },
    { id: "e4", time: "02:05:00", source: "CMDB", host: "scanner", event: "ASSET", detail: "10.20.50.9 = VULN-SCAN-01, owner Security Engineering, role: authorized vulnerability scanner", iocs: ["scanner"], sev: "g", finding: null },
    { id: "e5", time: "03:42:00", source: "EDR", host: "scanner", event: "REVIEW", detail: "No successful logons, no payload execution, no lateral movement from 10.20.50.9 after the sweep", iocs: ["scanner"], sev: "g", finding: null },
    { id: "e6", time: "02:15:00", source: "Backup", host: "—", event: "JOB", detail: "Nightly backup job completed on FILE-01 — unrelated", iocs: [], sev: "c", finding: null },
  ],
};

// ─── FALSE POSITIVE · EDR signature misfire (no real dumping) ────
const triage_intel = {
  id: "triage_intel", codename: "GHOST SIGNATURE", title: "Triage · 'Mimikatz' EDR Alert",
  org: "Brightwave Media", views: TRIAGE_VIEWS,
  summary: "EDR raised a critical Mimikatz / LSASS credential-dumping alert on WKS-ENG-12 — but the flagged process is the EDR's own updater and nothing actually touched LSASS.",
  brief: "A 'credential dumping' alert on an engineer's box. Containment is one click away. Confirm the detection is real before you pull the trigger.",
  severity: { score: "6.0", label: "ELEVATED", frac: .60, color: "var(--amber)" },
  stats: [
    { k: "Alert", v: "Cred Dumping", i: "var(--red)" },
    { k: "Host", v: "WKS-ENG-12", i: "var(--cyan)" },
    { k: "User", v: "d.park", i: "var(--cyan)" },
    { k: "Verdict", v: "PENDING", i: "var(--amber)" },
  ],
  entities: [
    { id: "wks", type: "host", label: "WKS-ENG-12", sub: "Engineering workstation", risk: "med", meta: { note: "Subject of the alert" } },
    { id: "dpark", type: "account", label: "d.park", sub: "Software Engineer", risk: "low", meta: { note: "Logged-on user" } },
    { id: "edrproc", type: "file", label: "edr-update.exe", sub: "EDR updater (signed)", risk: "low", meta: { note: "Process that triggered the signature" } },
    { id: "sigfile", type: "file", label: "sig_cache.dat", sub: "EDR signature cache", risk: "low", meta: { note: "File the YARA rule matched" } },
  ],
  findings: [],
  evidence: [
    { id: "e1", time: "14:02:10", source: "EDR", host: "wks", event: "ALERT", detail: "Mimikatz 'sekurlsa' signature match on WKS-ENG-12 — process edr-update.exe", iocs: ["wks", "edrproc"], sev: "r", finding: null },
    { id: "e2", time: "14:02:11", source: "EDR", host: "wks", event: "FILE", detail: "Matched file: C:\\Program Files\\EDRVendor\\update\\sig_cache.dat, written by edr-update.exe (vendor-signed)", iocs: ["wks", "sigfile", "edrproc"], sev: "o", finding: null },
    { id: "e3", time: "14:05:00", source: "Sysmon", host: "wks", event: "10", detail: "No process opened a handle to lsass.exe on WKS-ENG-12 in the window — no minidump, comsvcs, or rundll32 activity", iocs: ["wks"], sev: "g", finding: null },
    { id: "e4", time: "14:10:00", source: "Vendor", host: "—", event: "KB-2291", detail: "Known false 'sekurlsa' signature match against sig_cache.dat in EDR build 7.4.1 — fixed in 7.4.2", iocs: ["edrproc", "sigfile"], sev: "g", finding: null },
    { id: "e5", time: "13:50:00", source: "CodeSign", host: "wks", event: "VERIFY", detail: "edr-update.exe is validly signed by the EDR vendor, current cert chain", iocs: ["edrproc"], sev: "g", finding: null },
    { id: "e6", time: "14:20:00", source: "EDR", host: "wks", event: "BUILD", detail: "WKS-ENG-12 is running EDR agent build 7.4.1", iocs: ["wks"], sev: "a", finding: null },
  ],
};

export const TRIAGE_CASES = { triage_identity, triage_scan, triage_intel };

// ─── Tier-2 ENRICHMENT · proxy alert with mixed IOCs ────────────
// Three indicators are real C2/malware, three are routine (CDN, the
// corporate updater, a signed Google updater). `entity.intel` is the
// simulated VirusTotal verdict the inspector surfaces — the analyst
// must enrich each IOC before typing it into the malicious set.
const DROPPER_SHA = "a3f5c9b1e2d8740c9b2f1a6e4d3c8b7a0f9e2d1c6b5a4938271605f4e3d2c1b0";
const enrich_proxy = {
  id: "enrich_proxy", codename: "PAPER CUT", title: "Enrichment · Proxy Beacon",
  org: "Vantage Retail Group", views: ["timeline", "graph", "evidence"],
  summary: "WKS-MKT-19 is POSTing to external domains and pulled an executable. Some indicators are malicious, some are routine — enrich each one before you decide.",
  brief: "Don't trust the log text alone. Pull every indicator, run it through reputation (the inspector queries it), and separate the real C2 from the noise before you call it.",
  severity: { score: "6.5", label: "ELEVATED", frac: .65, color: "var(--amber)" },
  stats: [
    { k: "Host", v: "WKS-MKT-19", i: "var(--cyan)" },
    { k: "Indicators", v: "6 to triage", i: "var(--orange)" },
    { k: "Downloaded", v: "invoice_Q3.exe", i: "var(--red)" },
    { k: "Verdict", v: "PENDING", i: "var(--amber)" },
  ],
  entities: [
    { id: "wks", type: "host", label: "WKS-MKT-19", sub: "Marketing workstation", risk: "high", meta: { ip: "10.12.7.19", note: "Subject of the alert" } },
    { id: "muser", type: "account", label: "j.flores", sub: "Marketing", risk: "med", meta: { note: "Logged-on user" } },
    { id: "c2dom", type: "domain", label: "cdn-telemetry-sync[.]xyz", sub: "Beacon destination", risk: "critical", meta: { reg: "9 days ago", note: "POST target" },
      intel: { verdict: "malicious", score: "61 / 94", family: "CobaltStrike", note: "Registered 9 days ago · Cobalt-style C2 pattern", seen: "first seen 9d ago" } },
    { id: "c2ip", type: "ip", label: "45.137.21.9", sub: "Outbound :443", risk: "critical", meta: { geo: "Bulletproof / NL", note: "Sustained beacon" },
      intel: { verdict: "malicious", score: "58 / 94", family: "CobaltStrike", note: "Bulletproof host · multiple C2 detections", seen: "active" } },
    { id: "dropper", type: "file", label: "invoice_Q3.exe", sub: "Downloaded PE", risk: "critical", meta: { sha: DROPPER_SHA, note: "Pulled from the beacon domain" },
      intel: { verdict: "malicious", score: "47 / 72", family: "Trojan.Downloader", note: "Trojan.Downloader · unsigned PE", seen: "low prevalence" } },
    { id: "akamai", type: "ip", label: "23.56.111.40", sub: "CDN edge", risk: "low", meta: { geo: "Akamai", note: "Static asset fetch" },
      intel: { verdict: "clean", score: "0 / 94", note: "Akamai CDN edge node — legitimate", seen: "ubiquitous" } },
    { id: "updom", type: "domain", label: "updates-corp.com", sub: "Update check", risk: "low", meta: { note: "Corporate update server" },
      intel: { verdict: "clean", score: "0 / 94", note: "Corporate update server · on the internal allowlist", seen: "trusted" } },
    { id: "benignfile", type: "file", label: "GoogleUpdate.exe", sub: "Scheduled task", risk: "low", meta: { md5: "5d41402abc4b2a76b9719d911017c592" },
      intel: { verdict: "clean", score: "0 / 72", note: "Validly signed Google updater", seen: "ubiquitous" } },
  ],
  findings: [],
  evidence: [
    { id: "e1", time: "10:02:14", source: "Proxy", host: "wks", event: "POST", detail: "WKS-MKT-19 POST to https://cdn-telemetry-sync[.]xyz/api/sync every 5 min — small encoded payloads", iocs: ["wks", "c2dom"], sev: "r", finding: null },
    { id: "e2", time: "10:03:40", source: "Proxy", host: "wks", event: "GET", detail: `Downloaded invoice_Q3.exe (SHA256 ${DROPPER_SHA}) from cdn-telemetry-sync[.]xyz`, iocs: ["wks", "dropper", "c2dom"], sev: "r", finding: null },
    { id: "e3", time: "10:05:02", source: "Firewall", host: "wks", event: "ALLOW", detail: "Sustained outbound TLS WKS-MKT-19 → 45.137.21.9:443", iocs: ["wks", "c2ip"], sev: "r", finding: null },
    { id: "e4", time: "09:40:11", source: "Proxy", host: "wks", event: "GET", detail: "WKS-MKT-19 → updates-corp.com/check — routine corporate update poll", iocs: ["wks", "updom"], sev: "a", finding: null },
    { id: "e5", time: "09:55:30", source: "Proxy", host: "wks", event: "GET", detail: "WKS-MKT-19 → 23.56.111.40 (Akamai) fetched jquery.min.js for an internal site", iocs: ["wks", "akamai"], sev: "c", finding: null },
    { id: "e6", time: "10:06:18", source: "EDR", host: "wks", event: "PROC", detail: `invoice_Q3.exe (SHA256 ${DROPPER_SHA}) spawned powershell.exe -nop -enc <b64>`, iocs: ["wks", "dropper"], sev: "r", finding: null },
    { id: "e7", time: "10:08:00", source: "EDR", host: "wks", event: "TASK", detail: "GoogleUpdate.exe ran from its scheduled task — signed, routine", iocs: ["wks", "benignfile"], sev: "c", finding: null },
    { id: "e8", time: "10:12:45", source: "Firewall", host: "wks", event: "ALLOW", detail: "Regular 60s beacon WKS-MKT-19 → 45.137.21.9:443 continues", iocs: ["wks", "c2ip"], sev: "r", finding: null },
  ],
};

export const ENRICHMENT_CASES = { enrich_proxy };

// Tier-1 maps each incident class to a curated triage alert so every
// category gets a fast-verdict experience (covering all three verdicts).
const TRIAGE_BY_CATEGORY = {
  ransomware:   "triage_scan",      // Benign TP — authorized scanner
  apt:          "triage_identity",  // True Positive — account takeover
  insider:      "triage_intel",     // False Positive — EDR misfire
  cloud:        "triage_identity",
  supply_chain: "triage_scan",
  web:          "triage_intel",
};

// The Tier-1 triage board for a chosen category (null if none mapped).
export function triageCaseFor(category) {
  const id = TRIAGE_BY_CATEGORY[category];
  return id ? TRIAGE_CASES[id] : null;
}

// Tier-2 enrichment board (one curated case for now, used for every class).
export function enrichmentCaseFor(/* category */) {
  return ENRICHMENT_CASES.enrich_proxy;
}

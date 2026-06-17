// ============================================================
// SOC TRAINER — Generated-case log parser (server-side)
// Turns the orchestrator's raw logs (real Windows Event XML, etc.)
// + the case manifest into a board-ready case object the existing
// investigation UI can render. The manifest's ground_truth is the
// deterministic answer key (no LLM). Zero dependencies — the EVTX
// here is well-formed one-event-per-line XML, parsed with regex.
// ============================================================

const SHORT = (h) => String(h || "—").split(".")[0];          // FQDN → host label
const HHMMSS = (iso) => { const m = String(iso).match(/T(\d{2}:\d{2}:\d{2})/); return m ? m[1] : "00:00:00"; };

// ─── parse Windows Security EVTX (XML, one <Event> per line) ──
export function parseWinEvents(text) {
  const out = [];
  for (const line of String(text).split(/\r?\n/)) {
    if (!line.includes("<Event")) continue;
    const eid = (line.match(/<EventID>(\d+)<\/EventID>/) || [])[1];
    if (!eid) continue;
    const time = HHMMSS((line.match(/<TimeCreated SystemTime="([^"]+)"/) || [])[1] || "");
    const computer = (line.match(/<Computer>([^<]+)<\/Computer>/) || [])[1] || "—";
    const data = {};
    const re = /<Data Name="([^"]+)">([^<]*)<\/Data>/g;
    let m; while ((m = re.exec(line))) data[m[1]] = m[2];
    out.push({ eid, time, computer, data });
  }
  return out;
}

// human-readable one-line summary per Windows event id
function describe(e) {
  const d = e.data;
  switch (e.eid) {
    case "4625": return `Failed logon — ${d.TargetUserName || "?"} from ${d.IpAddress || "?"} (type ${d.LogonType || "?"})`;
    case "4624": return `Successful logon — ${d.TargetUserName || "?"} from ${d.IpAddress || "local"} (type ${d.LogonType || "?"})`;
    case "4688": return `Process created — ${d.NewProcessName || "?"}${d.ParentProcessName ? ` (parent ${d.ParentProcessName})` : ""}`;
    case "4672": return `Special privileges assigned to ${d.SubjectUserName || "?"}`;
    case "4740": return `Account lockout — ${d.TargetUserName || "?"}`;
    case "4720": return `User account CREATED — ${d.TargetUserName || "?"}${d.SubjectUserName ? ` by ${d.SubjectUserName}` : ""}`;
    default: return `Event ${e.eid} — ${d.TargetUserName || d.SubjectUserName || e.computer}`;
  }
}

// severity flag: r=critical o=warn a=low c=clean. `compromised` = accounts
// the attacker successfully authenticated as (used to isolate real signal
// from the simulator's benign background account-creation / privilege noise).
function severity(e, keyIps, compromised) {
  if (e.data.IpAddress && keyIps.has(e.data.IpAddress)) return "r";              // attacker source
  if (e.eid === "4720" && compromised.has(e.data.SubjectUserName)) return "r";   // persistence by the attacker
  if (e.eid === "4740") return "o";                                              // lockout — brute-force tell
  return "c";                                                                    // routine noise (incl. 4672, random 4720)
}

// ─── manifest + logs → board-ready case object ───────────────
export function buildCaseFromManifest(manifest, logs, caseId) {
  const gt = manifest.ground_truth || {};
  const keyIps = new Set((gt.key_iocs || []).filter((x) => /^\d+\.\d+\.\d+\.\d+$/.test(x)));

  // parse every supplied log (Windows EVTX for now)
  let events = [];
  for (const text of Object.values(logs || {})) events = events.concat(parseWinEvents(text));
  events.sort((a, b) => a.time.localeCompare(b.time));

  // ── entities: attacker IP, the account it landed on, rogue accounts, DC ──
  const entities = [];
  const seen = new Set();
  const addEnt = (id, type, label, sub, risk, meta) => { if (label && !seen.has(id)) { seen.add(id); entities.push({ id, type, label, sub, risk, meta: meta || {} }); } };
  for (const ip of keyIps) addEnt(`ip_${ip}`, "ip", ip, "Attacker source", "critical", { note: "Source of the malicious activity" });
  // pass 1: which accounts did the attacker successfully authenticate as
  const compromised = new Set();
  for (const e of events) if (e.eid === "4624" && keyIps.has(e.data.IpAddress) && e.data.TargetUserName) compromised.add(e.data.TargetUserName);
  // pass 2: rogue accounts = created BY a compromised account (real persistence,
  // not the simulator's random background account provisioning)
  const rogue = new Set();
  for (const e of events) if (e.eid === "4720" && e.data.TargetUserName && compromised.has(e.data.SubjectUserName)) rogue.add(e.data.TargetUserName);
  for (const u of compromised) addEnt(`acct_${u}`, "account", u, "Compromised account", "critical", { note: "Attacker authenticated successfully" });
  for (const u of rogue) addEnt(`acct_${u}`, "account", u, "Account created by the attacker", "critical", { note: "Persistence — new account" });
  // the most-referenced host (the DC the spray hit)
  const hostCount = {};
  for (const e of events) if (keyIps.has(e.data.IpAddress)) hostCount[e.computer] = (hostCount[e.computer] || 0) + 1;
  const topHost = Object.entries(hostCount).sort((a, b) => b[1] - a[1])[0];
  if (topHost) addEnt(`host_${SHORT(topHost[0])}`, "host", SHORT(topHost[0]), "Targeted host", "high", { note: `${topHost[1]} malicious events` });

  const entIdFor = (e) => {
    const ids = [];
    if (e.data.IpAddress && seen.has(`ip_${e.data.IpAddress}`)) ids.push(`ip_${e.data.IpAddress}`);
    if (e.data.TargetUserName && seen.has(`acct_${e.data.TargetUserName}`)) ids.push(`acct_${e.data.TargetUserName}`);
    if (seen.has(`host_${SHORT(e.computer)}`)) ids.push(`host_${SHORT(e.computer)}`);
    return ids;
  };

  // ── evidence rows: keep all signal + a sample of noise (cap ~140) ──
  const rows = events.map((e, i) => ({
    _e: e, id: `e${i + 1}`, time: e.time, source: "Windows", host: SHORT(e.computer),
    event: e.eid, detail: describe(e), iocs: entIdFor(e), sev: severity(e, keyIps, compromised), finding: null,
  }));
  const signal = rows.filter((r) => r.sev !== "c");
  const noise = rows.filter((r) => r.sev === "c");
  const sampledNoise = noise.filter((_, i) => i % Math.max(1, Math.ceil(noise.length / 80)) === 0);
  const evidence = [...signal, ...sampledNoise].sort((a, b) => a.time.localeCompare(b.time))
    .map((r, i) => ({ id: `e${i + 1}`, time: r.time, source: r.source, host: r.host, event: r.event, detail: r.detail, iocs: r.iocs, sev: r.sev, finding: null }));

  const failed = events.filter((e) => e.eid === "4625").length;
  const sev = manifest.difficulty === "hard" ? { score: "8.2", label: "HIGH", frac: .82, color: "var(--red)" }
    : { score: "6.5", label: "ELEVATED", frac: .65, color: "var(--amber)" };

  return {
    id: caseId, generated: true, codename: (caseId || "GENERATED").toUpperCase().slice(0, 18),
    title: manifest.title || "Generated Incident", org: "Generated Range",
    summary: manifest.description || "", brief: `${manifest.description || "Investigate the alert."} Work the log, identify the malicious source and what it touched, then make the call.`,
    severity: sev,
    stats: [
      { k: "Events", v: String(events.length), i: "var(--cyan)" },
      { k: "Failed logons", v: String(failed), i: "var(--orange)" },
      { k: "Attacker", v: [...keyIps][0] || "—", i: "var(--red)" },
      { k: "MITRE", v: (gt.mitre_techniques || ["—"])[0], i: "var(--amber)" },
    ],
    entities, evidence, findings: [],
    views: ["timeline", "evidence", "graph"],
    groundTruth: gt,        // manifest answer key → post-investigation grading
  };
}

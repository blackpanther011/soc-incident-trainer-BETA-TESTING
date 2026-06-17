// ============================================================
// SOC TRAINER SERVER — Dynamic Incident Generator
// One Groq call (JSON mode) produces BOTH the intel-feed
// markdown and a complete interactive evidence board (the
// case object the frontend diagrams render), seeded with
// REAL IOCs/CVEs from the intel pipeline.
//
// The validator is the safety net: it coerces, repairs
// referential links, and throws if the result is below the
// playable minimum — callers then fall back to a baked case.
// ============================================================
import { buildScenarioPrompt } from "../prompts.js";
import { groqChat } from "./ai.js";
import { buildSeed, seedPromptBlock } from "./intel.js";

// ─── JSON spec the model must follow (mirrors case-data.js) ──
const CASE_SPEC = `
Respond with ONE JSON object: { "scenario_md": string, "case": Case }.

"scenario_md" = the full incident report in the EXACT markdown format specified above.

"case" = the interactive evidence board, JSON shape:
{
 "codename": "TWO-WORD OPERATION NAME (UPPERCASE)",
 "title": "Short incident title · KEY-HOST",
 "org": "Fictional victim org name",
 "summary": "2-3 sentence case summary",
 "brief": "2-3 sentence operator briefing with time pressure and constraints",
 "severity": { "score": 8.7 },
 "stats": [ { "k": "Dwell time", "v": "04:12:09" }, ... exactly 4 short key metrics ],
 "entities": [ { "id": "shortid", "type": "host|user|ip|domain|file|account", "label": "WKS-NAME or value", "sub": "one-line role", "risk": "critical|high|med|low|clean", "meta": { "2-4 short key": "value pairs" } }, ... 6-10 items ],
 "processTree": { "pid": 1234, "name": "parent.exe", "args": "", "signed": true, "children": [ { "pid": 5678, "name": "child.exe", "args": "cli args", "signed": false, "bad": true, "technique": "T1059.001", "children": [] } ] },
 "attackChain": [ { "stage": "Initial Access", "technique": "T1566.001", "title": "short title", "detail": "1-2 sentences citing evidence", "status": "confirmed|suspected|unknown", "entityIds": ["entity ids"] }, ... 5-9 ordered kill-chain steps, include at least one "suspected" or "unknown" ],
 "network": {
   "zones": [ { "id": "internet", "label": "INTERNET" }, { "id": "corp", "label": "CORP LAN" }, { "id": "server", "label": "SERVER VLAN" } ],
   "nodes": [ { "id": "n1", "entity": "entity id", "label": "short", "zone": "zone id", "y": 60-260, "compromised": true, "kind": "host|ip|user|file" }, ... 4-7 nodes ],
   "edges": [ { "from": "node id", "to": "node id", "label": "protocol/action", "malicious": true }, ... 3-6 edges ]
 },
 "evidence": [ { "id": "e1", "time": "HH:MM:SS", "source": "Sysmon|Windows|EDR|Firewall|Proxy|DNS|Mail|CloudTrail|IdP", "host": "entity id of a host, or —", "event": "event id/name", "detail": "one specific log-grade sentence with real values", "iocs": ["entity ids involved"], "sev": "r|o|a|c|g", "finding": "finding id this row proves, or null", "trap": "ONLY on exactly 2 benign rows that strongly RESEMBLE the attack (similar event types or volumes): one sentence explaining why a careful analyst should dismiss it. Omit this field everywhere else." }, ... 12-16 rows in chronological order; 30-40% must be benign noise with "finding": null ],
 "findings": [ { "id": "f1", "q": "Investigative question?", "answer": "The factual answer citing specifics", "category": "Initial Access|Command & Control|Persistence|Credential Access|Lateral Movement|Exfiltration|Defense Evasion|Impact|Scope", "evidence": ["evidence ids that prove it"], "xp": 10-20 }, ... 6-8 findings covering the attack end-to-end ]
}

HARD RULES:
- Every evidence "iocs" entry and attackChain "entityIds" entry MUST be an id present in "entities".
- Every finding MUST be provable: at least one evidence row carries its id in "finding".
- Timestamps consistent and chronological across scenario_md AND the case board — same hosts, users, IPs everywhere.
- Internal hosts RFC 1918. If a REAL THREAT INTELLIGENCE SEED is provided, its exact IOC values MUST appear as entities and inside evidence details.
- All strings plain text (no markdown inside the case object). Output ONLY the JSON object.`;

// ─── validation / repair ─────────────────────────────────────
const ENTITY_TYPES = new Set(["host", "user", "ip", "domain", "file", "account"]);
const RISKS = new Set(["critical", "high", "med", "low", "clean", "unknown"]);
const SEVS = new Set(["r", "o", "a", "c", "g"]);
const STATUSES = new Set(["confirmed", "suspected", "unknown"]);
const STAT_COLORS = ["var(--orange)", "var(--red)", "var(--cyan)", "var(--green)"];
const KINDS = new Set(["host", "ip", "user", "file"]);

const str = (v, max = 300) => String(v ?? "").slice(0, max);
const clamp = (n, lo, hi) => Math.max(lo, Math.min(hi, n));

class CaseInvalid extends Error {}

export function validateCase(raw, category) {
  if (!raw || typeof raw !== "object") throw new CaseInvalid("case missing");
  const c = {};
  c.id = category;
  c.codename = str(raw.codename, 40).toUpperCase() || "DYNAMIC OP";
  c.title = str(raw.title, 90) || "Generated Incident";
  c.org = str(raw.org, 60) || "Acme Corp";
  c.summary = str(raw.summary, 600);
  c.brief = str(raw.brief, 600) || c.summary;

  // severity → derived presentation fields
  const score = clamp(parseFloat(raw.severity?.score) || 7.5, 1, 10);
  c.severity = {
    score: score.toFixed(1),
    label: score >= 8.5 ? "CRITICAL" : score >= 6.5 ? "HIGH" : score >= 4.5 ? "MEDIUM" : "LOW",
    frac: score / 10,
    color: score >= 8.5 ? "var(--red)" : score >= 6.5 ? "var(--orange)" : "var(--amber)",
  };

  c.stats = (Array.isArray(raw.stats) ? raw.stats : []).slice(0, 4)
    .map((s, i) => ({ k: str(s?.k, 24), v: str(s?.v, 24), i: STAT_COLORS[i % 4] }))
    .filter((s) => s.k && s.v);
  while (c.stats.length < 4) c.stats.push({ k: "Status", v: "ACTIVE", i: STAT_COLORS[c.stats.length % 4] });

  // entities first — everything else references them
  const entIds = new Set();
  c.entities = (Array.isArray(raw.entities) ? raw.entities : []).map((e) => {
    const id = str(e?.id, 24).replace(/[^a-zA-Z0-9_-]/g, "");
    if (!id || entIds.has(id) || !ENTITY_TYPES.has(e?.type)) return null;
    entIds.add(id);
    const meta = {};
    if (e.meta && typeof e.meta === "object") {
      for (const [k, v] of Object.entries(e.meta).slice(0, 5)) meta[str(k, 24)] = str(v, 90);
    }
    return { id, type: e.type, label: str(e.label, 48) || id, sub: str(e.sub, 60), risk: RISKS.has(e?.risk) ? e.risk : "unknown", meta };
  }).filter(Boolean).slice(0, 12);
  if (c.entities.length < 4) throw new CaseInvalid("too few entities");

  // process tree (recursive, depth-capped)
  function tree(n, depth) {
    if (!n || typeof n !== "object" || depth > 6) return null;
    const out = { pid: Number.isFinite(+n.pid) ? +n.pid : 0, name: str(n.name, 60) || "process", args: str(n.args, 160), signed: n.signed !== false };
    if (n.bad) out.bad = true;
    if (n.technique) out.technique = str(n.technique, 14);
    const kids = (Array.isArray(n.children) ? n.children : []).map((k) => tree(k, depth + 1)).filter(Boolean).slice(0, 5);
    if (kids.length) out.children = kids;
    return out;
  }
  c.processTree = tree(raw.processTree, 0);
  if (!c.processTree) throw new CaseInvalid("processTree missing");

  // findings & evidence — two-pass to repair cross-links
  const findRaw = (Array.isArray(raw.findings) ? raw.findings : []).slice(0, 10);
  const findIds = new Set(findRaw.map((f) => str(f?.id, 16)).filter(Boolean));

  c.evidence = (Array.isArray(raw.evidence) ? raw.evidence : []).map((e, i) => {
    const id = str(e?.id, 16) || `e${i + 1}`;
    return {
      id,
      time: str(e?.time, 20) || "00:00:00",
      source: str(e?.source, 20) || "SIEM",
      host: entIds.has(e?.host) ? e.host : "—",
      event: str(e?.event, 20) || "EVT",
      detail: str(e?.detail, 280),
      iocs: (Array.isArray(e?.iocs) ? e.iocs : []).filter((x) => entIds.has(x)).slice(0, 5),
      sev: SEVS.has(e?.sev) ? e.sev : "c",
      finding: findIds.has(e?.finding) ? e.finding : null,
      // traps only make sense on rows that don't prove a finding
      trap: !findIds.has(e?.finding) && typeof e?.trap === "string" && e.trap.trim() ? str(e.trap, 280) : undefined,
    };
  }).filter((e) => e.detail).slice(0, 20);
  if (c.evidence.length < 6) throw new CaseInvalid("too few evidence rows");
  const evIds = new Set(c.evidence.map((e) => e.id));

  c.findings = findRaw.map((f) => {
    const id = str(f?.id, 16);
    if (!id) return null;
    return {
      id, q: str(f?.q, 140), answer: str(f?.answer, 400),
      category: str(f?.category, 30) || "Scope",
      evidence: (Array.isArray(f?.evidence) ? f.evidence : []).filter((x) => evIds.has(x)).slice(0, 4),
      xp: clamp(parseInt(f?.xp, 10) || 10, 5, 25),
    };
  }).filter((f) => f && f.q && f.answer).slice(0, 9);
  if (c.findings.length < 4) throw new CaseInvalid("too few findings");

  // repair: every finding must be reachable from at least one evidence row
  // (never repurpose a trap row — a red herring can't also be the proof)
  for (const f of c.findings) {
    if (!c.evidence.some((e) => e.finding === f.id)) {
      const target = c.evidence.find((e) => f.evidence.includes(e.id) && !e.finding && !e.trap)
        || c.evidence.find((e) => !e.finding && !e.trap);
      if (target) { target.finding = f.id; if (!f.evidence.includes(target.id)) f.evidence.push(target.id); }
    }
  }
  c.findings = c.findings.filter((f) => c.evidence.some((e) => e.finding === f.id));
  if (c.findings.length < 4) throw new CaseInvalid("findings unprovable");

  // attack chain
  c.attackChain = (Array.isArray(raw.attackChain) ? raw.attackChain : []).map((s) => ({
    stage: str(s?.stage, 26) || "Stage",
    technique: str(s?.technique, 14) || "T1000",
    title: str(s?.title, 60),
    detail: str(s?.detail, 220),
    status: STATUSES.has(s?.status) ? s.status : "suspected",
    entityIds: (Array.isArray(s?.entityIds) ? s.entityIds : []).filter((x) => entIds.has(x)).slice(0, 4),
  })).filter((s) => s.title).slice(0, 10);
  if (c.attackChain.length < 4) throw new CaseInvalid("attackChain too short");

  // network map — fixed zone geometry, clamp node positions
  const ZX = { 0: 50, 1: 300, 2: 560 };
  const ZC = { 0: "var(--red)", 1: "var(--cyan)", 2: "var(--orange)" };
  const zonesRaw = (Array.isArray(raw.network?.zones) ? raw.network.zones : []).slice(0, 3);
  while (zonesRaw.length < 3) zonesRaw.push({ id: `zone${zonesRaw.length}`, label: ["INTERNET", "CORP LAN", "SERVER VLAN"][zonesRaw.length] });
  const zones = zonesRaw.map((z, i) => ({ id: str(z?.id, 16) || `zone${i}`, label: str(z?.label, 18).toUpperCase() || `ZONE ${i}`, x: ZX[i], color: ZC[i] }));
  const zoneIds = new Set(zones.map((z) => z.id));

  const nodeIds = new Set();
  const nodes = (Array.isArray(raw.network?.nodes) ? raw.network.nodes : []).map((n, i) => {
    const id = str(n?.id, 16) || `n${i}`;
    if (nodeIds.has(id) || !entIds.has(n?.entity)) return null;
    nodeIds.add(id);
    return {
      id, entity: n.entity, label: str(n?.label, 22) || n.entity,
      zone: zoneIds.has(n?.zone) ? n.zone : zones[1].id,
      y: clamp(parseInt(n?.y, 10) || 60 + i * 70, 40, 270),
      compromised: !!n?.compromised, kind: KINDS.has(n?.kind) ? n.kind : "host",
    };
  }).filter(Boolean).slice(0, 8);
  const edges = (Array.isArray(raw.network?.edges) ? raw.network.edges : [])
    .filter((e) => nodeIds.has(e?.from) && nodeIds.has(e?.to))
    .map((e) => ({ from: e.from, to: e.to, label: str(e?.label, 26), malicious: !!e?.malicious }))
    .slice(0, 8);
  if (nodes.length < 3 || edges.length < 2) throw new CaseInvalid("network too sparse");
  c.network = { zones, nodes, edges };

  return c;
}

// ─── main entry ──────────────────────────────────────────────
/**
 * generateIncident(difficulty, category)
 * → { scenario, caseObj|null, seed }
 * Throws (with .code === "NO_AI" when unconfigured) only if no
 * scenario text could be produced at all.
 */
export async function generateIncident(difficulty, category) {
  const seed = await buildSeed(category).catch(() => ({ live: false }));
  const system = buildScenarioPrompt(difficulty, category)
    + "\n\n" + (seedPromptBlock(seed) || "")
    + "\n" + CASE_SPEC;

  const text = await groqChat({
    system,
    user: "Generate a new incident now. Respond with the single JSON object only.",
    json: true,
    temperature: 0.8,
    maxTokens: 8000,
  });

  let parsed = null;
  try { parsed = JSON.parse(text); } catch {
    const m = text.match(/\{[\s\S]+\}/); // salvage a JSON body from chatter
    if (m) { try { parsed = JSON.parse(m[0]); } catch { /* unrecoverable */ } }
  }
  if (!parsed || typeof parsed.scenario_md !== "string" || parsed.scenario_md.length < 200) {
    throw new Error("AI returned an unusable scenario.");
  }

  let caseObj = null;
  try { caseObj = validateCase(parsed.case, category); }
  catch (err) { console.warn(`[casegen] AI board failed validation (${err.message}) — keeping the AI scenario text, using the baked evidence board instead. This is expected and the run is unaffected.`); }

  return { scenario: parsed.scenario_md.slice(0, 20000), caseObj, seed };
}

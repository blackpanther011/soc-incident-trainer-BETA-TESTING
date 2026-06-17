// ============================================================
// SOC TRAINER — Evidence query language (SPL-lite)
// A pure, testable matcher so the evidence log searches like a
// real SIEM. Supports:
//   • bare terms          certutil          (substring on the row)
//   • field filters       source=Sysmon host=WKS-*  event=4624
//   • OR lists in a field  sev=r,o   source=EDR,Firewall
//   • wildcards           host=10.20.*   file=*.docm
//   • time bounds         after=08:00  before=09:15
//   • negation            -4624   NOT source=DNS
//   • top-level OR         source=EDR OR source=Falcon   (also ||)
// AND is implicit between tokens. Quotes group phrases.
// ============================================================

const low = (s) => String(s == null ? "" : s).toLowerCase();
const escRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const stripQuotes = (s) => s.replace(/^"|"$/g, "");

// tokenise on whitespace, keeping "quoted phrases" and key="quoted vals" intact
function tokenize(group) {
  return (group.match(/(?:[a-zA-Z]+=)?"[^"]*"|\S+/g) || []);
}

function fieldMatch(field, val) {
  if (val.includes("*")) return new RegExp(`^${val.split("*").map(escRe).join(".*")}$`).test(field);
  return field.includes(val);
}

function evalAtom(tok, f) {
  const m = tok.match(/^(source|host|event|sev|after|before|time)=(.*)$/i);
  if (!m) return f.text.includes(low(stripQuotes(tok)));
  const k = m[1].toLowerCase();
  const v = low(stripQuotes(m[2]));
  if (v === "") return true;
  if (k === "after") return f.time >= v;
  if (k === "before") return f.time <= v;
  const field = k === "time" ? f.time : f[k];
  return v.split(",").some((val) => fieldMatch(field, val.trim()));
}

function matchToken(tok, f) {
  let neg = false;
  if (tok.startsWith("-") && tok.length > 1) { neg = true; tok = tok.slice(1); }
  else if (/^not:?$/i.test(tok)) return null; // standalone NOT — handled by caller pairing
  const res = evalAtom(tok, f);
  return neg ? !res : res;
}

function matchGroup(group, f) {
  const toks = tokenize(group);
  let pendingNeg = false;
  for (const raw of toks) {
    if (/^not$/i.test(raw)) { pendingNeg = true; continue; }   // "NOT x" form
    let tok = raw, neg = pendingNeg; pendingNeg = false;
    if (tok.startsWith("-") && tok.length > 1) { neg = true; tok = tok.slice(1); }
    const res = evalAtom(tok, f);
    if ((neg ? !res : res) === false) return false;
  }
  return true;
}

export function matchEvidence(query, row) {
  const q = String(query == null ? "" : query).trim();
  if (!q) return true;
  const f = {
    source: low(row.source), host: low(row.host), event: low(row.event),
    sev: low(row.sev), time: low(row.time), text: low(row.text),
  };
  const groups = q.split(/\s+OR\s+|\s*\|\|\s*/i).map((s) => s.trim()).filter(Boolean);
  return groups.some((g) => matchGroup(g, f));
}

// syntax help + clickable examples for the console cheatsheet
export const QUERY_HELP = {
  fields: ["source=", "host=", "event=", "sev=", "after=", "before="],
  examples: [
    { q: "sev=r", note: "critical rows" },
    { q: "source=EDR,Falcon", note: "either source" },
    { q: "host=10.20.* 4624", note: "logons on a subnet" },
    { q: "-sev=c", note: "hide clean noise" },
    { q: "after=09:00 sev=r", note: "critical, after 09:00" },
  ],
};

// Headless correctness tests for the deterministic scorer.
// Runs class-agnostic invariants over EVERY assembled assessment,
// then class-specific edge cases. Run: node server/assessment.test.mjs
import { ASSESSMENTS, ENUM_TAXONOMIES, ROW_TACTICS } from "../assessment-data.js";
import { gradeAssessment, gradeQuestion } from "../assessment.js";
import { CASES } from "../case-data.js";
import { scoreMethodology } from "../activity.js";
import { buildProfile, capabilityLevel, weakestDiscipline } from "../capability.js";
import { matchEvidence } from "../query.js";
import { Notes } from "../notes.js";

let pass = 0, fail = 0;
const ok = (name, cond) => { (cond ? pass++ : fail++); console.log(`${cond ? "✓" : "✗ FAIL"}  ${name}`); };
const near = (a, b, e = 0.001) => Math.abs(a - b) <= e;

// ── data integrity: every key must reference rows/entities/enums that
//    actually exist in the case board, and ROW_TACTICS must cover every
//    row. This guards every class authored against the same contract. ──
for (const [cls, A] of Object.entries(ASSESSMENTS)) {
  const c = CASES[cls];
  const rowIds = new Set(c.evidence.map((e) => e.id));
  const entIds = new Set(c.entities.map((e) => e.id));
  let clean = true;
  const check = (arr, set) => (arr || []).every((id) => set.has(id) || ((clean = false), false));
  // Tier-1/2 drills (triage / enrichment) skip per-row ATT&CK tactic tagging
  if (!A.kind) for (const q of c.evidence) if (!(q.id in (ROW_TACTICS[cls] || {}))) clean = false;
  for (const q of A.questions) {
    const k = q.key;
    check(k.supporting, rowIds); check(k.redHerrings, rowIds);
    if (q.type === "chain") check(k.claim, rowIds);
    if (q.type === "multi-entity") { check(k.claim, entIds); check(k.decoyEntities, entIds); }
    if (q.type === "entity" && !entIds.has(k.claim)) clean = false;
    if (q.type === "enum" && !(ENUM_TAXONOMIES[q.taxonomy]?.options || []).some((o) => o.id === k.claim)) clean = false;
  }
  ok(`[${cls}] key references only real rows / entities / enum options + full tactic coverage`, clean);
}

// ── class-agnostic invariants: every assessment must hold these ──
for (const [cls, A] of Object.entries(ASSESSMENTS)) {
  const Q = A.questions;

  const perfect = {};
  for (const q of Q) perfect[q.id] = { claim: q.key.claim, cited: q.key.supporting.slice(), confidence: "high" };
  const gp = gradeAssessment(Q, perfect);
  ok(`[${cls}] perfect run scores 10.0`, near(gp.overall, 10));
  ok(`[${cls}] perfect run: every Q solid/insufficient`, gp.results.every((r) => ["solid", "insufficient_correct"].includes(r.outcome)));
  ok(`[${cls}] perfect run: no decoys, precision 1.0`, gp.decoyTotal === 0 && near(gp.evidencePrecision, 1));
  // drills roll up to 1–2 disciplines; full reconstruction cases span ≥4
  ok(`[${cls}] perfect run rolls up disciplines`, Object.keys(gp.disciplines).length >= (A.kind ? 1 : 4));

  const guessed = {};
  for (const q of Q) guessed[q.id] = { claim: q.key.claim, cited: [] };
  const gg = gradeAssessment(Q, guessed);
  ok(`[${cls}] guessing scores far below perfect`, gg.overall < gp.overall - 4);
  const reqEvidence = Q.filter((q) => q.evidence === "required" && q.type !== "ynx").length;
  ok(`[${cls}] guessing flags 'guessed' on required-evidence Qs`,
    gg.results.filter((r) => r.outcome === "guessed").length >= Math.min(5, reqEvidence));
}

// ── ransomware specifics ──
{
  const Q = ASSESSMENTS.ransomware.questions;
  const byId = Object.fromEntries(Q.map((q) => [q.id, q]));
  const s1 = byId.S1;
  const decoyRes = gradeQuestion(s1, { claim: s1.key.claim, cited: [...s1.key.supporting, ...s1.key.redHerrings] });
  ok("ransom S1 citing the jumpbox decoy is penalised", decoyRes.points < 1 && decoyRes.outcome === "decoy_proof");
  const misRes = gradeQuestion(s1, { claim: "exploit_public", cited: s1.key.supporting.slice() });
  ok("ransom S1 right evidence + wrong claim = misread", misRes.outcome === "misread" && misRes.points > 0 && misRes.points < 0.6);
  const s2 = byId.S2;
  ok("ransom S2 timestamp inside tolerance passes", gradeQuestion(s2, { claim: "03:13:00", cited: ["e2"] }).claimRight);
  ok("ransom S2 timestamp outside tolerance fails", !gradeQuestion(s2, { claim: "05:00:00", cited: ["e2"] }).claimRight);
  const s4 = byId.S4;
  const cleanS4 = gradeQuestion(s4, { claim: s4.key.claim, cited: s4.key.supporting.slice() });
  const dirtyS4 = gradeQuestion(s4, { claim: [...s4.key.claim, "dc"], cited: s4.key.supporting.slice() });
  ok("ransom S4 adding the DC decoy entity lowers claim score", dirtyS4.claimScore < cleanS4.claimScore);
  const s3 = byId.S3;
  const rightOrder = gradeQuestion(s3, { claim: s3.key.claim, cited: s3.key.supporting.slice() });
  const reversed = gradeQuestion(s3, { claim: [...s3.key.claim].reverse(), cited: s3.key.supporting.slice() });
  ok("ransom S3 correct chain order beats reversed", rightOrder.claimScore > reversed.claimScore);
}

// ── APT specifics: dwell-vs-detection is the whole exercise ──
{
  const Q = ASSESSMENTS.apt.questions;
  const byId = Object.fromEntries(Q.map((q) => [q.id, q]));
  const s2 = byId.S2;
  ok("apt S2 day-relative 'Day 1 02:14:30' passes within tolerance",
    gradeQuestion(s2, { claim: "Day 1 02:14:30", cited: ["e1"] }).claimRight);
  ok("apt S2 naming the Day 23 alert time as 'begin' fails",
    !gradeQuestion(s2, { claim: "Day 23 09:00:00", cited: ["e18"] }).claimRight);
  ok("apt S2 citing the detection alert (e18) as proof is a decoy hit",
    gradeQuestion(s2, { claim: "Day 1 02:14:30", cited: ["e1", "e18"] }).decoyHits === 1);

  const s4 = byId.S4;
  const cleanS4 = gradeQuestion(s4, { claim: s4.key.claim, cited: s4.key.supporting.slice() });
  const dirtyS4 = gradeQuestion(s4, { claim: [...s4.key.claim, "jumpbox", "itadmin"], cited: s4.key.supporting.slice() });
  ok("apt S4 sanctioned jump box + it-admin as blast radius lowers score", dirtyS4.claimScore < cleanS4.claimScore);

  const a4b = byId.A4b;
  ok("apt A4b exfil channel = c2 entity matches", gradeQuestion(a4b, { claim: "c2", cited: ["e17"] }).claimRight);
  ok("apt A4b naming the Azure backup decoy as channel does not match",
    !gradeQuestion(a4b, { claim: "app", cited: ["e15"] }).claimRight);
}

// ── Tier-1 triage specifics: the verdict is the whole game ──
{
  const scan = ASSESSMENTS.triage_scan.questions;        // correct verdict = Benign TP
  const byId = Object.fromEntries(scan.map((q) => [q.id, q]));
  const tg1 = byId.TG1;
  ok("triage Benign-TP earns full credit when called correctly",
    near(gradeQuestion(tg1, { claim: "benign_true_positive", cited: tg1.key.supporting.slice() }).points, 1));
  ok("triage escalating the authorized scanner to TP scores 0",
    gradeQuestion(tg1, { claim: "true_positive", cited: tg1.key.supporting.slice() }).claimRight === false);
  ok("triage citing the scary scan rows (decoys) for a TP is penalised as decoy_proof",
    gradeQuestion(tg1, { claim: "benign_true_positive", cited: [...tg1.key.supporting, ...tg1.key.redHerrings] }).outcome === "decoy_proof");

  const fp = Object.fromEntries(ASSESSMENTS.triage_intel.questions.map((q) => [q.id, q]));
  ok("triage False-Positive verdict graded exactly",
    gradeQuestion(fp.TG1, { claim: "false_positive", cited: fp.TG1.key.supporting.slice() }).claimRight === true);
  ok("triage calling the EDR misfire a True Positive is wrong",
    gradeQuestion(fp.TG1, { claim: "true_positive", cited: fp.TG1.key.supporting.slice() }).claimRight === false);

  const tp = Object.fromEntries(ASSESSMENTS.triage_identity.questions.map((q) => [q.id, q]));
  ok("triage entity pick (the compromised account) graded exactly",
    gradeQuestion(tp.TG3, { claim: "mchen", cited: ["e2"] }).claimRight === true);
  ok("triage citing the legit Boston login as proof of takeover is a decoy",
    gradeQuestion(tp.TG1, { claim: "true_positive", cited: ["e2", "e1"] }).decoyHits === 1);
}

// ── Tier-2 enrichment: free-text IOC extraction (recall, normalised) ──
{
  const en = Object.fromEntries(ASSESSMENTS.enrich_proxy.questions.map((q) => [q.id, q]));
  const EN1 = en.EN1;
  const cite = EN1.key.supporting.slice();
  ok("ioc perfect extraction is claim-right",
    gradeQuestion(EN1, { claim: EN1.key.claim.slice(), cited: cite }).claimRight === true);
  ok("ioc normalises defanged + cased input to full score",
    near(gradeQuestion(EN1, { claim: ["CDN-Telemetry-Sync[.]XYZ", "45.137.21.9", EN1.key.claim[2].toUpperCase()], cited: cite }).claimScore, 1));
  ok("ioc typing a benign decoy indicator lowers the score",
    gradeQuestion(EN1, { claim: [...EN1.key.claim, "23.56.111.40"], cited: cite }).claimScore < 1);
  ok("ioc missing an indicator lowers recall below full",
    gradeQuestion(EN1, { claim: EN1.key.claim.slice(0, 1), cited: cite }).claimScore < 1);
  ok("ioc empty answer scores 0",
    gradeQuestion(EN1, { claim: [], cited: cite }).claimScore === 0);
  ok("enrich verdict TP graded exactly",
    gradeQuestion(en.EN2, { claim: "true_positive", cited: en.EN2.key.supporting.slice() }).claimRight === true);
}

// ── insider specifics: authorization & intent, not break-in ──
{
  const ins = Object.fromEntries(ASSESSMENTS.insider.questions.map((q) => [q.id, q]));
  ok("insider naming the colleague (t.bauer) as the insider is wrong",
    gradeQuestion(ins.I1, { claim: "bauer", cited: ["e3"] }).claimRight === false);
  ok("insider including the in-role finance share in out-of-role access lowers score",
    gradeQuestion(ins.I2, { claim: ["hrshare", "mashare", "share"], cited: ["e5", "e6"] }).claimScore <
    gradeQuestion(ins.I2, { claim: ["hrshare", "mashare"], cited: ["e5", "e6"] }).claimScore);
  ok("insider exfil channel = cloud_upload (not the USB-backup decoy)",
    gradeQuestion(ins.I4, { claim: "cloud_upload", cited: ["e11"] }).claimRight === true);
  ok("insider calling it USB exfil (the sanctioned backup) is wrong",
    gradeQuestion(ins.I4, { claim: "usb_media", cited: ["e2"] }).claimRight === false);
  ok("insider IS2 detection time (e15) cited as 'first access' is a decoy",
    gradeQuestion(ins.IS2, { claim: "Day 3 19:40:00", cited: ["e5", "e15"] }).decoyHits === 1);
  ok("insider volume value within tolerance passes",
    gradeQuestion(ins.I5, { claim: "1.9 GB", cited: ["e11"] }).claimRight === true);
}

// ── methodology scoring: grade HOW they investigated (deterministic) ──
{
  const ev = (type, d, t = 10) => ({ t, type, ...d });
  const ransom = ASSESSMENTS.ransomware, rcase = CASES.ransomware;
  const sup = new Set(), dec = new Set();
  for (const q of ransom.questions) { (q.key.supporting || []).forEach((r) => sup.add(r)); (q.key.redHerrings || []).forEach((r) => dec.add(r)); }
  const supArr = [...sup], decArr = [...dec];

  const mPerfect = scoreMethodology(supArr.map((r) => ev("promote", { row: r }, 10)), ransom, rcase);
  ok("methodology: clean, fast investigation scores high", mPerfect.overall >= 9);
  const mSloppy = scoreMethodology(decArr.map((r) => ev("promote", { row: r }, 220)), ransom, rcase);
  ok("methodology: promoting only decoys, slowly, scores low", mSloppy.overall <= 3);
  const mHalf = scoreMethodology(supArr.slice(0, Math.ceil(supArr.length / 2)).map((r) => ev("promote", { row: r }, 10)), ransom, rcase);
  ok("methodology: partial coverage lands between", mHalf.overall < mPerfect.overall && mHalf.overall > mSloppy.overall);
  ok("methodology: no activity yields ~0", scoreMethodology([], ransom, rcase).overall < 1);

  const enr = ASSESSMENTS.enrich_proxy, ecase = CASES.enrich_proxy;
  const intelEnts = ecase.entities.filter((e) => e.intel).map((e) => e.id);
  const esup = []; for (const q of enr.questions) (q.key.supporting || []).forEach((r) => esup.push(r));
  const mEnrich = scoreMethodology([...esup.map((r) => ev("promote", { row: r }, 10)), ...intelEnts.map((id) => ev("enrich", { entity: id }, 5))], enr, ecase);
  const mNoEnrich = scoreMethodology(esup.map((r) => ev("promote", { row: r }, 10)), enr, ecase);
  ok("methodology: enrichment metric present for intel-bearing cases", mEnrich.parts.some((p) => p.key === "enrichment"));
  ok("methodology: enriching indicators beats not enriching", mEnrich.overall > mNoEnrich.overall);
}

// ── capability profile: persistent skills passport across cases ──
{
  const hist = [
    { disciplines: { initial_access: 8, scope: 4 }, methodologyParts: [{ key: "coverage", score: 90 }, { key: "focus", score: 70 }] },
    { disciplines: { initial_access: 6, exfil: 9 }, methodologyParts: [{ key: "coverage", score: 50 }, { key: "enrichment", score: 100 }] },
  ];
  const p = buildProfile(hist);
  ok("capability: averages disciplines across cases", near(p.disciplines.initial_access, 7));
  ok("capability: averages tradecraft (score/10) across cases", near(p.tradecraft.coverage, 7));
  ok("capability: overall blends findings + tradecraft", p.overall > 0 && p.overall <= 10);
  ok("capability: weakest discipline surfaces the focus area", weakestDiscipline(p.disciplines)[0] === "scope");
  ok("capability: level tiers up with score", capabilityLevel(9).n === 5 && capabilityLevel(0).n === 1);
  ok("capability: empty history is unrated", buildProfile([]).cases === 0 && buildProfile([]).overall == null);
}

// ── SPL-lite evidence query language (pure matcher) ──
{
  const r1 = { source: "Sysmon", host: "WKS-RIVERA", event: "1", sev: "r", time: "03:11:20", text: "WINWORD spawned cmd certutil" };
  const r2 = { source: "Firewall", host: "FIN-DB-03", event: "ALLOW", sev: "o", time: "09:02:15", text: "outbound 2.4 GB to C2" };
  const r3 = { source: "DNS", host: "hrws", event: "QUERY", sev: "c", time: "04:10:00", text: "beacon lookup" };
  ok("query: empty matches everything", matchEvidence("", r1) && matchEvidence("   ", r2));
  ok("query: bare term is a substring match", matchEvidence("certutil", r1) && !matchEvidence("certutil", r2));
  ok("query: field filter is case-insensitive", matchEvidence("source=sysmon", r1) && !matchEvidence("source=sysmon", r2));
  ok("query: wildcard on host", matchEvidence("host=wks-*", r1) && matchEvidence("host=fin-*", r2) && !matchEvidence("host=wks-*", r2));
  ok("query: comma is OR within a field", matchEvidence("sev=r,o", r1) && matchEvidence("sev=r,o", r2) && !matchEvidence("sev=r,o", r3));
  ok("query: top-level OR across fields", matchEvidence("source=DNS OR sev=r", r1) && matchEvidence("source=DNS OR sev=r", r3) && !matchEvidence("source=DNS OR sev=r", r2));
  ok("query: -negation excludes", !matchEvidence("-sev=c", r3) && matchEvidence("-sev=c", r1));
  ok("query: NOT keyword excludes", !matchEvidence("NOT source=dns", r3) && matchEvidence("NOT source=dns", r1));
  ok("query: after/before time bounds", matchEvidence("after=09:00", r2) && !matchEvidence("after=09:00", r1) && matchEvidence("before=05:00", r1));
  ok("query: implicit AND across tokens", matchEvidence("source=firewall sev=o", r2) && !matchEvidence("source=firewall sev=r", r2));
}

// ── case notes notebook ──
{
  Notes.start("c1");
  ok("notes: fresh notebook is empty", Notes.isEmpty() && Notes.caseId === "c1");
  Notes.set("looks like phishing");
  ok("notes: set populates text", !Notes.isEmpty() && Notes.text.includes("phishing"));
  Notes.ref("WKS-RIVERA (host)");
  ok("notes: ref appends a referenced bullet on a new line", /\n• WKS-RIVERA \(host\): $/.test(Notes.text));
  Notes.start("c2");
  ok("notes: start resets for a new case", Notes.isEmpty() && Notes.caseId === "c2");
}

// ── artifact browser data integrity ──
{
  const TYPES = new Set(["registry", "pcap", "evtx", "process", "file"]);
  for (const [id, c] of Object.entries(CASES)) {
    if (!c.artifacts) continue;
    const rowIds = new Set(c.evidence.map((e) => e.id));
    let clean = c.artifacts.length > 0;
    for (const a of c.artifacts) {
      if (!a.id || !TYPES.has(a.type) || !a.data) clean = false;
      for (const r of (a.related || [])) if (!rowIds.has(r)) clean = false;
    }
    ok(`[${id}] artifacts are well-formed and reference real evidence rows`, clean);
  }
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

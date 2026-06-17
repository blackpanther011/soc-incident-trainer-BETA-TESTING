// ============================================================
// SOC TRAINER — Capability Profile (Phase 2)
// The persistent "skills passport" that replaces the old per-mode
// radar. It rolls every graded case into two families of ability:
//   • Disciplines  — what you can CONCLUDE (initial access, scope,
//     exfil, persistence, impact, triage…) from findings scores.
//   • Tradecraft   — HOW you investigate (log coverage, signal
//     focus, IOC enrichment, triage speed) from the methodology log.
// Built entirely from stored attempts — deterministic, no LLM.
// ============================================================

export const TRADECRAFT_AXES = [
  { key: "coverage",   label: "Log Coverage" },
  { key: "focus",      label: "Signal Focus" },
  { key: "enrichment", label: "IOC Enrichment" },
  { key: "speed",      label: "Triage Speed" },
];

const LEVELS = ["Trainee", "Junior Analyst", "Analyst", "Senior Analyst", "Lead Analyst"];

// mean of every per-key value across the attempts that carry it
function collect(attempts, getter) {
  const sums = {}, counts = {};
  for (const e of attempts) {
    const o = getter(e);
    if (!o) continue;
    for (const [k, v] of Object.entries(o)) {
      if (v == null || Number.isNaN(v)) continue;
      sums[k] = (sums[k] || 0) + v; counts[k] = (counts[k] || 0) + 1;
    }
  }
  const out = {};
  for (const k of Object.keys(sums)) out[k] = sums[k] / counts[k];
  return out;
}
const mean = (arr) => (arr.length ? arr.reduce((a, b) => a + b, 0) / arr.length : null);

export function buildProfile(history) {
  const attempts = (history || []).filter((e) => e.disciplines || e.methodologyParts);
  const disciplines = collect(attempts, (e) => e.disciplines);
  const tradecraft = collect(attempts, (e) =>
    e.methodologyParts ? Object.fromEntries(e.methodologyParts.map((p) => [p.key, p.score / 10])) : null);

  const dAvg = mean(Object.values(disciplines));
  const tAvg = mean(Object.values(tradecraft));
  const overall = dAvg != null && tAvg != null ? 0.6 * dAvg + 0.4 * tAvg
    : dAvg != null ? dAvg : tAvg;

  return { disciplines, tradecraft, dAvg, tAvg, overall, cases: attempts.length };
}

export function capabilityLevel(overall) {
  if (overall == null) return { tier: "Unrated", n: 0 };
  return { tier: LEVELS[Math.min(LEVELS.length - 1, Math.floor(overall / 2))], n: Math.min(5, Math.floor(overall / 2) + 1) };
}

// lowest-scoring discipline — the input to adaptive case routing (§6)
export function weakestDiscipline(disciplines) {
  const e = Object.entries(disciplines || {});
  return e.length ? e.reduce((a, b) => (b[1] < a[1] ? b : a)) : null;
}
export function strongestDiscipline(disciplines) {
  const e = Object.entries(disciplines || {});
  return e.length ? e.reduce((a, b) => (b[1] > a[1] ? b : a)) : null;
}

// ============================================================
// SOC TRAINER — Analyst Activity Log + Methodology scoring
// The keystone of the "grade the analyst, not just the answers"
// restructure. Every meaningful action the analyst takes while
// working a case is recorded here, timestamped on the incident
// clock. A deterministic scorer then reads HOW they investigated
// — coverage, signal focus, enrichment discipline, orientation
// speed — entirely from hard signals. No LLM judges this.
// ============================================================

export const Activity = {
  events: [],
  caseId: null,
  clock: () => 0,        // () => elapsed seconds on the incident clock

  start(caseObj, clockFn) {
    this.events = [];
    this.caseId = caseObj ? caseObj.id : null;
    this.clock = typeof clockFn === "function" ? clockFn : () => 0;
  },

  // type: query | inspect | pivot | enrich | promote | demote | tactic | cite | answer
  log(type, data = {}) {
    if (!this.caseId) return;
    this.events.push({ t: this.clock(), type, ...data });
  },

  count(type) { return this.events.filter((e) => e.type === type).length; },
};

// ─── deterministic methodology score from the activity log ───
// Reads the analyst's process against the case ground truth.
// Each metric is 0..1 (or null = not applicable for this case);
// the overall renormalises over whichever metrics apply.
export function scoreMethodology(events, assessment, caseObj) {
  const supporting = new Set(), decoys = new Set();
  for (const q of (assessment.questions || [])) {
    (q.key.supporting || []).forEach((r) => supporting.add(r));
    (q.key.redHerrings || []).forEach((r) => decoys.add(r));
  }
  const intelEnts = new Set((caseObj.entities || []).filter((e) => e.intel).map((e) => e.id));

  const inspected = new Set(), promoted = new Set(), enriched = new Set();
  let firstKeyT = null;
  for (const ev of events) {
    if ((ev.type === "inspect" || ev.type === "promote") && ev.row) {
      (ev.type === "promote" ? promoted : inspected).add(ev.row);
      if (supporting.has(ev.row) && firstKeyT == null) firstKeyT = ev.t;
    }
    if (ev.type === "enrich" && ev.entity) enriched.add(ev.entity);
  }
  const seen = new Set([...inspected, ...promoted]);

  // coverage — did they actually surface the decisive logs?
  const coverage = supporting.size
    ? [...supporting].filter((r) => seen.has(r)).length / supporting.size : null;

  // signal focus — of what they promoted, how much was on-path vs. decoy noise
  const prom = [...promoted];
  const sig = prom.filter((r) => supporting.has(r)).length;
  const noise = prom.filter((r) => decoys.has(r)).length;
  const focus = (sig + noise) > 0 ? sig / (sig + noise) : (prom.length ? 1 : null);

  // enrichment discipline — did they check indicators' reputation before trusting?
  const enrichment = intelEnts.size
    ? [...intelEnts].filter((e) => enriched.has(e)).length / intelEnts.size : null;

  // orientation speed — time to the first decisive log (full ≤60s, 0 by 300s)
  const speed = firstKeyT == null ? null : Math.max(0, Math.min(1, 1 - (firstKeyT - 60) / 240));

  const defs = [
    { key: "coverage",   label: "Evidence coverage",     v: coverage,   w: 0.35, detail: "Surfaced the decisive logs" },
    { key: "focus",      label: "Signal focus",          v: focus,      w: 0.30, detail: "Promoted signal over noise" },
    { key: "enrichment", label: "Enrichment discipline", v: enrichment, w: 0.20, detail: "Checked indicators before trusting" },
    { key: "speed",      label: "Orientation speed",     v: speed,      w: 0.15, detail: "Time to first decisive log" },
  ];
  const parts = defs.filter((p) => p.v != null);
  const wsum = parts.reduce((a, p) => a + p.w, 0) || 1;
  const overall = parts.length
    ? Math.round((parts.reduce((a, p) => a + p.v * p.w, 0) / wsum) * 100) / 10 : 0;

  return {
    overall,                                   // 0..10
    parts: parts.map((p) => ({ key: p.key, label: p.label, detail: p.detail, score: Math.round(p.v * 100) })),
    eventCount: events.length,
    promotedSignal: sig, promotedNoise: noise,
  };
}

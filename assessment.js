// ============================================================
// SOC TRAINER v6 — Deterministic Assessment Engine
// Grades (claim, cited_row_ids[]) against the hand-authored key
// with ZERO LLM involvement. The LLM (elsewhere) only writes the
// feedback *prose* — it never decides a score. This is what
// removes grader drift: the same answer always scores the same.
// ============================================================

// ─── time + value parsing ────────────────────────────────────
// Accepts three formats so single-day and multi-day-dwell cases
// (APT, supply chain) can both be graded. Within one case every
// row uses one format, so a "pull from cited row" claim and the
// hand-authored key always share an origin and compare cleanly:
//   • bare clock          03:11:20
//   • day-relative        "Day 8 11:02"  /  "Day8 11:02:30"  (1-based)
//   • ISO-ish absolute    2026-05-21 02:14  /  ...T02:14:30
function toSeconds(t) {
  const s = String(t || "").trim();
  // ISO-ish: YYYY-MM-DD[ T]HH:MM[:SS]
  let m = s.match(/^(\d{4})-(\d{2})-(\d{2})[ T](\d{1,2}):(\d{2})(?::(\d{2}))?/);
  if (m) {
    const epochDays = Date.UTC(+m[1], +m[2] - 1, +m[3]) / 86400000;
    return epochDays * 86400 + (+m[4]) * 3600 + (+m[5]) * 60 + (+(m[6] || 0));
  }
  // day-relative: "Day N <sep> HH:MM[:SS]" (sep = space/·/-/etc., 1-based day)
  m = s.match(/^day\s*(\d+)\D+(\d{1,2}):(\d{2})(?::(\d{2}))?/i);
  if (m) return (+m[1]) * 86400 + (+m[2]) * 3600 + (+m[3]) * 60 + (+(m[4] || 0));
  // bare clock: HH:MM[:SS]
  m = s.match(/^(\d{1,2}):(\d{2})(?::(\d{2}))?$/);
  if (m) return (+m[1]) * 3600 + (+m[2]) * 60 + (+(m[3] || 0));
  return null;
}
function parseValue(v) {
  const m = String(v ?? "").replace(/,/g, "").match(/(-?\d+(?:\.\d+)?)\s*([a-zA-Z%$]*)/);
  return m ? { n: parseFloat(m[1]), unit: (m[2] || "").toLowerCase() } : null;
}
// Normalise a free-text IOC so typed answers match the key regardless of
// defanging / casing / scheme: "hXXps://Bad[.]CoM/" → "https://bad.com".
function normIoc(s) {
  return String(s == null ? "" : s).trim().toLowerCase()
    .replace(/\[\.\]|\(\.\)|\{\.\}/g, ".")     // defanged dots
    .replace(/\[:\]/g, ":")
    .replace(/^h[xt]{2}ps?/, (m) => m.replace(/x/g, "t"))  // hxxp(s) → http(s)
    .replace(/[<>"\s]/g, "")
    .replace(/\/+$/, "");                        // trailing slash
}

const setOf = (a) => new Set((a || []).map((x) => String(x)));
const inter = (a, b) => [...a].filter((x) => b.has(x));

// longest-common-subsequence length — measures correct ordering
function lcs(a, b) {
  const n = a.length, m = b.length;
  const dp = Array.from({ length: n + 1 }, () => new Array(m + 1).fill(0));
  for (let i = 1; i <= n; i++)
    for (let j = 1; j <= m; j++)
      dp[i][j] = a[i - 1] === b[j - 1] ? dp[i - 1][j - 1] + 1 : Math.max(dp[i - 1][j], dp[i][j - 1]);
  return dp[n][m];
}

// ─── claim matching, per answer type → fraction in [0,1] ─────
function claimScore(q, claim, key) {
  if (claim == null || claim === "" || (Array.isArray(claim) && !claim.length)) return 0;
  switch (q.type) {
    case "enum":
    case "entity":
      return String(claim).toLowerCase() === String(key.claim).toLowerCase() ? 1 : 0;

    case "ynx": {
      // a correct "Insufficient evidence" is first-class and scores full
      return String(claim).toLowerCase() === String(key.claim).toLowerCase() ? 1 : 0;
    }

    case "timestamp": {
      const got = toSeconds(claim), want = toSeconds(key.claim);
      if (got == null || want == null) return 0;
      const tol = key.toleranceSec ?? 120;
      return Math.abs(got - want) <= tol ? 1 : 0;
    }

    case "value": {
      const got = parseValue(claim), want = parseValue(key.claim);
      if (!got || !want) return 0;
      const tol = key.tolerance ?? Math.abs(want.n) * 0.15; // ±15% default
      const unitOk = !want.unit || got.unit === want.unit;
      return unitOk && Math.abs(got.n - want.n) <= tol ? 1 : 0;
    }

    case "multi-entity": {
      // F1 of the entity set, with decoy entities dragging precision down
      const want = setOf(key.claim), got = setOf(claim);
      if (!want.size) return 0;
      const tp = inter(got, want).length;
      const decoys = setOf(key.decoyEntities || []);
      const decoyHits = inter(got, decoys).length;
      const recall = tp / want.size;
      const precision = got.size ? tp / got.size : 0;
      const f1 = recall + precision ? (2 * recall * precision) / (recall + precision) : 0;
      return Math.max(0, f1 - 0.15 * decoyHits);
    }

    case "ioc": {
      // free-text IOC extraction (recall skill): normalise both sides and
      // F1 the malicious set; benign decoy IOCs typed as malicious hurt.
      const want = new Set((key.claim || []).map(normIoc).filter(Boolean));
      const got = new Set((Array.isArray(claim) ? claim : []).map(normIoc).filter(Boolean));
      if (!want.size) return 0;
      const tp = [...got].filter((x) => want.has(x)).length;
      const decoys = new Set((key.decoyIocs || []).map(normIoc));
      const decoyHits = [...got].filter((x) => decoys.has(x)).length;
      const recall = tp / want.size;
      const precision = got.size ? tp / got.size : 0;
      const f1 = recall + precision ? (2 * recall * precision) / (recall + precision) : 0;
      return Math.max(0, f1 - 0.2 * decoyHits);
    }

    case "chain": {
      // membership (did they pick the right rows) × ordering (right sequence)
      const want = (key.claim || []).map(String);
      const got = (Array.isArray(claim) ? claim : []).map(String);
      if (!want.length) return 0;
      const wantSet = setOf(want), gotSet = setOf(got);
      const membership = inter(gotSet, wantSet).length / wantSet.size;
      const precision = gotSet.size ? inter(gotSet, wantSet).length / gotSet.size : 0;
      // order over the rows they got right
      const common = got.filter((x) => wantSet.has(x));
      const ordered = want.filter((x) => gotSet.has(x));
      const order = ordered.length ? lcs(common, ordered) / ordered.length : 0;
      return Math.max(0, (0.6 * membership + 0.4 * order) * (0.5 + 0.5 * precision));
    }

    default: return 0;
  }
}

// ─── per-question grading ────────────────────────────────────
// answer = { claim, cited: string[], confidence }
export function gradeQuestion(q, answer) {
  const key = q.key;
  const cited = setOf(answer?.cited || []);
  const supporting = setOf(key.supporting || []);
  const redHerrings = setOf(key.redHerrings || []);

  const cScore = claimScore(q, answer?.claim, key);
  const setType = q.type === "multi-entity" || q.type === "chain" || q.type === "ioc";
  const claimRight = cScore >= (setType ? 0.6 : 0.999);

  // correct "Insufficient evidence" needs no citation to score
  const insufficientCorrect = q.type === "ynx" &&
    String(answer?.claim || "").toLowerCase() === "insufficient" &&
    String(key.claim).toLowerCase() === "insufficient";

  const hitSupport = inter(cited, supporting);
  const hitDecoy = inter(cited, redHerrings);
  const recall = supporting.size ? hitSupport.length / supporting.size : 1;
  const decoyHits = hitDecoy.length;

  // ── points (0..1), deterministic ──
  let points, outcome;
  const evidenceRequired = q.evidence === "required";

  if (insufficientCorrect) {
    points = 1; outcome = "insufficient_correct";
  } else if (!claimRight && cScore === 0 && !cited.size) {
    points = 0; outcome = "missed";
  } else if (claimRight && evidenceRequired && recall === 0) {
    // right answer, zero real proof — the guessing penalty
    points = 0.35 * cScore; outcome = "guessed";
  } else if (!claimRight && hitSupport.length > 0) {
    // they cited the right evidence but drew the wrong conclusion
    points = 0.25 + 0.25 * recall; outcome = "misread";
  } else {
    points = cScore * (evidenceRequired ? 0.45 + 0.55 * recall : 1);
    outcome = claimRight ? "solid" : "partial";
  }

  // red-herring-as-proof is the harshest error — scales with how many
  if (decoyHits > 0) {
    points = Math.max(0, points - 0.35 * decoyHits);
    if (outcome === "solid" || outcome === "partial") outcome = "decoy_proof";
  }

  points = Math.max(0, Math.min(1, points));

  return {
    id: q.id, discipline: q.discipline, type: q.type,
    points, outcome, claimScore: cScore, claimRight, recall,
    decoyHits, cited: [...cited],
    missedRows: [...supporting].filter((r) => !cited.has(r)),
    decoyRows: hitDecoy,
    keyClaim: key.claim,
  };
}

// ─── whole-assessment grading + discipline rollup ────────────
export function gradeAssessment(questions, answers) {
  const results = questions.map((q) => gradeQuestion(q, answers[q.id] || {}));
  const answered = results.filter((r) => r.outcome !== "missed").length;

  const overall = results.length
    ? Math.round((results.reduce((a, r) => a + r.points, 0) / results.length) * 1000) / 100 // 0..10
    : 0;

  // discipline rollup (0..10 each) → feeds the skill radar
  const byDisc = {};
  for (const r of results) (byDisc[r.discipline] = byDisc[r.discipline] || []).push(r.points);
  const disciplines = {};
  for (const [d, arr] of Object.entries(byDisc))
    disciplines[d] = Math.round((arr.reduce((a, b) => a + b, 0) / arr.length) * 1000) / 100;

  // evidence precision across the whole case (for the breakdown panel)
  let citedTotal = 0, decoyTotal = 0;
  for (const r of results) { citedTotal += r.cited.length; decoyTotal += r.decoyHits; }
  const evidencePrecision = citedTotal ? Math.max(0, 1 - decoyTotal / citedTotal) : 1;

  return {
    overall, answered, total: results.length,
    results, disciplines, evidencePrecision,
    decoyTotal,
  };
}

// ─── promote-time tactic check ("found it, misread it") ──────
export function tacticDiagnostic(promoted, rowTactics) {
  // promoted: Map rowId -> { tactic }
  const misread = [];
  for (const [rowId, p] of promoted) {
    const truth = rowTactics[rowId];
    if (truth && p.tactic && p.tactic !== truth) misread.push({ rowId, assigned: p.tactic, correct: truth });
  }
  return misread;
}

// ============================================================
// SOC TRAINER — Mid-investigation decision points (Phase 4)
// "6 hours in, no pivot to the DC — escalate, keep digging, or
// contain?" The simulated clock fires a decision; the analyst
// commits under pressure; we grade the JUDGMENT, not just the
// final findings. Deterministic — each option carries a fixed
// judgment weight reflecting the right call given what's known
// at that moment (the LLM never decides the score).
// ============================================================

export const Decisions = {
  points: [],
  fired: new Set(),
  choices: {},
  clock: () => 0,
  onFire: null,          // (decisionPoint) => void  — UI hook

  start(points, clockFn) {
    this.points = Array.isArray(points) ? points : [];
    this.fired = new Set();
    this.choices = {};
    this.clock = typeof clockFn === "function" ? clockFn : () => 0;
  },

  // call once per clock tick; fires the first newly-due decision
  tick() {
    const t = this.clock();
    for (const dp of this.points) {
      if (!this.fired.has(dp.id) && t >= dp.at) {
        this.fired.add(dp.id);
        if (this.onFire) this.onFire(dp);
        return dp;
      }
    }
    return null;
  },

  record(dpId, optionId) { this.choices[dpId] = optionId; },
};

// deterministic judgment score from the choices made (null if none made)
export function gradeDecisions(points, choices) {
  const list = Array.isArray(points) ? points : [];
  const decided = list.filter((dp) => choices[dp.id] != null);
  if (!decided.length) return null;
  const results = decided.map((dp) => {
    const chosen = dp.options.find((o) => o.id === choices[dp.id]) || null;
    const best = dp.options.reduce((a, b) => (b.judgment > a.judgment ? b : a));
    return {
      id: dp.id, prompt: dp.prompt,
      chosen, best,
      judgment: chosen ? chosen.judgment : 0,
      optimal: chosen ? chosen.id === best.id : false,
    };
  });
  const overall = Math.round((results.reduce((a, r) => a + r.judgment, 0) / results.length) * 100) / 10;
  return { overall, results, count: decided.length };
}

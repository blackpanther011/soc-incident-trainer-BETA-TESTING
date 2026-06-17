// ============================================================
// SOC TRAINER — Analyst Case Notes (Phase 3 tool console)
// A working notebook the analyst keeps while investigating — the
// real-job habit of writing down observations, hypotheses and
// IOCs to chase. Notes are logged to the Activity trail (so the
// platform can credit documentation) and pre-seed the capstone
// report so the written deliverable builds on the analyst's own
// running notes. Free-text, deterministic — no grading magic.
// ============================================================

export const Notes = {
  text: "",
  caseId: null,

  start(caseId) {
    this.text = "";
    this.caseId = caseId || null;
  },
  set(t) { this.text = String(t == null ? "" : t); },
  isEmpty() { return !this.text.trim(); },

  // append a reference to whatever the analyst is inspecting
  ref(label) {
    if (!label) return this.text;
    const stub = `• ${label}: `;
    this.text = this.text && !this.text.endsWith("\n") ? `${this.text}\n${stub}` : `${this.text}${stub}`;
    return this.text;
  },
};

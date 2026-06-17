// ============================================================
// SOC TRAINER v4 — "Incident Command"
// 4-stage flow: Setup → Investigate → Respond → Evaluate,
// plus a standalone Interview Room. Gamified, demo + live AI.
// ============================================================

import { callAPI } from "./api.js";
import {
  buildScenarioPrompt, buildEvaluationPrompt, buildEvaluationMessage,
  DIFFICULTY_LABELS, CATEGORY_LABELS, RESPONSE_MODES,
} from "./prompts.js";
import {
  renderMarkdown, validateDifficulty, validateCategory, validateMode,
  validateResponseInput, checkRateLimit, loadHistorySafe, escapeHTML,
} from "./security.js";
import { DEMO_SCENARIOS, buildDemoEvaluation, demoDelay } from "./demo.js";
import { computeScore, renderBreakdown, assessmentBreakdown } from "./scoring.js";
import { Auth } from "./auth.js";
import { Backend } from "./backend.js";
import { Docket } from "./docket.js";
import { gradeAssessment, tacticDiagnostic } from "./assessment.js";
import { assessmentFor, DISCIPLINES, ENUM_TAXONOMIES, ATTACK_TACTICS } from "./assessment-data.js";
import { CASES } from "./case-data.js";
import { triageCaseFor, enrichmentCaseFor } from "./triage-data.js";
import { Activity, scoreMethodology } from "./activity.js";
import { Notes } from "./notes.js";
import { buildProfile, capabilityLevel, weakestDiscipline, strongestDiscipline, TRADECRAFT_AXES } from "./capability.js";
import { Investigation } from "./investigation.js";
import { Interview } from "./interview.js";

const $ = (id) => document.getElementById(id);

// ─── State ───────────────────────────────────────────────────
const state = {
  scenario: null, difficulty: "tier2", category: "ransomware", mode: null,
  history: [], timerSeconds: 0, demo: true, xp: 0, lastStage: 1,
};

// ─── Ranks ───────────────────────────────────────────────────
const RANKS = [
  { min: 0, tier: "Recruit", badge: "R" },
  { min: 500, tier: "Analyst I", badge: "A1" },
  { min: 1500, tier: "Analyst II", badge: "A2" },
  { min: 3200, tier: "Responder", badge: "RS" },
  { min: 5500, tier: "Sentinel", badge: "S" },
  { min: 8500, tier: "Commander", badge: "CMD" },
  { min: 12500, tier: "Incident Lead", badge: "IL" },
];
function rankFor(xp) {
  let cur = RANKS[0], idx = 0;
  for (let i = 0; i < RANKS.length; i++) { if (xp >= RANKS[i].min) { cur = RANKS[i]; idx = i; } }
  const next = RANKS[idx + 1] || null;
  const floor = cur.min, ceil = next ? next.min : cur.min;
  const prog = next ? Math.max(4, Math.min(100, ((xp - floor) / (ceil - floor)) * 100)) : 100;
  const toNext = next ? `${(next.min - xp).toLocaleString()} XP to ${next.tier}` : "Max rank achieved";
  return { cur, next, prog, toNext };
}

const MODE_ICON = {
  ir: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
  threat_hunt: '<circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/>',
  forensic: '<path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/>',
  executive: '<line x1="18" y1="20" x2="18" y2="10"/><line x1="12" y1="20" x2="12" y2="4"/><line x1="6" y1="20" x2="6" y2="14"/>',
  ctf: '<path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z"/><line x1="4" y1="22" x2="4" y2="15"/>',
};
const MODE_LABEL_SHORT = { ir: "IR Plan", threat_hunt: "Hunt", forensic: "Forensic", executive: "Exec", ctf: "CTF" };

const DIFF_HINTS = {
  tier1: "Common attack vectors, straightforward observables, no lateral movement. ~15–20 min.",
  tier2: "Moderate complexity — lateral movement, defense evasion, 2–3 log sources. ~20–30 min.",
  tier3: "Multi-stage attack, active C2, ambiguous indicators, difficult tradeoffs. ~30–45 min.",
  apt: "Nation-state TTPs, living-off-the-land, long dwell time already established. ~45–60 min.",
};

const TEMPLATES = {
  ir: `## CONTAINMENT\n### Immediate (0–4h):\n- \n### Long-term:\n- \n\n## ERADICATION\n### Root cause removal:\n- \n### Verification:\n- \n\n## RECOVERY\n### Restoration:\n- \n### Post-recovery monitoring:\n- \n\n## COMMUNICATION\n### Internal / External:\n- \n\n## POST-INCIDENT\n### Lessons learned:\n- `,
  threat_hunt: `## HYPOTHESIS\nThreat actor is [X] based on [Y].\n\n## DATA SOURCES\n- \n\n## HUNT QUERIES\n### Query 1:\nLogic: \n\n## PIVOT POINTS\n- IOC → pivot to:\n\n## SCOPE ASSESSMENT\n### Compromised hosts / accounts / data:\n- `,
  forensic: `## EVIDENCE PRESERVATION\n### Order of volatility:\n1. RAM / processes\n2. Network state\n3. Disk image\n### Chain of custody:\n- Collected by / time / hash:\n\n## ARTIFACT COLLECTION\n- \n\n## TIMELINE RECONSTRUCTION\n| Time | Event | Source |\n|---|---|---|\n|  |  |  |\n\n## CONCLUSIONS\n### Root cause / attribution confidence:\n- `,
  executive: `## SITUATION SUMMARY\n[2–3 sentences, no jargon]\n\n## BUSINESS IMPACT\n- Affected systems / downtime / exposure / regulatory:\n\n## CURRENT STATUS\n🔴 RED / 🟡 AMBER / 🟢 GREEN — \n\n## ACTIONS TAKEN\n- \n\n## DECISIONS REQUIRED\n- [ ] `,
  ctf: `## IOC EXTRACTION\n### IPs / Domains / Hashes / Paths / Accounts:\n- \n\n## ATTACK CHAIN\n1. Initial access:\n2. Execution:\n3. Persistence:\n4. Lateral movement:\n5. Exfiltration:\n\n## MITRE ATT&CK\n| Technique | Name | Evidence |\n|---|---|---|\n|  |  |  |\n\n## CRITICAL ANSWERS\n- Patient zero / initial vector / dwell time:\n\n## RED HERRINGS\n- `,
};

// ─── Page nav (4 stages) ─────────────────────────────────────
const stages = { 1: $("stage1"), 2: $("stage2"), 3: $("stage3"), 4: $("stage4") };
const navBtns = { 1: $("nav1"), 2: $("nav2"), 3: $("nav3"), 4: $("nav4") };
const THREAT = { 1: "idle", 2: "active", 3: "active", 4: "graded" };
const STATUS = { 1: ["idle", "STANDBY"], 2: ["active", "INVESTIGATING"], 3: ["active", "LIVE INCIDENT"], 4: ["graded", "RESOLVED"] };
const CLOCK2 = { 1: ["—", "STATUS"], 2: ["", "TO DEADLINE"], 3: ["", "TO DEADLINE"], 4: ["RESOLVED", "OUTCOME"] };

function goTo(n) {
  exitInterview(true);
  state.lastStage = n;
  Object.values(stages).forEach((s) => s.classList.remove("on"));
  stages[n].classList.add("on");
  Object.entries(navBtns).forEach(([k, b]) => {
    b.classList.remove("active", "done");
    const num = +k;
    if (num < n) b.classList.add("done");
    else if (num === n) b.classList.add("active");
  });
  document.body.dataset.threat = THREAT[n];
  const [cls, txt] = STATUS[n];
  $("statusChip").className = `statuschip ${cls}`;
  $("statusText").textContent = txt;
  const [v, lbl] = CLOCK2[n];
  $("clockSecondaryLabel").textContent = lbl;
  if (n !== 2 && n !== 3) { $("clockSecondary").textContent = v; $("clockSecondary").className = "v"; $("clockSecondary").style.color = n === 4 ? "var(--ok)" : "var(--t2)"; }
}
navBtns[1].onclick = () => goTo(1);
navBtns[2].onclick = () => { if (!navBtns[2].disabled) goTo(2); };
navBtns[3].onclick = () => { if (!navBtns[3].disabled) goTo(3); };
navBtns[4].onclick = () => { if (!navBtns[4].disabled) goTo(4); };

// Show/hide the Respond step. Question-driven cases skip it entirely,
// so the final step becomes "Debrief" and the rail renumbers to 3 steps.
function setRespondStepVisible(show) {
  const line = navBtns[3].nextElementSibling; // the .step-line after Respond
  navBtns[3].style.display = show ? "" : "none";
  if (line && line.classList.contains("step-line")) line.style.display = show ? "" : "none";
  navBtns[4].querySelector(".num").textContent = show ? "04" : "03";
  navBtns[4].querySelector(".lbl").textContent = show ? "Evaluate" : "Debrief";
}

// ─── Interview Room ──────────────────────────────────────────
let interviewInit = false;
function showInterview() {
  Object.values(stages).forEach((s) => s.classList.remove("on"));
  $("stageInterview").classList.add("on");
  $("interviewBtn").classList.add("on");
  document.body.dataset.threat = "idle";
  if (!interviewInit) {
    Interview.getKey = () => $("apiKey").value.trim();
    Interview.toast = toast;
    Interview.init();
    interviewInit = true;
  }
}
function exitInterview(silent) {
  $("interviewBtn").classList.remove("on");
  if ($("stageInterview").classList.contains("on") && !silent) goTo(state.lastStage);
  else if ($("stageInterview").classList.contains("on")) $("stageInterview").classList.remove("on");
}
$("interviewBtn").onclick = () => {
  if ($("stageInterview").classList.contains("on")) { goTo(state.lastStage); $("interviewBtn").classList.remove("on"); }
  else showInterview();
};
$("ivExitBtn").onclick = () => { goTo(state.lastStage); $("interviewBtn").classList.remove("on"); };

// ─── Timer + dual clock ──────────────────────────────────────
let timerInterval = null;
const DEADLINE = 18 * 3600;
function fmt(s) { return `${String(Math.floor(s / 60)).padStart(2, "0")}:${String(s % 60).padStart(2, "0")}`; }
function startTimer() {
  stopTimer(); state.timerSeconds = 0; tickClock();
  timerInterval = setInterval(() => { state.timerSeconds++; tickClock(); }, 1000);
}
function stopTimer() { clearInterval(timerInterval); }
function tickClock() {
  $("clockElapsed").textContent = fmt(state.timerSeconds);
  const rem = Math.max(0, DEADLINE - state.timerSeconds);
  const h = Math.floor(rem / 3600), m = Math.floor((rem % 3600) / 60);
  const el = $("clockSecondary");
  const t = document.body.dataset.threat;
  if (t === "active") { el.textContent = `${h}:${String(m).padStart(2, "0")}`; el.className = "v warn"; }
}

// ─── Toast ───────────────────────────────────────────────────
let toastT = null;
function toast(msg, type = "info") {
  const el = $("toast");
  el.innerHTML = escapeHTML(msg);
  el.className = `toast toast-${type} show`;
  clearTimeout(toastT);
  toastT = setTimeout(() => el.classList.remove("show"), type === "hint" ? 6500 : 3600);
}

// ─── Activity log ────────────────────────────────────────────
function logEvent(msg, sev = "c") {
  const stream = $("eventStream");
  if (!stream) return;
  const ts = new Date().toLocaleTimeString("en-GB");
  const row = document.createElement("div");
  row.className = "eev";
  row.innerHTML = `<span class="ets">${ts}</span><span class="esv ${sev}"></span><span class="emsg">${escapeHTML(msg)}</span>`;
  stream.prepend(row);
  while (stream.children.length > 7) stream.lastChild.remove();
}

function setObj(key, st) {
  const el = document.querySelector(`.obj[data-obj="${key}"]`);
  if (!el) return;
  el.classList.remove("done", "now");
  if (st) el.classList.add(st);
}

// ─── Setup selectors ─────────────────────────────────────────
$("diffGrid").querySelectorAll(".diff").forEach((b) => {
  b.onclick = () => {
    $("diffGrid").querySelectorAll(".diff").forEach((x) => x.classList.remove("on"));
    b.classList.add("on");
    state.difficulty = b.dataset.diff;
    $("diffHint").textContent = DIFF_HINTS[b.dataset.diff];
    updateReady();
  };
});
$("catGrid").querySelectorAll(".cat").forEach((b) => {
  b.onclick = () => {
    $("catGrid").querySelectorAll(".cat").forEach((x) => x.classList.remove("on"));
    b.classList.add("on");
    state.category = b.dataset.cat;
    updateReady();
  };
});
$("demoToggle").onclick = () => {
  state.demo = !state.demo;
  $("demoToggle").classList.toggle("on", state.demo);
  updateReady();
};
$("apiKey").addEventListener("input", () => {
  if ($("apiKey").value.trim() && state.demo) { state.demo = false; $("demoToggle").classList.remove("on"); }
  if (!$("apiKey").value.trim() && !state.demo) { state.demo = true; $("demoToggle").classList.add("on"); }
  updateReady();
});
function updateReady() {
  const mode = Backend.user
    ? Backend.features.ai ? "Managed range" : "Managed · demo only"
    : state.demo ? "Demo mode" : "Live AI";
  $("readyLine").textContent = `Range armed · ${mode} · ${state.difficulty.toUpperCase()} · ${CATEGORY_LABELS[state.category].split(" / ")[0]}`;
}

// ─── Char counter ────────────────────────────────────────────
$("responseInput").addEventListener("input", () => {
  const len = $("responseInput").value.length;
  $("charCount").textContent = `${len.toLocaleString()} chars`;
  $("charCount").style.color = len < 100 ? "var(--crit)" : len < 300 ? "var(--warn)" : "var(--ok)";
  if (state.mode) {
    if (len >= 50) { setObj("draft", "done"); setObj("submit", "now"); }
    else { setObj("draft", "now"); setObj("submit", ""); }
  }
});

// ─── Mode grid ───────────────────────────────────────────────
function buildModeGrid(filter) {
  const grid = $("modeGrid");
  const modes = Object.values(RESPONSE_MODES).filter((m) => !filter || filter.includes(m.id));
  grid.innerHTML = modes.map((m) => `
    <button class="mode" data-mode="${m.id}" ${state.scenario ? "" : "disabled"}>
      <span class="mi"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">${MODE_ICON[m.id]}</svg></span>
      <span class="ml">${MODE_LABEL_SHORT[m.id]}</span>
    </button>`).join("");
  grid.querySelectorAll(".mode").forEach((b) => { b.onclick = () => selectMode(b.dataset.mode); });
}
function selectMode(id) {
  state.mode = id;
  const m = RESPONSE_MODES[id];
  $("modeGrid").querySelectorAll(".mode").forEach((b) => b.classList.toggle("on", b.dataset.mode === id));
  $("guideSection").classList.remove("hidden");
  $("guideTitle").textContent = `${m.label} — Writing Guide`;
  $("guideBody").innerHTML = m.guide.map((g) => `<div class="gcard"><span class="gtag">${g.heading}</span><p>${g.hint}</p></div>`).join("");
  $("guideBody").style.display = "";
  $("guideCollapseBtn").textContent = "▼ HIDE";
  $("responseTitle").innerHTML = `${m.label} <span class="tag">${MODE_LABEL_SHORT[id].toUpperCase()} · ARMED</span>`;
  $("uplinkFramework").textContent = m.evaluationFocus.split(" ").slice(0, 2).join(" ").toUpperCase();
  const ta = $("responseInput");
  ta.disabled = false;
  const ph = {
    ir: "Draft your Incident Response Plan…\n\nContainment → Eradication → Recovery → Communication. Cite the IOCs you confirmed on the board. ◆ Findings pulls them in; ⌘ Template scaffolds.",
    threat_hunt: "Draft your Threat Hunt…\n\nHypothesis, data sources, query logic, pivot points, scope.",
    forensic: "Draft your Forensic Investigation…\n\nEvidence preservation (order of volatility), artifacts, timeline, analysis.",
    executive: "Draft your Executive Briefing…\n\nNo jargon. Impact, RAG status, actions taken, decisions needed.",
    ctf: "Hunt the flags…\n\nExtract every IOC, reconstruct the kill chain, map MITRE ATT&CK IDs.",
  };
  ta.placeholder = ph[id] || "Draft your response…";
  ta.dispatchEvent(new Event("input"));
  $("submitBtn").disabled = false;
  $("submitMeta").className = "tm-meta ready";
  $("submitMetaText").textContent = `${m.label} armed`;
  setObj("mode", "done"); setObj("draft", "now");
  logEvent(`Engagement mode set → ${m.label}`, "c");
  // capstone: seed the editor with the analyst's evidence-backed findings so
  // they write the action/communication layer on top of what they proved.
  if (state.capstone && !ta.value.trim()) {
    ta.value = buildCapstoneFindings() + "\n\n";
    ta.dispatchEvent(new Event("input"));
  }
}

$("guideToggle").onclick = () => {
  const body = $("guideBody");
  const hidden = body.style.display === "none";
  body.style.display = hidden ? "" : "none";
  $("guideCollapseBtn").textContent = hidden ? "▼ HIDE" : "▶ SHOW";
};
$("templateBtn").onclick = () => {
  if (!state.mode) { toast("Select an engagement mode first.", "error"); return; }
  const t = TEMPLATES[state.mode] || "";
  const ta = $("responseInput");
  if (ta.value.trim() && !confirm("Replace current notes with the template?")) return;
  ta.value = t; ta.dispatchEvent(new Event("input")); ta.focus();
};
$("findingsBtn").onclick = () => {
  const summary = Investigation.findingsSummary();
  if (!summary) { toast("Log findings on the board first.", "error"); return; }
  const ta = $("responseInput");
  if (ta.value.includes("INVESTIGATION FINDINGS")) { toast("Findings already inserted.", "info"); return; }
  ta.value = (summary + "\n\n" + ta.value).trim() + "\n"; ta.dispatchEvent(new Event("input")); ta.focus();
  toast("Confirmed findings inserted.", "success");
};
$("backToBoardBtn").onclick = () => { if (state.capstone) showFindingsDebrief(); else goTo(2); };

// ─── Gauges ──────────────────────────────────────────────────
const CIRC = 2 * Math.PI * 72;
function setInvSeverity(c) {
  const s = c.severity;
  $("invSevRing").style.stroke = s.color;
  $("invSevRing").style.strokeDasharray = `${CIRC}`;
  $("invSevRing").style.strokeDashoffset = `${CIRC}`;
  $("invSevBig").style.color = s.color; $("invSevSub").style.color = s.color; $("invSevSub").textContent = s.label;
  requestAnimationFrame(() => { $("invSevRing").style.strokeDashoffset = `${CIRC * (1 - s.frac)}`; });
  let cur = 0; const target = parseFloat(s.score);
  const iv = setInterval(() => { cur = Math.min(cur + target / 26, target); $("invSevBig").textContent = cur.toFixed(1); if (cur >= target) { $("invSevBig").textContent = s.score; clearInterval(iv); } }, 32);
}
function animateScore(score) {
  const color = score >= 8 ? "var(--ok)" : score >= 5 ? "var(--warn)" : "var(--crit)";
  const off = CIRC * (1 - score / 10);
  $("scoreRing").style.stroke = color;
  $("scoreRing").style.strokeDasharray = `${CIRC}`;
  $("scoreRing").style.strokeDashoffset = `${CIRC}`;
  $("scoreBig").style.color = color;
  requestAnimationFrame(() => { $("scoreRing").style.strokeDashoffset = `${off}`; });
  let cur = 0; const step = score / 34;
  const iv = setInterval(() => { cur = Math.min(cur + step, score); $("scoreBig").textContent = cur.toFixed(1); if (cur >= score) { $("scoreBig").textContent = score; clearInterval(iv); } }, 40);
  const V = score >= 9 ? ["Outstanding", "Operational standard met. You'd lead the post-incident review."]
    : score >= 7 ? ["Solid Response", "Minor gaps to close, but fundamentally sound."]
    : score >= 5 ? ["Adequate", "Significant room to improve — vague where it counts."]
    : score >= 3 ? ["Concerning", "Would likely fail under real-world pressure."]
    : ["Critical Failure", "Actions here would cause active harm. Reset and rethink."];
  $("verdictText").textContent = V[0]; $("verdictText").style.color = color;
  $("verdictSub").textContent = V[1];
}

// ─── XP / Ranks ──────────────────────────────────────────────
function renderRanks(animateProg) {
  const r = rankFor(state.xp);
  $("hudRankBadge").textContent = r.cur.badge;
  $("hudRankTier").textContent = r.cur.tier;
  $("hudRankXp").textContent = `${state.xp.toLocaleString()} XP`;
  $("dossierBadge").textContent = r.cur.badge;
  $("dossierTier").textContent = r.cur.tier;
  $("dossierXp").textContent = `${state.xp.toLocaleString()} XP`;
  $("xpNextLabel").textContent = r.toNext;
  $("xpBarFill").style.width = `${r.prog}%`;
  if (animateProg) {
    $("xpRankNow").textContent = r.cur.tier;
    $("xpRankLabel").textContent = r.toNext;
    requestAnimationFrame(() => { $("xpRankProg").style.width = `${r.prog}%`; });
  }
}
function showXPGain(gained) {
  $("xpEarnedVal").textContent = `+${gained}`;
  $("xpEarnedVal").classList.remove("xp-gain-pop"); void $("xpEarnedVal").offsetWidth; $("xpEarnedVal").classList.add("xp-gain-pop");
  renderRanks(true);
}
function awardXP(score, diff, invXP) {
  const bonus = { tier1: 10, tier2: 25, tier3: 45, apt: 70 }[diff] || 0;
  const gained = Math.round(score * 30 + bonus) + (invXP || 0);
  state.xp += gained;
  try { localStorage.setItem(Auth.key("soc_trainer_v4_xp"), String(state.xp)); } catch (_) {}
  showXPGain(gained);
  return gained;
}

// ─── Capability profile (replaces the per-mode skill radar) ──
const DISC_AXES = [
  { id: "initial_access", label: "INIT" }, { id: "execution", label: "EXEC" }, { id: "scope", label: "SCOPE" },
  { id: "persistence", label: "PERSIST" }, { id: "exfil", label: "EXFIL" }, { id: "impact", label: "IMPACT" }, { id: "triage", label: "TRIAGE" },
];
function renderRadar() {
  const el = $("skillRadar"); if (!el) return;
  const profile = buildProfile(state.history);
  const data = DISC_AXES.map((a) => ({ ...a, avg: profile.disciplines[a.id] ?? null }));
  const played = data.filter((d) => d.avg != null);
  const W = 240, H = 188, cx = W / 2, cy = 94, R = 64, N = DISC_AXES.length;
  const ang = (i) => (-90 + i * (360 / N)) * Math.PI / 180;
  const pt = (i, r) => [cx + Math.cos(ang(i)) * r, cy + Math.sin(ang(i)) * r];
  let grid = "";
  for (let lvl = 1; lvl <= 4; lvl++) { const r = (R * lvl) / 4; grid += `<polygon class="radar-grid" points="${DISC_AXES.map((_, i) => pt(i, r).join(",")).join(" ")}"/>`; }
  let axes = "", labels = "";
  data.forEach((d, i) => {
    const [ex, ey] = pt(i, R);
    axes += `<line class="radar-axis" x1="${cx}" y1="${cy}" x2="${ex.toFixed(1)}" y2="${ey.toFixed(1)}"/>`;
    const [lx, ly] = pt(i, R + 14);
    let anchor = "middle"; if (lx < cx - 6) anchor = "end"; else if (lx > cx + 6) anchor = "start";
    labels += `<text class="radar-label${d.avg == null ? " dim" : ""}" x="${lx.toFixed(1)}" y="${(ly + 3).toFixed(1)}" text-anchor="${anchor}">${d.label}</text>`;
  });
  let body;
  if (!played.length) body = `${grid}${axes}${labels}<text class="radar-empty" x="${cx}" y="${cy + 3}" text-anchor="middle">No data yet</text>`;
  else {
    const valPoly = data.map((d, i) => pt(i, R * ((d.avg || 0) / 10)).join(",")).join(" ");
    let dots = ""; data.forEach((d, i) => { if (d.avg != null) { const [dx, dy] = pt(i, R * (d.avg / 10)); dots += `<circle class="radar-dot" cx="${dx.toFixed(1)}" cy="${dy.toFixed(1)}" r="2.6"/>`; } });
    body = `${grid}${axes}<polygon class="radar-poly" points="${valPoly}"/>${dots}${labels}`;
  }

  // tradecraft (methodology) competencies
  const tc = TRADECRAFT_AXES.map((a) => ({ ...a, v: profile.tradecraft[a.key] ?? null }));
  const tcHTML = `<div class="cap-tc">
    <div class="cap-tc-hd">Tradecraft · how you work</div>
    ${tc.map((t) => `<div class="cap-tcrow"><span class="cap-tcl">${t.label}</span><div class="cap-tct"><i style="width:${t.v != null ? Math.round(t.v * 10) : 0}%"></i></div><span class="cap-tcv mono">${t.v != null ? t.v.toFixed(1) : "—"}</span></div>`).join("")}
  </div>`;

  const lvl = capabilityLevel(profile.overall);
  let legend;
  if (profile.cases) {
    const s = strongestDiscipline(profile.disciplines), w = weakestDiscipline(profile.disciplines);
    legend = `<div class="cap-legend">
      <div class="cap-level"><span class="cap-lvl-tier">${lvl.tier}</span><span class="cap-lvl-score mono">${profile.overall != null ? profile.overall.toFixed(1) : "—"}<small>/10</small></span><span class="cap-lvl-cases">${profile.cases} case${profile.cases > 1 ? "s" : ""}</span></div>
      ${(s || w) ? `<div class="cap-foci">${s ? `<div class="rl-strong"><span class="rl-k">Strongest</span><span class="rl-v">${DISCIPLINES[s[0]] || s[0]} · ${s[1].toFixed(1)}</span></div>` : ""}${w && (!s || w[0] !== s[0]) ? `<div class="rl-weak"><span class="rl-k">Focus next</span><span class="rl-v">${DISCIPLINES[w[0]] || w[0]} · ${w[1].toFixed(1)}</span></div>` : ""}</div>` : ""}
    </div>`;
  } else {
    legend = `<div class="cap-legend"><span class="rl-k" style="margin:0 auto">Work cases to build your capability profile</span></div>`;
  }
  el.innerHTML = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Capability profile by discipline">${body}</svg>${tcHTML}${legend}`;
}

// ─── Stats & history ─────────────────────────────────────────
function updateStats() {
  const h = state.history;
  $("statSessions").textContent = h.length;
  if (!h.length) { $("statAvg").textContent = "—"; $("statBest").textContent = "—"; $("statStreak").textContent = "0"; return; }
  const sc = h.map((x) => x.score);
  $("statAvg").textContent = (sc.reduce((a, b) => a + b, 0) / sc.length).toFixed(1);
  $("statBest").textContent = Math.max(...sc);
  let streak = 0; for (const e of h) { if (e.score >= 7) streak++; else break; }
  $("statStreak").textContent = streak;
}
function addHistory(entry) {
  state.history.unshift(entry);
  updateStats(); renderHistory(); renderRadar();
  // managed accounts persist on the server, not in this browser
  if (!Backend.user) {
    try { localStorage.setItem(Auth.key("soc_trainer_v3_history"), JSON.stringify(state.history)); } catch (_) {}
  }
}
function renderHistory() {
  const list = $("historyList");
  if (!state.history.length) { list.innerHTML = `<div class="history-empty">No operations logged yet.</div>`; return; }
  list.innerHTML = state.history.map((e, i) => {
    const cls = e.score >= 8 ? "sc-high" : e.score >= 5 ? "sc-mid" : "sc-low";
    const m = RESPONSE_MODES[e.modeId];
    return `<div class="hitem" data-idx="${i}">
      <div class="htop"><span class="hcat">${escapeHTML(e.categoryLabel || "")}</span><span class="htag">${escapeHTML((e.difficultyLabel || "").split("—")[0].trim())}</span></div>
      <div class="hbot"><span class="htime">${escapeHTML(e.timestamp || "")} · ${m ? escapeHTML(m.label) : ""}</span><span class="hscore ${cls}">${e.score}/10</span></div>
    </div>`;
  }).join("");
  list.querySelectorAll(".hitem").forEach((el) => { el.onclick = () => loadHistoryEntry(state.history[+el.dataset.idx]); });
}
function loadHistoryEntry(e) {
  state.scenario = e.scenario; state.mode = e.modeId;
  state.difficulty = e.difficulty || state.difficulty; state.category = e.category || state.category;
  $("scenarioOutput").innerHTML = renderMarkdown(e.scenario);
  $("recapBody").innerHTML = renderMarkdown(e.scenario);
  $("evaluationOutput").innerHTML = renderMarkdown(e.evaluation);
  setEvalMeta(e); animateScore(e.score);
  const isAssessment = e.assessment || e.modeId === "assessment";
  const ect2 = $("evalCenterTitle"); if (ect2) ect2.textContent = isAssessment ? "Findings Debrief" : "Commander Evaluation";
  setRespondStepVisible(!isAssessment);
  state.capstone = false;
  $("capstoneBtn").style.display = "none"; $("backToDebriefBtn").style.display = "none";
  if (isAssessment) {
    const [ans, tot] = (e.findingsStat || "0/0").split("/").map((n) => parseInt(n, 10) || 0);
    renderBreakdown($("scoreBreakdown"), assessmentBreakdown({
      assessmentScore: e.accuracy ?? e.score, answered: e.answered ?? ans, total: e.total ?? tot,
      evidencePrecision: e.evidencePrecision ?? 1, responseTime: e.responseTime || 0, difficulty: e.difficulty || "tier2",
    }));
    $("evalFrameworkRt").textContent = "DETERMINISTIC";
  } else {
    if (CASES[state.category]) loadBoard(CASES[state.category]);
    if (e.accuracy != null) {
      const [fc, ft] = (e.findingsStat || "0/0").split("/").map((n) => parseInt(n, 10) || 0);
      renderBreakdown($("scoreBreakdown"), computeScore({
        aiScore: e.accuracy, responseTime: e.responseTime || 0,
        difficulty: e.difficulty || "tier2", findingsConfirmed: fc, findingsTotal: ft,
        falsePins: e.falsePins || 0,
      }));
    } else renderBreakdown($("scoreBreakdown"), null);
    $("evalFrameworkRt").textContent = (RESPONSE_MODES[e.modeId]?.evaluationFocus || "").split(" ").slice(0, 2).join(" ").toUpperCase();
  }
  navBtns[2].disabled = false; navBtns[3].disabled = false; navBtns[4].disabled = false;
  goTo(4);
  toast("Loaded past operation.", "info");
}
function setEvalMeta(e) {
  const m = RESPONSE_MODES[e.modeId];
  $("evalMode").textContent = m ? m.label : "—";
  $("evalCategory").textContent = e.categoryLabel || "—";
  $("evalFindings").textContent = e.findingsStat || "—";
  const mm = Math.floor((e.responseTime || 0) / 60), ss = ((e.responseTime || 0) % 60).toString().padStart(2, "0");
  $("evalTime").textContent = e.responseTime ? `${mm}m ${ss}s` : "—";
}

$("recapToggle").onclick = () => {
  const hidden = $("recapBody").classList.toggle("hidden");
  $("recapIcon").textContent = hidden ? "▶" : "▼";
};
$("clearBtn").onclick = async () => {
  if (!confirm("Clear all operation history?")) return;
  if (Backend.user) {
    try { await Backend.clearHistory(); } catch (e) { return toast(e.message, "error"); }
  } else {
    localStorage.removeItem(Auth.key("soc_trainer_v3_history"));
  }
  state.history = [];
  updateStats(); renderHistory(); renderRadar(); toast("History cleared.", "info");
};

// ─── Investigation board wiring ──────────────────────────────
Investigation.onLog = (msg, sev) => logEvent(msg, sev);
Investigation.onFinding = (f) => { toast(`Finding logged · +${f.xp} XP — ${f.category}`, "success"); };
Investigation.onComplete = () => { toast("Enough findings confirmed — you can proceed to Respond.", "success"); };
Investigation.onFalsePin = (ev, isTrap) => {
  toast(isTrap
    ? "Red herring — −10 XP. Read the inspector for why this is benign."
    : "That evidence doesn't answer any objective — precision hit.", "error");
};

// ─── Case notes — analyst's working notebook ─────────────────
(() => {
  const ta = $("invNotes");
  if (ta) {
    let noteT = null;
    ta.oninput = () => {
      Notes.set(ta.value);
      clearTimeout(noteT);
      noteT = setTimeout(() => { if (ta.value.trim()) Activity.log("note", { len: ta.value.length }); }, 1200);
    };
  }
  const ref = $("nbRefBtn");
  if (ref) ref.onclick = () => {
    const id = Investigation.selected;
    const e = id && Investigation.case ? Investigation.case.entities.find((x) => x.id === id) : null;
    if (!e || !ta) { toast("Select an entity on the board first, then ✎ ref.", "info"); return; }
    ta.value = Notes.ref(`${e.label} (${e.type})`);
    ta.focus(); ta.dispatchEvent(new Event("input"));
  };
})();

function loadBoard(caseObj, isDynamic = false) {
  Activity.start(caseObj, () => state.timerSeconds);   // begin the analyst activity log
  Notes.start(caseObj.id);                             // fresh case notebook
  if ($("invNotes")) $("invNotes").value = "";
  Investigation.load(caseObj);
  $("invCodename").textContent = `OP · ${caseObj.codename}`;
  $("invCaseTitle").textContent = caseObj.title;
  $("invCaseOrg").textContent = `${caseObj.org} · ${CATEGORY_LABELS[caseObj.id] ? CATEGORY_LABELS[caseObj.id].split(" / ")[0] : caseObj.id}`;
  setInvSeverity(caseObj);
  $("invStats").innerHTML = caseObj.stats.map((s) => `<div class="srow"><span class="k"><span class="i" style="background:${s.i}"></span>${escapeHTML(s.k)}</span><span class="v">${escapeHTML(s.v)}</span></div>`).join("");
  setupAssessmentMode(caseObj, isDynamic);
}

// ─── Question-driven mode (cases that ship an assessment) ────
function setupAssessmentMode(caseObj, isDynamic = false) {
  // A dynamically AI-generated board has no matching answer key, so it must
  // never drive the question-driven docket (it would grade against the wrong
  // baked key). It uses self-contained finding-mode instead. Until §1
  // (ground-truth generation) ships, keyed assessment = baked cases + drills.
  const has = isDynamic ? false : Docket.start(caseObj, caseObj.id);
  $("findingMode").style.display = has ? "none" : "";
  $("questionMode").style.display = has ? "" : "none";
  $("qmToggle").style.display = has ? "" : "none";
  $("invPivotHint").style.display = has ? "none" : "";
  // Question-driven cases have no report step — collapse the rail to
  // Setup → Investigate → Debrief so the Respond tab isn't a dead stop.
  setRespondStepVisible(!has);
  if (!has) return;
  const kind = Docket.assessment.kind;
  const triage = kind === "triage";
  const submitLabel = triage ? "Close Ticket" : kind === "enrichment" ? "Submit Findings" : "Submit Assessment";
  Docket.onToast = toast;
  Docket.onChange = (p) => {
    $("qmQBadge").textContent = `${p.answered}/${p.total}`;
    const btn = $("invProceedBtn");
    btn.disabled = p.answered === 0;
    btn.querySelector(".ipb-main").lastChild.textContent = submitLabel;
    btn.querySelector(".ipb-sub").textContent = p.answered < p.total
      ? `${p.answered}/${p.total} answered${triage ? "" : ` · ${p.promoted} promoted`}`
      : triage ? "Lock the verdict & grade" : `All ${p.total} answered — lock & grade`;
  };
  $("qmBoardBtn").onclick = () => Docket.setView("board");
  $("qmQBtn").onclick = () => Docket.setView("questions");
  Docket.onChange(Docket.progress());
}

$("invProceedBtn").onclick = () => { if (Docket.active) submitAssessment(); else proceedToRespond(); };

function proceedToRespond() {
  state.capstone = false;
  $("backToBoardBtn").textContent = "◀ Board";
  $("scenarioOutput").innerHTML = renderMarkdown(state.scenario);
  $("recapBody").innerHTML = renderMarkdown(state.scenario);
  const st = Investigation.stats();
  $("s2Cat").textContent = CATEGORY_LABELS[state.category].split(" / ")[0];
  $("s2Diff").textContent = state.difficulty.toUpperCase();
  $("s2Findings").textContent = `${st.confirmed}/${st.total} confirmed`;
  state.mode = null;
  buildModeGrid();
  $("guideSection").classList.add("hidden");
  const ta = $("responseInput"); ta.disabled = true; ta.value = ""; ta.dispatchEvent(new Event("input"));
  $("submitBtn").disabled = true;
  $("submitMeta").className = "tm-meta"; $("submitMetaText").textContent = "No mode selected";
  $("responseTitle").innerHTML = `Response`;
  $("uplinkFramework").textContent = "AWAITING MODE";
  setObj("triage", "done"); setObj("killchain", "done"); setObj("mode", "now"); setObj("draft", ""); setObj("submit", "");
  navBtns[3].disabled = false; navBtns[4].disabled = true;
  logEvent(`Moved to Respond — ${st.confirmed}/${st.total} findings confirmed`, "g");
  goTo(3);
  toast("Pick an engagement mode and write your response.", "info");
}

// ─── Question-driven submit → deterministic grade ───────────
const OUTCOME = {
  solid:                ["✅", "Solid — right call, backed by evidence"],
  insufficient_correct: ["✅", "Correct — evidence was genuinely insufficient"],
  partial:              ["🟡", "Partially correct"],
  guessed:              ["⚠️", "Right answer, but you didn't prove it"],
  misread:              ["🟠", "Found the evidence, misread it"],
  decoy_proof:          ["🔴", "Cited a decoy / red herring as proof"],
  missed:               ["⬜", "Unanswered or missed"],
};
function claimToText(q, claim) {
  if (claim == null || claim === "" || (Array.isArray(claim) && !claim.length)) return "_(no answer)_";
  if (q.type === "enum") { const o = (ENUM_TAXONOMIES[q.taxonomy]?.options || []).find((x) => x.id === claim); return o ? o.label : String(claim); }
  if (q.type === "ynx") return ({ yes: "Yes", no: "No", insufficient: "Insufficient evidence" }[claim] || String(claim));
  if (q.type === "entity") { const e = Docket.case.entities.find((x) => x.id === claim); return e ? e.label : String(claim); }
  if (q.type === "multi-entity") return claim.map((id) => Docket.case.entities.find((e) => e.id === id)?.label || id).join(", ");
  if (q.type === "ioc") return (Array.isArray(claim) ? claim : [claim]).join(", ");
  if (q.type === "chain") return claim.map((id) => Docket.promoted.get(id)?.time || id).join(" → ");
  return String(claim);
}
const rowText = (id) => { const r = Docket.case.evidence.find((e) => e.id === id); return r ? `\`${r.time}\` ${r.source} · ${r.event}` : id; };

function assessmentResultsMarkdown(graded, misread) {
  const qById = Object.fromEntries(Docket.assessment.questions.map((q) => [q.id, q]));
  const lines = [`## Score: ${graded.overall}/10`, `Deterministic grade across ${graded.total} investigative questions — no AI judged your score.\n`];
  for (const r of graded.results) {
    const q = qById[r.id];
    const a = Docket.answers.get(r.id);
    const [ic, label] = OUTCOME[r.outcome] || ["•", r.outcome];
    lines.push(`### ${ic} ${r.id} · ${q.prompt}`);
    lines.push(`**${label}** — ${Math.round(r.points * 100)}%`);
    if (r.outcome !== "insufficient_correct") {
      lines.push(`- Your claim: ${claimToText(q, a.claim)}`);
      if (!r.claimRight) lines.push(`- Correct: ${claimToText(q, r.keyClaim)}`);
    }
    if (r.missedRows.length) lines.push(`- Evidence you missed: ${r.missedRows.map(rowText).join("; ")}`);
    if (r.decoyRows.length) lines.push(`- ⚠ Decoys you cited as proof: ${r.decoyRows.map(rowText).join("; ")}`);
    lines.push("");
  }
  if (misread.length) {
    lines.push(`## 🟠 Found it, misread it`);
    lines.push(`You promoted these rows but tagged the wrong ATT&CK tactic — the evidence was in hand, the interpretation slipped:`);
    for (const m of misread) {
      const tl = (id) => ATTACK_TACTICS.find((t) => t.id === id)?.label || id;
      lines.push(`- ${rowText(m.rowId)} — you tagged **${tl(m.assigned)}**, it's **${tl(m.correct)}**`);
    }
    lines.push("");
  }
  // discipline rollup
  const disc = Object.entries(graded.disciplines).map(([d, v]) => `${DISCIPLINES[d] || d}: ${v.toFixed(1)}`).join(" · ");
  if (disc) lines.push(`## 📡 By discipline\n${disc}`);
  return lines.join("\n");
}

// ─── Minimal, visual debrief (replaces the markdown wall) ────
const OUTCOME_META = {
  solid:                { cls: "ok",   ic: "✓", label: "Solid" },
  insufficient_correct: { cls: "ok",   ic: "✓", label: "Correct" },
  partial:              { cls: "warn", ic: "◐", label: "Partial" },
  guessed:              { cls: "warn", ic: "!", label: "Unproven" },
  misread:              { cls: "mis",  ic: "≈", label: "Misread" },
  decoy_proof:          { cls: "bad",  ic: "✕", label: "Decoy" },
  missed:               { cls: "none", ic: "·", label: "Missed" },
};
const rowChip = (id) => {
  const r = Docket.case.evidence.find((e) => e.id === id);
  return r ? `<span class="db-row"><span class="mono">${escapeHTML(r.time)}</span> ${escapeHTML(r.source)} · ${escapeHTML(r.event)}</span>` : escapeHTML(id);
};

function renderAssessmentDebrief(graded, misread, method) {
  const qById = Object.fromEntries(Docket.assessment.questions.map((q) => [q.id, q]));

  // outcome tally as colour pills (in a fixed severity order)
  const order = ["solid", "insufficient_correct", "partial", "guessed", "misread", "decoy_proof", "missed"];
  const counts = {};
  for (const r of graded.results) counts[r.outcome] = (counts[r.outcome] || 0) + 1;
  const tally = order.filter((o) => counts[o]).map((o) => {
    const m = OUTCOME_META[o];
    return `<span class="tally-pill ${m.cls}"><i>${counts[o]}</i>${m.label}</span>`;
  }).join("");

  const qs = graded.results.map((r) => {
    const q = qById[r.id], a = Docket.answers.get(r.id), m = OUTCOME_META[r.outcome] || OUTCOME_META.missed;
    const pct = Math.round(r.points * 100);
    const wrong = !r.claimRight && r.outcome !== "insufficient_correct";
    const detail = [];
    if (r.outcome !== "insufficient_correct") {
      detail.push(`<div class="dbq-line"><span class="dbq-k">you</span><span class="dbq-v">${escapeHTML(claimToText(q, a.claim))}</span></div>`);
      if (wrong) detail.push(`<div class="dbq-line ok"><span class="dbq-k">correct</span><span class="dbq-v">${escapeHTML(claimToText(q, r.keyClaim))}</span></div>`);
    }
    if (r.missedRows.length) detail.push(`<div class="dbq-line warn"><span class="dbq-k">missed</span><span class="dbq-v">${r.missedRows.length} supporting row${r.missedRows.length > 1 ? "s" : ""} not cited</span></div>`);
    if (r.decoyRows.length) detail.push(`<div class="dbq-line bad"><span class="dbq-k">decoy</span><span class="dbq-v">${r.decoyRows.map(rowChip).join(" ")}</span></div>`);
    return `<div class="dbq ${m.cls}">
      <span class="dbq-dot">${m.ic}</span>
      <div class="dbq-body">
        <div class="dbq-top"><span class="dbq-id">${r.id}</span><span class="dbq-prompt">${escapeHTML(q.prompt)}</span><span class="dbq-pct">${pct}<small>%</small></span></div>
        <div class="dbq-bar"><i style="width:${pct}%"></i></div>
        ${detail.length ? `<div class="dbq-detail">${detail.join("")}</div>` : ""}
      </div></div>`;
  }).join("");

  const disc = Object.entries(graded.disciplines).map(([d, v]) => {
    const pct = Math.round(v * 10);
    return `<div class="dbar"><span class="dbar-l">${escapeHTML(DISCIPLINES[d] || d)}</span><div class="dbar-t"><i style="width:${pct}%"></i></div><span class="dbar-v mono">${v.toFixed(1)}</span></div>`;
  }).join("");

  const misreadHTML = misread.length ? `<div class="db-sect">
    <div class="seg-label mis">⟳ Found it, misread it</div>
    ${misread.map((mm) => { const tl = (id) => ATTACK_TACTICS.find((t) => t.id === id)?.label || id;
      return `<div class="db-misread">${rowChip(mm.rowId)} <span class="dbm-x">tagged <b>${escapeHTML(tl(mm.assigned))}</b> · actually <b>${escapeHTML(tl(mm.correct))}</b></span></div>`; }).join("")}
  </div>` : "";

  const methodHTML = method && method.parts.length ? `<div class="db-sect">
    <div class="seg-label">⚙ Methodology — how you worked the case<span class="db-methscore">${method.overall.toFixed(1)}<small>/10</small></span></div>
    <div class="dbars">${method.parts.map((p) => `<div class="dbar"><span class="dbar-l" title="${escapeHTML(p.detail)}">${escapeHTML(p.label)}</span><div class="dbar-t"><i style="width:${p.score}%"></i></div><span class="dbar-v mono">${(p.score / 10).toFixed(1)}</span></div>`).join("")}</div>
    <div class="db-foot">Read from your investigation itself — what you queried, the rows you promoted vs. noise you skipped, the indicators you enriched, and how fast you reached the decisive logs. Deterministic, no AI.</div>
  </div>` : "";

  return `<div class="dbrief">
    <div class="dbrief-tally">${tally}</div>
    <div class="dbrief-qs">${qs}</div>
    ${misreadHTML}
    <div class="db-sect"><div class="seg-label">Findings by discipline</div><div class="dbars">${disc}</div></div>
    ${methodHTML}
    <div class="db-foot">Deterministic grade — no AI judged this score. Each claim was checked against a fixed key and the evidence you cited.</div>
  </div>`;
}

async function submitAssessment() {
  const p = Docket.progress();
  if (!p.answered) return toast("Answer at least one question first.", "error");
  if (p.answered < p.total && !confirm(`Only ${p.answered}/${p.total} questions answered. Lock everything and grade now?`)) return;

  stopTimer();
  const responseTime = state.timerSeconds;
  const answers = Docket.lock();
  const graded = gradeAssessment(Docket.assessment.questions, answers);
  const misread = tacticDiagnostic(Docket.promotedTactics(), Docket.trueTactics());
  const method = scoreMethodology(Activity.events, Docket.assessment, Docket.case);

  const breakdown = assessmentBreakdown({
    assessmentScore: graded.overall, answered: graded.answered, total: graded.total,
    evidencePrecision: graded.evidencePrecision, responseTime, difficulty: state.difficulty,
  });
  const score = breakdown.final;
  const evalMarkdown = assessmentResultsMarkdown(graded, misread);

  navBtns[4].disabled = false; goTo(4);
  $("evalFrameworkRt").textContent = "DETERMINISTIC";
  const ct = $("evalCenterTitle"); if (ct) ct.textContent = "Findings Debrief";
  $("reviseBtn").lastChild.textContent = "Revise Answers";
  animateScore(score);
  renderBreakdown($("scoreBreakdown"), breakdown);
  $("evaluationOutput").innerHTML = renderAssessmentDebrief(graded, misread, method);
  // stash so the optional capstone can toggle back to this exact view
  state.debrief = { graded, misread, score, method };
  state.capstone = false;
  renderDebriefActions("debrief");

  const entry = {
    score, accuracy: graded.overall, grade: breakdown.grade, assessment: true,
    responseTime, scenario: state.scenario, evaluation: evalMarkdown, userPlan: "",
    modeId: null, categoryLabel: CATEGORY_LABELS[state.category],
    difficultyLabel: DIFFICULTY_LABELS[state.difficulty], category: state.category,
    difficulty: state.difficulty, timestamp: new Date().toLocaleTimeString(),
    findingsStat: `${graded.answered}/${graded.total} Q`,
    evidencePrecision: graded.evidencePrecision, answered: graded.answered, total: graded.total,
    disciplines: graded.disciplines, methodology: method.overall, methodologyParts: method.parts,
  };

  let gained = 0;
  if (Backend.user) {
    try { const r = await Backend.saveAttempt({ ...entry, modeId: "assessment", invXP: 0 }); gained = r.gained; state.xp = r.xp; showXPGain(gained); }
    catch (err) { toast(`Could not sync to server — ${err.message}`, "error"); gained = awardXP(score, state.difficulty, 0); }
  } else {
    gained = awardXP(score, state.difficulty, 0);
  }
  addHistory(entry); setEvalMeta({ ...entry, modeId: null });
  $("evalFindings").textContent = `${graded.answered}/${graded.total} answered`;
  const v = score >= 8 ? "Strong reconstruction." : score >= 5 ? "Gaps in the case." : "The reconstruction doesn't hold up.";
  toast(`Grade ${breakdown.grade} · ${score}/10 · +${gained} XP — ${v}`, score >= 7 ? "success" : "error");
}

// ─── Optional capstone report (after the deterministic Debrief) ──
// The docket grades the *reconstruction* deterministically. The capstone
// is where the analyst writes the *action + communication* layer a real
// SOC sends — IR plan / exec brief — graded by AI as ADVISORY feedback
// only. It never touches the deterministic score or XP (keeps the score
// drift-free, per the spec).
function showStageOnly(n) {
  Object.values(stages).forEach((s) => s.classList.remove("on"));
  stages[n].classList.add("on");
}
function renderDebriefActions(view) {
  const cap = $("capstoneBtn"), back = $("backToDebriefBtn"), rev = $("reviseBtn");
  const inReview = view === "capstoneReview";
  // no report capstone for Tier-1/2 drills — the verdict IS the deliverable
  const drill = Docket.assessment && !!Docket.assessment.kind;
  cap.style.display = !inReview && Docket.active && !drill ? "" : "none";
  rev.style.display = inReview ? "none" : "";
  back.style.display = inReview ? "" : "none";
}
// Build a findings block from the analyst's own evidence-backed answers.
function buildCapstoneFindings() {
  const lines = ["## CONFIRMED FINDINGS (your evidence-backed reconstruction)", ""];
  for (const q of Docket.assessment.questions) {
    const a = Docket.answers.get(q.id);
    if (!a || !Docket.isAnswered(a)) continue;
    lines.push(`- **${q.sub || q.prompt}** — ${claimToText(q, a.claim)}`);
  }
  if (!Notes.isEmpty()) lines.push("", "## YOUR CASE NOTES", Notes.text.trim());
  lines.push("", "---", "## RESPONSE", "_Write the action you'd take and the update you'd send — containment, eradication, recovery, and the stakeholder brief — grounded in the findings above._", "");
  return lines.join("\n");
}
function enterCapstone() {
  if (!Docket.active || !state.debrief) return;
  state.capstone = true; state.mode = null;
  $("s2Cat").textContent = CATEGORY_LABELS[state.category].split(" / ")[0];
  $("s2Diff").textContent = state.difficulty.toUpperCase();
  $("s2Findings").textContent = `${state.debrief.graded.answered}/${state.debrief.graded.total} answered`;
  $("s2Framework").textContent = "NIST 800-61";
  $("scenarioOutput").innerHTML = renderMarkdown(state.scenario);
  buildModeGrid(["ir", "executive"]);          // report modes only
  $("guideSection").classList.add("hidden");
  const ta = $("responseInput"); ta.disabled = true; ta.value = ""; ta.dispatchEvent(new Event("input"));
  $("submitBtn").disabled = true;
  $("submitMeta").className = "tm-meta"; $("submitMetaText").textContent = "Pick IR Plan or Exec Brief";
  $("responseTitle").innerHTML = `Capstone Report <span class="tag">OPTIONAL · ADVISORY</span>`;
  $("uplinkFramework").textContent = "CAPSTONE";
  $("backToBoardBtn").textContent = "◀ Debrief";
  setObj("triage", "done"); setObj("killchain", "done"); setObj("mode", "now"); setObj("draft", ""); setObj("submit", "");
  showStageOnly(3);
  toast("Optional capstone — write the report a real analyst would send. AI coaches it; your graded score stands.", "info");
}
function showFindingsDebrief() {
  if (!state.debrief) return;
  state.capstone = false;
  const ct = $("evalCenterTitle"); if (ct) ct.textContent = "Findings Debrief";
  $("evalFrameworkRt").textContent = "DETERMINISTIC";
  $("evaluationOutput").innerHTML = renderAssessmentDebrief(state.debrief.graded, state.debrief.misread, state.debrief.method);
  renderDebriefActions("debrief");
  showStageOnly(4);
}
async function submitCapstone() {
  const key = $("apiKey").value.trim();
  const managed = !!Backend.user;
  const useDemo = managed ? !Backend.features.ai : state.demo || !key;
  let plan;
  try { validateMode(state.mode || ""); plan = validateResponseInput($("responseInput").value); }
  catch (e) { return toast(e.message, "error"); }

  const btn = $("submitBtn"); btn.disabled = true; $("responseInput").disabled = true;
  btn.innerHTML = `<span class="btn-spinner"></span> Reviewing…`;
  const ct = $("evalCenterTitle"); if (ct) ct.textContent = "Capstone Review";
  $("evalFrameworkRt").textContent = "AI · ADVISORY";
  $("evaluationOutput").innerHTML = `<div class="loading-pulse"><div class="pulse-line w70"></div><div class="pulse-line w90"></div><div class="pulse-line w50"></div><div class="pulse-line w80"></div></div>`;
  renderDebriefActions("capstoneReview");
  showStageOnly(4);

  try {
    let evaluation;
    if (useDemo) { await demoDelay(1000); evaluation = buildDemoEvaluation(state.scenario, plan, state.mode, state.difficulty); }
    else if (managed) {
      try { const r = await Backend.evaluate(state.mode, state.scenario, plan); evaluation = r.evaluation; }
      catch (err) { evaluation = `> ⚠ Server grading unavailable (${err.message.replace(/\n/g, " ")}) — offline review.\n\n` + buildDemoEvaluation(state.scenario, plan, state.mode, state.difficulty); }
    } else {
      try { evaluation = await callAPI(key, buildEvaluationPrompt(state.mode), buildEvaluationMessage(state.scenario, plan, state.mode), { onRetry: (e, n, d) => toast(`${e.message} Retrying (attempt ${n})…`, "info") }); }
      catch (err) { evaluation = `> ⚠ Live AI grading unavailable (${err.message.replace(/\n/g, " ")}) — offline review.\n\n` + buildDemoEvaluation(state.scenario, plan, state.mode, state.difficulty); }
    }
    const match = evaluation.match(/##\s*Score:\s*(\d+(?:\.\d+)?)\s*\/\s*10/i);
    const aiScore = match ? parseFloat(match[1]) : null;
    const banner = `<div class="cap-banner">Advisory coaching on your written report. Your graded score of <b>${state.debrief.score}/10</b> stands — this AI review does <b>not</b> change it.${aiScore != null ? `<span class="cap-ai">report quality · ${aiScore}/10</span>` : ""}</div>`;
    $("evaluationOutput").innerHTML = banner + renderMarkdown(evaluation);
    toast(aiScore != null ? `Capstone reviewed — report quality ${aiScore}/10 (advisory)` : "Capstone reviewed.", "success");
  } catch (err) {
    $("evaluationOutput").innerHTML = `<div class="error-state">⚠ ${escapeHTML(err.message)}</div>`;
    toast(err.message, "error");
  } finally {
    btn.disabled = false; $("responseInput").disabled = false;
    btn.innerHTML = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M22 2L11 13"/><path d="M22 2L15 22 11 13 2 9l20-7z"/></svg> Transmit`;
  }
}
$("capstoneBtn").onclick = enterCapstone;
$("backToDebriefBtn").onclick = showFindingsDebrief;

// ─── Open Investigation (from Setup) ─────────────────────────
$("generateBtn").onclick = async () => {
  const key = $("apiKey").value.trim();
  const managed = !!Backend.user;
  const useDemo = managed ? !Backend.features.ai : state.demo || !key;
  if (!useDemo && !managed) { try { checkRateLimit("generate", 5000); } catch (e) { return toast(e.message, "error"); } }
  try { validateDifficulty(state.difficulty); validateCategory(state.category); } catch (e) { return toast(e.message, "error"); }

  state.mode = null;
  const btn = $("generateBtn"); btn.disabled = true;
  btn.innerHTML = `<span class="btn-spinner"></span> ${useDemo ? "Building case…" : "Generating…"}`;
  try {
    let scenario, caseObj = null, seed = null, fellBack = false, dynamicBoard = false;
    if (useDemo) { await demoDelay(850); scenario = DEMO_SCENARIOS[state.category] || DEMO_SCENARIOS.ransomware; }
    else if (managed) {
      // Managed range: server generates the report AND the evidence board,
      // seeded with real intel. Falls back to the baked case on any failure.
      try {
        const r = await Backend.generateScenario(state.difficulty, state.category);
        scenario = r.scenario; seed = r.seed;
        if (r.caseObj) { caseObj = r.caseObj; dynamicBoard = true; }
      } catch (err) {
        scenario = DEMO_SCENARIOS[state.category] || DEMO_SCENARIOS.ransomware;
        fellBack = true;
        toast(err.code === "NO_AI"
          ? "Server has no AI key configured — running the baked case."
          : `Generation failed — ${err.message} Running the baked case.`, "error");
      }
    } else {
      try {
        scenario = await callAPI(key, buildScenarioPrompt(state.difficulty, state.category),
          "Generate a new incident response scenario now.",
          { onRetry: (e, n, d) => toast(`${e.message} Retrying (attempt ${n}, ${Math.round(d / 1000)}s)…`, "info") });
      } catch (err) {
        // Never break a training run — fall back to the baked case.
        scenario = DEMO_SCENARIOS[state.category] || DEMO_SCENARIOS.ransomware;
        fellBack = true;
        toast(`Live AI unavailable — ${err.message} Running the baked case instead.`, "error");
      }
    }
    state.scenario = scenario;

    // Difficulty tiers drive PRESENTATION, not just complexity:
    //  Tier 1 (Junior)   → triage drill (single alert, fast verdict)
    //  Tier 2 (Mid)      → enrichment drill (extract IOCs, cross-reference)
    //  Tier 3 / APT      → full reconstruction docket
    const drill = state.difficulty === "tier1" ? triageCaseFor(state.category)
      : state.difficulty === "tier2" ? enrichmentCaseFor(state.category) : null;
    if (drill) { caseObj = drill; state.scenario = drill.summary; dynamicBoard = false; }
    caseObj = caseObj || CASES[state.category] || CASES.ransomware;
    loadBoard(caseObj, dynamicBoard);
    if (seed?.live) {
      const tag = seed.cve?.cve ? `LIVE INTEL · ${seed.cve.cve}` : "LIVE INTEL SEED";
      $("invCaseOrg").innerHTML += ` <span class="seed-chip">${escapeHTML(tag)}</span>`;
    }

    // reset respond + eval
    $("scenarioOutput").innerHTML = `<div class="idle-msg">Confirm findings on the board, then proceed.</div>`;
    $("evaluationOutput").innerHTML = `<div class="idle-msg">Transmit your response to receive evaluation.</div>`;
    $("scoreBig").textContent = "—"; $("scoreBig").style.color = "var(--ok)";
    $("verdictText").textContent = "Awaiting evaluation"; $("verdictSub").textContent = "";
    $("eventStream").innerHTML = "";
    logEvent(`Case opened — ${caseObj.codename}`, "r");
    if (dynamicBoard) logEvent("Dynamic evidence board generated for this incident", "g");
    if (seed?.live) logEvent(`Seeded with real threat intel${seed.cve ? ` — ${seed.cve.cve} (CISA KEV)` : ""}`, "r");
    logEvent(useDemo ? "Evidence board online" : fellBack ? "Live AI failed — offline case engaged" : managed ? "Managed range scenario received" : "Live AI scenario received", fellBack ? "a" : "g");

    navBtns[2].disabled = false; navBtns[3].disabled = true; navBtns[4].disabled = true;
    goTo(2); startTimer();
    const dkind = Docket.active && Docket.assessment.kind;
    toast(Docket.active
      ? (dkind === "triage" ? "Live alert — read the rows, make the call, cite what decides it."
        : dkind === "enrichment" ? "Extract every indicator, enrich it in the inspector, then call it."
        : "Case is a confirmed event — promote evidence and answer the docket.")
      : "Investigation live — pivot the board and log your findings.", "success");
  } catch (err) {
    toast(err.message, "error");
  } finally {
    btn.disabled = false;
    btn.innerHTML = `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"/></svg> Open Investigation`;
  }
};

// ─── Submit for evaluation ───────────────────────────────────
$("submitBtn").onclick = async () => {
  if (state.capstone) return submitCapstone();
  const key = $("apiKey").value.trim();
  const managed = !!Backend.user;
  const useDemo = managed ? !Backend.features.ai : state.demo || !key;
  let plan;
  try { validateMode(state.mode || ""); plan = validateResponseInput($("responseInput").value); }
  catch (e) { return toast(e.message, "error"); }
  if (!useDemo && !managed) { try { checkRateLimit("submit", 8000); } catch (e) { return toast(e.message, "error"); } }

  stopTimer();
  const responseTime = state.timerSeconds;
  setObj("submit", "done");

  // fold confirmed findings into the graded text (rewards investigation)
  const summary = Investigation.findingsSummary();
  const gradedText = plan.includes("INVESTIGATION FINDINGS") || !summary ? plan : `${summary}\n\n## RESPONSE\n${plan}`;

  const btn = $("submitBtn"); btn.disabled = true; $("responseInput").disabled = true;
  btn.innerHTML = `<span class="btn-spinner"></span> Evaluating…`;

  navBtns[4].disabled = false; goTo(4);
  $("scoreBig").textContent = "…";
  const ect = $("evalCenterTitle"); if (ect) ect.textContent = "Commander Evaluation";
  $("reviseBtn").lastChild.textContent = "Revise Response";
  $("evalFrameworkRt").textContent = (RESPONSE_MODES[state.mode]?.evaluationFocus || "").split(" ").slice(0, 2).join(" ").toUpperCase();
  $("evaluationOutput").innerHTML = `<div class="loading-pulse"><div class="pulse-line w70"></div><div class="pulse-line w90"></div><div class="pulse-line w50"></div><div class="pulse-line w80"></div><div class="pulse-line w60"></div></div>`;

  try {
    let evaluation, report = null;
    if (useDemo) { await demoDelay(1100); evaluation = buildDemoEvaluation(state.scenario, gradedText, state.mode, state.difficulty); }
    else if (managed) {
      try {
        const r = await Backend.evaluate(state.mode, state.scenario, gradedText);
        evaluation = r.evaluation; report = r.report || null;
      } catch (err) {
        evaluation = `> ⚠ **Server grading unavailable** (${err.message.replace(/\n/g, " ")}) — offline evaluator used.\n\n`
          + buildDemoEvaluation(state.scenario, gradedText, state.mode, state.difficulty);
        toast("Server grading failed — offline evaluator used instead.", "error");
      }
    } else {
      try {
        evaluation = await callAPI(key, buildEvaluationPrompt(state.mode), buildEvaluationMessage(state.scenario, gradedText, state.mode),
          { onRetry: (e, n, d) => toast(`${e.message} Retrying (attempt ${n}, ${Math.round(d / 1000)}s)…`, "info") });
      } catch (err) {
        // Grading must never strand a finished response — use the offline evaluator.
        evaluation = `> ⚠ **Live AI grading unavailable** (${err.message.replace(/\n/g, " ")}) — offline evaluator used.\n\n`
          + buildDemoEvaluation(state.scenario, gradedText, state.mode, state.difficulty);
        toast("Live grading failed — offline evaluator used instead.", "error");
      }
    }
    $("evaluationOutput").innerHTML = renderMarkdown(evaluation);
    const match = evaluation.match(/##\s*Score:\s*(\d+(?:\.\d+)?)\s*\/\s*10/i);
    const aiScore = match ? parseFloat(match[1]) : null;
    const st = Investigation.stats();
    if (aiScore != null) {
      const breakdown = computeScore({
        aiScore, responseTime, difficulty: state.difficulty,
        findingsConfirmed: st.confirmed, findingsTotal: st.total,
        falsePins: st.falsePins,
      });
      const score = breakdown.final;
      animateScore(score);
      renderBreakdown($("scoreBreakdown"), breakdown);
      const entry = {
        score, accuracy: aiScore, grade: breakdown.grade,
        responseTime, scenario: state.scenario, evaluation, userPlan: plan,
        modeId: state.mode, categoryLabel: CATEGORY_LABELS[state.category],
        difficultyLabel: DIFFICULTY_LABELS[state.difficulty], category: state.category,
        difficulty: state.difficulty, timestamp: new Date().toLocaleTimeString(),
        findingsStat: `${st.confirmed}/${st.total}`, falsePins: st.falsePins,
      };
      let gained = 0;
      if (managed) {
        try {
          const r = await Backend.saveAttempt({ ...entry, invXP: st.xp, report });
          gained = r.gained; state.xp = r.xp;
          showXPGain(gained);
        } catch (err) {
          toast(`Could not sync to server — ${err.message}`, "error");
        }
      } else {
        gained = awardXP(score, state.difficulty, st.xp);
      }
      addHistory(entry); setEvalMeta(entry);
      const v = score >= 8 ? "Excellent work." : score >= 5 ? "Needs improvement." : "Critical failures detected.";
      toast(`Grade ${breakdown.grade} · ${score}/10 · +${gained} XP — ${v}`, score >= 7 ? "success" : "error");
    } else { $("scoreBig").textContent = "—"; renderBreakdown($("scoreBreakdown"), null); }
  } catch (err) {
    $("evaluationOutput").innerHTML = `<div class="error-state">⚠ ${escapeHTML(err.message)}</div>`;
    toast(err.message, "error"); goTo(3);
  } finally {
    btn.disabled = false; $("responseInput").disabled = false;
    btn.innerHTML = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M22 2L11 13"/><path d="M22 2L15 22 11 13 2 9l20-7z"/></svg> Transmit`;
  }
};

// ─── Step 4 actions ──────────────────────────────────────────
$("newScenarioBtn").onclick = () => {
  navBtns[2].disabled = true; navBtns[3].disabled = true; navBtns[4].disabled = true;
  $("clockElapsed").textContent = "00:00"; state.timerSeconds = 0;
  goTo(1);
};
$("reviseBtn").onclick = () => {
  if (Docket.active) {
    goTo(2); Docket.setView("questions"); startTimer();
    toast("Reopen the docket — revise your answers and resubmit.", "info");
    return;
  }
  goTo(3); $("responseInput").disabled = false; $("submitBtn").disabled = !state.mode;
  startTimer();
  toast("Revise and re-transmit.", "info");
};

// ─── Managed-mode dashboard pieces ───────────────────────────
function renderManagedAccess() {
  const card = $("apiKey").closest(".card");
  if (!card || card.querySelector(".managed-status")) return;
  card.querySelectorAll(".field-label, .api-row, .demo-row, .hint").forEach((el) => { el.style.display = "none"; });
  const f = Backend.features;
  const row = (ok, label, note) =>
    `<div class="ms-row"><span class="ms-dot ${ok ? "on" : ""}"></span><span class="ms-k">${label}</span><span class="ms-v">${ok ? "ONLINE" : note}</span></div>`;
  const div = document.createElement("div");
  div.className = "managed-status";
  div.innerHTML = `
    <div class="ms-title">MANAGED RANGE</div>
    ${row(f.ai, "AI generation & grading", "not configured")}
    ${row(f.vt, "VirusTotal lookups", "not configured")}
    ${row(f.kev, "CISA KEV seed feed", "offline")}
    ${row(f.threatfox || f.otx, "Live IOC feeds", "no feed keys")}
    <p class="ms-note">All keys are held server-side — nothing to paste here.</p>`;
  card.appendChild(div);
}

async function renderLeaderboard() {
  try {
    const { leaderboard } = await Backend.leaderboard();
    if (!leaderboard || !leaderboard.length) return;
    $("lbLabel").classList.remove("hidden");
    const list = $("lbList");
    list.classList.remove("hidden");
    list.innerHTML = leaderboard.map((r, i) => `
      <div class="lb-row${Backend.user && r.name === Backend.user.name ? " me" : ""}">
        <span class="lb-rank mono">${i + 1}</span>
        <span class="lb-name">${escapeHTML(r.name)}</span>
        <span class="lb-meta mono">${r.ops || 0} ops${r.avg != null ? ` · ${r.avg} avg` : ""}</span>
        <span class="lb-xp mono">${(r.xp || 0).toLocaleString()}</span>
      </div>`).join("");
  } catch (_) { /* standings are decorative — never block init */ }
}

// ─── Init ────────────────────────────────────────────────────
async function init() {
  if (Backend.user) {
    try {
      const h = await Backend.history();
      state.history = h.attempts || [];
      state.xp = h.xp ?? Backend.user.xp ?? 0;
    } catch (_) { state.history = []; state.xp = Backend.user.xp || 0; }
    renderManagedAccess();
    renderLeaderboard();
  } else {
    state.history = loadHistorySafe(Auth.key("soc_trainer_v3_history"));
    try { state.xp = parseInt(localStorage.getItem(Auth.key("soc_trainer_v4_xp")) || "0", 10) || 0; } catch (_) { state.xp = 0; }
  }
  buildModeGrid(); updateStats(); renderHistory(); renderRadar(); renderRanks(false); updateReady();
}
Auth.ready().then(init);

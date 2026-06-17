// ============================================================
// SOC TRAINER v4 — Investigation Board Controller
// Owns the diagram views, cross-view entity pivot, the
// evidence/entity inspector, and the findings loop.
// ============================================================
import { DIAGRAMS, renderArtifactPreview } from "./diagrams.js";
import { RISK, ENTITY_ICON, entityById } from "./case-data.js";
import { Intel } from "./intel.js";
import { Docket } from "./docket.js";
import { Activity } from "./activity.js";
import { matchEvidence, QUERY_HELP } from "./query.js";

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

export const Investigation = {
  case: null, view: "timeline", confirmed: new Set(), selected: null,
  falsePins: new Map(), penalties: 0, query: "",
  onFinding: null, onComplete: null, onLog: null, onFalsePin: null, _completed: false,

  load(caseObj) {
    this.case = caseObj; this.view = "timeline";
    this.confirmed = new Set(); this.selected = null; this._completed = false;
    this.falsePins = new Map(); this.penalties = 0; this.query = "";
    this.buildTabs();
    this.renderView("timeline");
    this.renderFindings();
    this.renderInspectorEmpty();
    this.updateProgress();
    this.renderNarrative();
  },

  // ── view tabs ──
  buildTabs() {
    const tabs = $("invViewTabs");
    // a case may restrict which board views it exposes (Tier-1 triage
    // shows only the raw log — no answer-shaped attack-chain / network)
    const allow = this.case.views;
    const hasArtifacts = !!(this.case.artifacts && this.case.artifacts.length);
    const entries = Object.entries(DIAGRAMS).filter(([k]) =>
      (!allow || allow.includes(k)) && (k !== "artifacts" || hasArtifacts));
    tabs.innerHTML = entries.map(([k, d]) => `
      <button class="inv-tab ${k === this.view ? "on" : ""}" data-view="${k}">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">${d.icon}</svg>
        <span>${d.label}</span>
      </button>`).join("");
    tabs.querySelectorAll(".inv-tab").forEach((b) => { b.onclick = () => this.switchView(b.dataset.view); });
  },

  switchView(v) {
    this.view = v;
    $("invViewTabs").querySelectorAll(".inv-tab").forEach((b) => b.classList.toggle("on", b.dataset.view === v));
    this.renderView(v);
    if (this.selected) this.highlight(this.selected); // keep pivot across views
  },

  renderView(v) {
    const canvas = $("invCanvas");
    canvas.className = `inv-canvas view-${v}`;
    canvas.innerHTML = DIAGRAMS[v].render(this.case);
    this.wireCanvas();
  },

  // ── wire interactions in the freshly-rendered canvas ──
  wireCanvas() {
    const canvas = $("invCanvas");
    // entity pivot: any element with data-ent
    canvas.querySelectorAll("[data-ent]").forEach((el) => {
      el.style.cursor = "pointer";
      el.onclick = (e) => { e.stopPropagation(); this.selectEntity(el.dataset.ent); };
    });
    // evidence selection
    canvas.querySelectorAll("[data-ev]").forEach((el) => {
      el.style.cursor = "pointer";
      el.onclick = (e) => {
        if (e.target.closest(".ev-pin")) return; // handled below
        this.selectEvidence(el.dataset.ev);
      };
    });
    // log-evidence buttons — question mode promotes to the analyst's
    // timeline; finding mode logs against an objective
    canvas.querySelectorAll(".ev-pin").forEach((b) => {
      if (Docket.active) {
        const promoted = Docket.isPromoted(b.dataset.pin);
        b.innerHTML = promoted ? "✓ ON TIMELINE" : "⤴ PROMOTE";
        b.classList.toggle("promoted", promoted);
        b.onclick = (e) => { e.stopPropagation(); Docket.promote(b.dataset.pin); this.renderView(this.view); if (this.selected) this.highlight(this.selected); };
      } else {
        b.onclick = (e) => { e.stopPropagation(); this.handlePin(b.dataset.pin); };
      }
    });
    // source filter buttons teach the query syntax by writing it
    canvas.querySelectorAll(".ev-filter").forEach((b) => {
      b.onclick = () => {
        canvas.querySelectorAll(".ev-filter").forEach((x) => x.classList.toggle("on", x === b));
        this.query = b.dataset.srcq ? `source=${b.dataset.srcq}` : "";
        const input = canvas.querySelector(".ev-q");
        if (input) input.value = this.query;
        this.applyQuery();
      };
    });
    // query bar
    const q = canvas.querySelector(".ev-q");
    if (q) {
      q.value = this.query;
      q.oninput = () => { this.query = q.value; this.applyQuery(); };
      this.applyQuery();
    }
    // syntax cheatsheet toggle + clickable example queries
    const help = canvas.querySelector(".ev-help-btn"), cheat = canvas.querySelector(".ev-cheat");
    if (help && cheat) help.onclick = () => { cheat.style.display = cheat.style.display === "none" ? "" : "none"; };
    canvas.querySelectorAll(".ev-ex").forEach((b) => {
      b.onclick = () => { this.query = b.dataset.q; if (q) q.value = this.query; this.applyQuery(); };
    });

    // artifact browser — switch the preview pane; corroborating chips pivot
    // to the linked evidence row (data-ev is wired above for selection)
    const arts = this.case.artifacts || [];
    if (arts.length && this.view === "artifacts") Activity.log("artifact", { id: arts[0].id });
    canvas.querySelectorAll(".art-item").forEach((b) => {
      b.onclick = () => {
        const a = arts.find((x) => x.id === b.dataset.art);
        if (!a) return;
        canvas.querySelectorAll(".art-item").forEach((x) => x.classList.toggle("on", x === b));
        const pv = canvas.querySelector("#artPreview");
        if (pv) {
          pv.innerHTML = renderArtifactPreview(a, this.case);
          pv.querySelectorAll("[data-ev]").forEach((el) => { el.onclick = () => this.selectEvidence(el.dataset.ev); });
        }
        Activity.log("artifact", { id: a.id });
      };
    });
  },

  // ── evidence query language ──
  // free terms search all text; source= host= event= sev= match fields
  // (with * wildcards); after=/before= bound the HH:MM[:SS] time.
  applyQuery() {
    const canvas = $("invCanvas");
    const rows = [...canvas.querySelectorAll(".ev-row")];
    if (!rows.length) return;
    // record a query event when the query meaningfully changes (not per keystroke)
    const qnow = (this.query || "").trim();
    if (qnow && qnow !== this._lastQ) { Activity.log("query", { query: qnow }); this._lastQ = qnow; }
    let shown = 0;
    rows.forEach((r) => {
      const ok = matchEvidence(this.query, {
        source: r.dataset.src, host: r.dataset.host, event: r.dataset.event,
        sev: r.dataset.sev, time: r.dataset.time, text: r.textContent,
      });
      r.style.display = ok ? "" : "none";
      if (ok) shown++;
    });
    const count = canvas.querySelector(".ev-count");
    if (count) count.textContent = `${shown}/${rows.length} rows`;
  },

  // ── the pin decision: finding, red herring, or false positive ──
  handlePin(evId) {
    const ev = this.case.evidence.find((e) => e.id === evId);
    if (!ev) return;
    if (ev.finding) {
      this.confirmFinding(ev.finding, true);
      this.selectEvidence(evId);
      return;
    }
    if (this.falsePins.has(evId)) { this.selectEvidence(evId); return; }
    const isTrap = !!ev.trap;
    this.falsePins.set(evId, isTrap ? "trap" : "fp");
    if (isTrap) this.penalties += 10;
    if (this.onLog) this.onLog(isTrap
      ? `Red herring logged — ${ev.source} ${ev.event} (−10 XP)`
      : `Logged evidence with no matching objective — ${ev.source} ${ev.event}`, "a");
    if (this.onFalsePin) this.onFalsePin(ev, isTrap);
    this.updateProgress();
    this.selectEvidence(evId);
  },

  // ── cross-view highlight ──
  highlight(entId) {
    const canvas = $("invCanvas");
    const hasAny = !!entId;
    canvas.querySelectorAll("[data-ents]").forEach((el) => {
      const ents = (el.dataset.ents || "").split(/\s+/);
      const match = hasAny && ents.includes(entId);
      el.classList.toggle("pivot-hit", match);
      el.classList.toggle("pivot-dim", hasAny && !match);
    });
    // graph/network edges that touch the entity
    canvas.querySelectorAll("[data-pair]").forEach((el) => {
      const pair = (el.dataset.pair || "").split(/\s+/);
      const match = hasAny && pair.includes(entId);
      el.classList.toggle("pivot-edge-hit", match);
      el.classList.toggle("pivot-dim", hasAny && !match);
    });
  },
  clearHighlight() { this.selected = null; this.highlight(null); this.renderInspectorEmpty(); },

  // ── selection → inspector ──
  selectEntity(id) {
    const e = entityById(this.case, id);
    if (!e) return;
    this.selected = id; this.highlight(id);
    Activity.log("pivot", { entity: id });
    if (e.intel) Activity.log("enrich", { entity: id });   // viewing the reputation card
    const related = this.case.evidence.filter((ev) => (ev.iocs || []).includes(id));
    const col = RISK[e.risk] || "var(--t3)";
    const meta = Object.entries(e.meta || {}).map(([k, v]) => `<div class="insp-meta-row"><span class="imk">${esc(k)}</span><span class="imv">${esc(v)}</span></div>`).join("");
    $("invInspector").innerHTML = `
      <div class="insp-head" style="--ic:${col}">
        <div class="insp-ic"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">${ENTITY_ICON[e.type] || ""}</svg></div>
        <div class="insp-ht"><div class="insp-title">${esc(e.label)}</div><div class="insp-sub">${esc(e.type.toUpperCase())} · ${esc(e.sub || "")}</div></div>
        <span class="insp-risk" style="color:${col};border-color:${col}">${esc((e.risk || "").toUpperCase())}</span>
      </div>
      ${meta ? `<div class="insp-meta">${meta}</div>` : ""}
      ${Intel.simBlock(e)}
      ${Intel.entityBlock(e)}
      <div class="insp-sec">Appears in ${related.length} evidence ${related.length === 1 ? "item" : "items"}</div>
      <div class="insp-ev">${related.map((ev) => this.evMini(ev)).join("") || '<div class="insp-empty">No linked evidence.</div>'}</div>
      <button class="insp-clear" id="inspClearBtn">✕ Clear pivot</button>`;
    this.wireInspector();
  },

  selectEvidence(evId) {
    const ev = this.case.evidence.find((e) => e.id === evId);
    if (!ev) return;
    Activity.log("inspect", { row: evId });
    // pivot on the evidence's primary entity (highlight all its entities)
    const primary = (ev.iocs || [])[0] || null;
    this.selected = primary; this.highlight(primary);
    const finding = ev.finding ? this.case.findings.find((f) => f.id === ev.finding) : null;
    const done = finding && this.confirmed.has(finding.id);
    const pinned = this.falsePins.get(ev.id);
    // the inspector never reveals whether evidence matters until the
    // trainee commits to logging it — judging relevance IS the skill
    let action;
    if (Docket.active) {
      // question mode: promote to your own timeline, nothing revealed
      const on = Docket.isPromoted(ev.id);
      action = on
        ? `<div class="insp-promoted">✓ On your timeline — set its ATT&CK tactic in the timeline panel.</div>`
        : `<button class="insp-log-btn" data-promote="${esc(ev.id)}">⤴ Promote to your timeline</button>`;
    } else if (done) {
      action = `<div class="insp-finding logged">
        <div class="insp-finding-q">◆ ${esc(finding.q)}</div>
        <div class="insp-finding-a">${esc(finding.answer)}</div>
        <div class="insp-logged">✓ LOGGED · +${finding.xp} XP</div></div>`;
    } else if (pinned === "trap") {
      action = `<div class="insp-trap">
        <div class="insp-trap-hd">✕ RED HERRING · −10 XP</div>
        <div class="insp-trap-why">${esc(ev.trap)}</div></div>`;
    } else if (pinned === "fp") {
      action = `<div class="insp-trap fp">
        <div class="insp-trap-hd">○ NO MATCHING OBJECTIVE</div>
        <div class="insp-trap-why">This doesn't answer any open investigative question. It's logged as a false positive and will cost precision — make the next log count.</div></div>`;
    } else {
      action = `<button class="insp-log-btn" data-pin="${esc(ev.id)}">◆ Log this evidence against an objective</button>`;
    }
    $("invInspector").innerHTML = `
      <div class="insp-head" style="--ic:var(--cyan)">
        <div class="insp-ic"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 5h18M3 12h18M3 19h18"/></svg></div>
        <div class="insp-ht"><div class="insp-title mono">${esc(ev.event)} · ${esc(ev.source)}</div><div class="insp-sub mono">${esc(ev.time)}</div></div>
      </div>
      <div class="insp-detail">${esc(ev.detail)}</div>
      <div class="insp-sec">Linked artifacts</div>
      <div class="insp-chips">${(ev.iocs || []).map((id) => this.entChipBtn(id)).join("") || '<span class="insp-empty">—</span>'}</div>
      ${action}
      <button class="insp-clear" id="inspClearBtn">✕ Clear pivot</button>`;
    this.wireInspector();
  },

  wireInspector() {
    const insp = $("invInspector");
    const clr = $("inspClearBtn"); if (clr) clr.onclick = () => this.clearHighlight();
    insp.querySelectorAll(".insp-ev-mini").forEach((el) => { el.onclick = () => this.selectEvidence(el.dataset.ev); });
    insp.querySelectorAll(".ent-chip[data-ent]").forEach((el) => { el.onclick = () => this.selectEntity(el.dataset.ent); });
    const lb = insp.querySelector(".insp-log-btn");
    if (lb && lb.dataset.promote) lb.onclick = () => { Docket.promote(lb.dataset.promote); this.renderView(this.view); this.selectEvidence(lb.dataset.promote); };
    else if (lb) lb.onclick = () => this.handlePin(lb.dataset.pin);
    Intel.wire(insp);
  },

  evMini(ev) {
    const sevC = { r: "var(--red)", o: "var(--orange)", a: "var(--amber)", c: "var(--cyan)", g: "var(--green)" }[ev.sev] || "var(--t3)";
    return `<div class="insp-ev-mini" data-ev="${esc(ev.id)}">
      <span class="iem-sev" style="background:${sevC}"></span>
      <span class="iem-time mono">${esc(ev.time)}</span>
      <span class="iem-detail">${esc(ev.detail)}</span></div>`;
  },
  entChipBtn(id) {
    const e = entityById(this.case, id); if (!e) return "";
    const col = RISK[e.risk] || "var(--t3)";
    return `<span class="ent-chip" data-ent="${esc(id)}" style="--ec:${col}"><svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2">${ENTITY_ICON[e.type] || ""}</svg>${esc(e.label)}</span>`;
  },
  renderInspectorEmpty() {
    $("invInspector").innerHTML = `<div class="insp-idle">
      <svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/></svg>
      <div>Select any node, chip or evidence row to pivot the whole board and inspect it.</div></div>
      ${Intel.idleBlock()}`;
    Intel.wire($("invInspector"));
  },

  // ── findings ──
  confirmFinding(fid, fromUser) {
    const f = this.case.findings.find((x) => x.id === fid);
    if (!f || this.confirmed.has(fid)) return;
    this.confirmed.add(fid);
    this.renderFindings(); this.updateProgress(); this.renderNarrative();
    // re-render current selection so logged-state shows
    if (this.selected) this.highlight(this.selected);
    if (this.onFinding && fromUser) this.onFinding(f);
    if (this.onLog) this.onLog(`Finding logged — ${f.category}: ${f.q}`, "g");
    this.checkComplete();
  },

  renderFindings() {
    const wrap = $("invFindings");
    const total = this.case.findings.length;
    wrap.innerHTML = this.case.findings.map((f) => {
      const done = this.confirmed.has(f.id);
      return `<div class="finding ${done ? "done" : ""}" data-finding="${esc(f.id)}">
        <div class="finding-ck">${done ? '<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3.5"><polyline points="20 6 9 17 4 12"/></svg>' : "◆"}</div>
        <div class="finding-body">
          <div class="finding-cat">${esc(f.category)}</div>
          <div class="finding-q">${esc(f.q)}</div>
          ${done ? `<div class="finding-a">${esc(f.answer)}</div>` : `<div class="finding-locked">Find the evidence and log it · +${f.xp} XP</div>`}
        </div>
      </div>`;
    }).join("");
    wrap.querySelectorAll(".finding").forEach((el) => {
      el.onclick = () => {
        const fid = el.dataset.finding;
        // confirmed objectives review their proof; open ones never reveal
        // which evidence answers them — that's the trainee's job to find
        if (this.confirmed.has(fid)) {
          const ev = this.case.evidence.find((e) => e.finding === fid);
          if (ev) this.selectEvidence(ev.id);
          return;
        }
        const f = this.case.findings.find((x) => x.id === fid);
        if (!f) return;
        $("invInspector").innerHTML = `
          <div class="insp-objective">
            <div class="insp-sec">Open objective · ${esc(f.category)}</div>
            <div class="insp-finding-q">◆ ${esc(f.q)}</div>
            <div class="insp-trap-why">Work the board — pivot entities, query the evidence log, and log the row that answers this. Wrong logs cost precision.</div>
          </div>`;
      };
    });
  },

  updateProgress() {
    const total = this.case.findings.length, done = this.confirmed.size;
    const pct = Math.round((done / total) * 100);
    $("invProgFill").style.width = `${pct}%`;
    const fp = this.falsePins.size;
    $("invProgText").textContent = `${done}/${total} findings${fp ? ` · ${fp} FP` : ""}`;
    $("invProgPct").textContent = `${pct}%`;
  },

  renderNarrative() {
    const beats = [`<div class="nar-beat brief"><span class="nar-k">BRIEFING</span>${esc(this.case.brief)}</div>`];
    const confirmedFindings = this.case.findings.filter((f) => this.confirmed.has(f.id));
    confirmedFindings.forEach((f) => {
      beats.push(`<div class="nar-beat"><span class="nar-k" style="color:var(--green)">ESTABLISHED · ${esc(f.category)}</span>${esc(f.answer)}</div>`);
    });
    if (confirmedFindings.length === this.case.findings.length) {
      beats.push(`<div class="nar-beat done"><span class="nar-k" style="color:var(--cyan)">PICTURE COMPLETE</span>You've reconstructed the full attack. Move to Respond and write the plan that the evidence supports.</div>`);
    }
    $("invNarrative").innerHTML = beats.join("");
    $("invNarrative").scrollTop = $("invNarrative").scrollHeight;
  },

  checkComplete() {
    const total = this.case.findings.length, done = this.confirmed.size;
    const threshold = Math.ceil(total * 0.75);
    const btn = $("invProceedBtn");
    if (done >= threshold) {
      btn.disabled = false;
      btn.querySelector(".ipb-sub").textContent = done === total ? "All findings confirmed" : `${done}/${total} — enough to respond`;
      if (!this._completed) { this._completed = true; if (this.onComplete) this.onComplete(); }
    } else {
      btn.disabled = true;
      btn.querySelector(".ipb-sub").textContent = `Log ${threshold - done} more to proceed`;
    }
  },

  // summary string fed into the response editor / grading
  findingsSummary() {
    const done = this.case.findings.filter((f) => this.confirmed.has(f.id));
    if (!done.length) return "";
    return "## INVESTIGATION FINDINGS\n" + done.map((f) => `- **${f.category}:** ${f.answer}`).join("\n");
  },
  stats() {
    const earned = this.case.findings.filter((f) => this.confirmed.has(f.id)).reduce((a, f) => a + f.xp, 0);
    return {
      confirmed: this.confirmed.size,
      total: this.case.findings.length,
      xp: Math.max(0, earned - this.penalties),
      falsePins: this.falsePins.size,
    };
  },
};

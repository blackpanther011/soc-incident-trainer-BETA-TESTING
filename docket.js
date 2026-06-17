// ============================================================
// SOC TRAINER v6 — Question Docket + Promote-to-Timeline
// The construction-based, question-driven training core.
//
//   • The analyst PROMOTES significant raw-log rows to their own
//     timeline, assigning an ATT&CK tactic + a one-line read.
//   • Promoted rows are the ONLY evidence citable in answers.
//   • Each case question is answered as a CLAIM + cited rows.
//   • Nothing reveals correctness until lock — deciding what
//     matters, and proving it, IS the exercise.
// ============================================================
import { assessmentFor, enumOptions, ENUM_TAXONOMIES, ATTACK_TACTICS, rowTactics } from "./assessment-data.js";
import { Activity } from "./activity.js";

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const tacticLabel = (id) => ATTACK_TACTICS.find((t) => t.id === id)?.label || id || "— tactic —";

export const Docket = {
  active: false,
  case: null, category: null, assessment: null,
  promoted: new Map(),   // rowId -> { tactic, entity, note, time, source, event, detail }
  answers: new Map(),    // qId   -> { claim, cited:Set, confidence }
  view: "board",         // center toggle: "board" | "questions"
  onChange: null,        // (progress) => void
  onToast: null,

  start(caseObj, category) {
    const a = assessmentFor(category);
    this.case = caseObj; this.category = category; this.assessment = a;
    this.active = !!a;
    this.promoted = new Map(); this.answers = new Map(); this.view = "board";
    if (!a) return false;
    for (const q of a.questions) this.answers.set(q.id, { claim: q.type === "multi-entity" || q.type === "chain" ? [] : "", cited: new Set(), confidence: "" });
    this.renderEvent();
    this.renderTimeline();
    this.renderCards();
    this.setView("board");
    this.emit();
    return true;
  },

  emit() { if (this.onChange) this.onChange(this.progress()); },
  toast(m, t) { if (this.onToast) this.onToast(m, t); },

  progress() {
    let answered = 0;
    for (const [, a] of this.answers) if (this.isAnswered(a)) answered++;
    return { answered, total: this.assessment ? this.assessment.questions.length : 0, promoted: this.promoted.size };
  },
  isAnswered(a) {
    if (Array.isArray(a.claim)) return a.claim.length > 0;
    return a.claim !== "" && a.claim != null;
  },

  // ── center toggle: board ⇄ questions ──
  setView(v) {
    this.view = v;
    const board = $("invCanvasWrap"), panel = $("docketPanel");
    if (board) board.style.display = v === "board" ? "" : "none";
    if (panel) panel.style.display = v === "questions" ? "" : "none";
    $("qmBoardBtn")?.classList.toggle("on", v === "board");
    $("qmQBtn")?.classList.toggle("on", v === "questions");
  },

  // ── the case opens as a factual event, not a triage alert ──
  renderEvent() {
    const el = $("docketEvent");
    if (!el) return;
    const kind = this.assessment.kind;
    const label = kind === "triage" ? "⚠ LIVE ALERT · MAKE THE CALL"
      : kind === "enrichment" ? "⚠ ALERT · ENRICH & DECIDE"
      : "CONFIRMED EVENT";
    el.classList.toggle("dk-alert", !!kind);
    el.innerHTML = `<span class="dk-evk">${label}</span>${esc(this.assessment.event)}`;
  },

  // ── PROMOTE ────────────────────────────────────────────────
  // smart defaults; the analyst refines the tactic in the timeline.
  guessTactic(row) {
    const d = (row.detail + " " + row.event).toLowerCase();
    if (/phish|mail|attach|\.docm|winword/.test(d)) return "initial_access";
    if (/certutil|powershell|cmd\.exe|spawn|wscript/.test(d)) return "execution";
    if (/run key|7045|service install|scheduled|registry set/.test(d)) return "persistence";
    if (/lsass|comsvcs|minidump|credential|mimikatz/.test(d)) return "credential_access";
    if (/4624|logon type 3|smb|psexec|lateral/.test(d)) return "lateral_movement";
    if (/beacon|c2|:443|jitter/.test(d)) return "command_control";
    if (/exfil|outbound \d|gb |upload/.test(d)) return "exfiltration";
    if (/1102|cleared|delete|vssadmin|shadow/.test(d)) return /vssadmin|shadow|encrypt/.test(d) ? "impact" : "defense_evasion";
    if (/net view|enum|discovery|whoami/.test(d)) return "discovery";
    return "execution";
  },

  promote(rowId, { silent = false } = {}) {
    if (this.promoted.has(rowId)) return true;
    const row = this.case.evidence.find((e) => e.id === rowId);
    if (!row) return false;
    const entity = (row.iocs || [])[0] || "";
    const tactic = this.guessTactic(row);
    this.promoted.set(rowId, {
      tactic, entity, note: row.detail.slice(0, 90),
      time: row.time, source: row.source, event: row.event, detail: row.detail,
    });
    Activity.log("promote", { row: rowId, tactic });
    this.renderTimeline(); this.emit();
    if (!silent) this.toast(`Promoted to your timeline — set the tactic`, "success");
    return true;
  },
  setTactic(rowId, tactic) { const p = this.promoted.get(rowId); if (p) { p.tactic = tactic; Activity.log("tactic", { row: rowId, tactic }); this.renderTimeline(); this.renderCards(); } },
  demote(rowId) {
    this.promoted.delete(rowId);
    for (const [, a] of this.answers) { a.cited.delete(rowId); if (Array.isArray(a.claim)) a.claim = a.claim.filter((x) => x !== rowId); }
    this.renderTimeline(); this.renderCards(); this.emit();
  },
  isPromoted(rowId) { return this.promoted.has(rowId); },

  // promoted rows, chronologically — the analyst's reconstruction
  ordered() {
    return [...this.promoted.entries()].map(([id, p]) => ({ id, ...p })).sort((a, b) => a.time.localeCompare(b.time));
  },

  renderTimeline() {
    const el = $("docketTimeline");
    if (!el) return;
    const rows = this.ordered();
    $("dkTlCount") && ($("dkTlCount").textContent = `${rows.length} promoted`);
    if (!rows.length) {
      el.innerHTML = `<div class="dk-tl-empty">Query the evidence board and <b>⤴ Promote</b> the rows that matter. Only promoted rows can back your answers.</div>`;
      return;
    }
    const opts = ATTACK_TACTICS.map((t) => `<option value="${t.id}">${esc(t.label)}</option>`).join("");
    el.innerHTML = rows.map((r) => `
      <div class="dk-tlrow" draggable="true" data-row="${esc(r.id)}">
        <div class="dk-tl-time mono">${esc(r.time)}</div>
        <div class="dk-tl-body">
          <div class="dk-tl-top"><span class="dk-tl-src mono">${esc(r.source)} · ${esc(r.event)}</span><button class="dk-tl-x" data-demote="${esc(r.id)}" title="Remove">✕</button></div>
          <div class="dk-tl-detail">${esc(r.detail)}</div>
          <select class="dk-tl-tactic" data-tactic="${esc(r.id)}">${opts}</select>
        </div>
      </div>`).join("");
    rows.forEach((r) => { const s = el.querySelector(`[data-tactic="${r.id}"]`); if (s) s.value = r.tactic; });
    el.querySelectorAll("[data-tactic]").forEach((s) => { s.onchange = () => this.setTactic(s.dataset.tactic, s.value); });
    el.querySelectorAll("[data-demote]").forEach((b) => { b.onclick = () => this.demote(b.dataset.demote); });
    el.querySelectorAll(".dk-tlrow").forEach((row) => {
      row.ondragstart = (e) => { e.dataTransfer.setData("text/plain", row.dataset.row); e.dataTransfer.effectAllowed = "copy"; };
    });
  },

  // ── QUESTION CARDS ─────────────────────────────────────────
  renderCards() {
    const el = $("docketCards");
    if (!el) return;
    el.innerHTML = this.assessment.questions.map((q) => this.cardHTML(q)).join("");
    this.assessment.questions.forEach((q) => this.wireCard(q));
  },

  cardHTML(q) {
    const a = this.answers.get(q.id);
    const answered = this.isAnswered(a);
    const evReq = q.evidence === "required";
    return `<div class="dk-card ${answered ? "drafted" : ""}" data-q="${esc(q.id)}">
      <div class="dk-q-hd"><span class="dk-q-id">${esc(q.id)}</span><span class="dk-q-prompt">${esc(q.prompt)}</span></div>
      <div class="dk-q-sub">${esc(q.sub || "")} · <span class="dk-q-ev ${evReq ? "req" : "opt"}">evidence ${evReq ? "required" : "optional"}</span></div>
      <div class="dk-q-claim">${this.claimInputHTML(q, a)}</div>
      ${q.type === "chain" ? "" : `
        <div class="dk-q-ev-zone" data-drop="${esc(q.id)}">
          <div class="dk-cited" data-cited="${esc(q.id)}">${this.citedHTML(q, a)}</div>
          <button class="dk-cite-btn" data-cite="${esc(q.id)}">+ cite evidence</button>
        </div>`}
      <div class="dk-q-foot">
        <div class="dk-conf">${["low", "med", "high"].map((c) => `<button class="dk-conf-b ${a.confidence === c ? "on" : ""}" data-conf="${esc(q.id)}:${c}">${c}</button>`).join("")}</div>
        <span class="dk-conf-lbl">confidence</span>
      </div>
    </div>`;
  },

  claimInputHTML(q, a) {
    switch (q.type) {
      case "enum": {
        const opts = enumOptions(q.taxonomy);
        return `<div class="dk-enum">${opts.map((o) => `
          <label class="dk-radio ${a.claim === o.id ? "on" : ""}"><input type="radio" name="cl-${q.id}" value="${esc(o.id)}" ${a.claim === o.id ? "checked" : ""}><span>${esc(o.label)}</span></label>`).join("")}</div>`;
      }
      case "ynx":
        return `<div class="dk-ynx">${[["yes", "Yes"], ["no", "No"], ["insufficient", "Insufficient evidence"]].map(([v, l]) =>
          `<button class="dk-ynx-b ${a.claim === v ? "on " + v : ""}" data-ynx="${q.id}:${v}">${l}</button>`).join("")}</div>`;
      case "entity":
        return `<select class="dk-entity" data-entity="${q.id}"><option value="">— pick an entity —</option>${this.entityOptions(a.claim)}</select>`;
      case "multi-entity":
        return `<div class="dk-ment">${this.case.entities.map((e) =>
          `<label class="dk-chk ${(a.claim || []).includes(e.id) ? "on" : ""}"><input type="checkbox" data-ment="${q.id}:${e.id}" ${(a.claim || []).includes(e.id) ? "checked" : ""}><span>${esc(e.label)}</span><i>${esc(e.type)}</i></label>`).join("")}</div>`;
      case "timestamp":
        return `<div class="dk-ts"><input class="dk-ts-in mono" data-ts="${q.id}" placeholder="HH:MM:SS" value="${esc(a.claim || "")}" maxlength="8"><button class="dk-ts-pull" data-tspull="${q.id}" title="Pull from a cited row">⤓ from evidence</button></div>`;
      case "value":
        return `<input class="dk-val mono" data-val="${q.id}" placeholder="e.g. 2.4 GB" value="${esc(a.claim || "")}" maxlength="24">`;
      case "ioc":
        return `<div class="dk-ioc">
          <div class="dk-ioc-chips">${this.iocChipsHTML(a)}</div>
          <div class="dk-ioc-add">
            <input class="dk-ioc-in mono" data-iocin="${esc(q.id)}" placeholder="paste an IP / domain / hash, press Enter" spellcheck="false" maxlength="120">
            <button class="dk-ioc-btn" data-iocadd="${esc(q.id)}">+ add</button>
          </div></div>`;
      case "chain":
        return `<div class="dk-chain" data-drop="${esc(q.id)}" data-chain="${esc(q.id)}">${this.chainHTML(q, a)}</div>
          <div class="dk-chain-hint">Drag promoted rows here in attack order</div>`;
      default: return "";
    }
  },

  entityOptions(sel) {
    return this.case.entities.map((e) => `<option value="${esc(e.id)}" ${sel === e.id ? "selected" : ""}>${esc(e.label)} · ${esc(e.type)}</option>`).join("");
  },
  citedHTML(q, a) {
    if (!a.cited.size) return `<span class="dk-cited-empty">drag a timeline row here, or + cite</span>`;
    return [...a.cited].map((id) => this.citeChip(q.id, id)).join("");
  },
  citeChip(qId, rowId) {
    const p = this.promoted.get(rowId);
    if (!p) return "";
    return `<span class="dk-chip"><span class="dk-chip-t mono">${esc(p.time)}</span> ${esc(p.source)} <button class="dk-chip-x" data-uncite="${esc(qId)}:${esc(rowId)}">✕</button></span>`;
  },
  iocChipsHTML(a) {
    const ids = Array.isArray(a.claim) ? a.claim : [];
    if (!ids.length) return `<span class="dk-cited-empty">no indicators yet — extract them from the log</span>`;
    return ids.map((v, i) => `<span class="dk-ioc-chip mono">${esc(v)}<button class="dk-chip-x" data-iocrm="${i}">✕</button></span>`).join("");
  },
  chainHTML(q, a) {
    const ids = Array.isArray(a.claim) ? a.claim : [];
    if (!ids.length) return `<span class="dk-cited-empty">drop rows to build the sequence →</span>`;
    return ids.map((id, i) => {
      const p = this.promoted.get(id); if (!p) return "";
      return `<span class="dk-chain-node"><b>${i + 1}</b><span class="mono">${esc(p.time)}</span> ${esc(p.source)}<button class="dk-chip-x" data-chrm="${esc(q.id)}:${esc(id)}">✕</button></span>`;
    }).join('<span class="dk-chain-arr">→</span>');
  },

  wireCard(q) {
    const card = document.querySelector(`.dk-card[data-q="${q.id}"]`);
    if (!card) return;
    const a = this.answers.get(q.id);
    const changed = () => { card.classList.toggle("drafted", this.isAnswered(a)); this.emit(); };

    card.querySelectorAll(`input[name="cl-${q.id}"]`).forEach((r) => { r.onchange = () => { a.claim = r.value; this.renderCardClaim(q); changed(); }; });
    card.querySelectorAll("[data-ynx]").forEach((b) => { b.onclick = () => { a.claim = b.dataset.ynx.split(":")[1]; this.renderCardClaim(q); changed(); }; });
    const entSel = card.querySelector(`[data-entity="${q.id}"]`); if (entSel) entSel.onchange = () => { a.claim = entSel.value; changed(); };
    card.querySelectorAll("[data-ment]").forEach((c) => { c.onchange = () => {
      const eid = c.dataset.ment.split(":")[1];
      a.claim = Array.isArray(a.claim) ? a.claim : [];
      if (c.checked) { if (!a.claim.includes(eid)) a.claim.push(eid); } else a.claim = a.claim.filter((x) => x !== eid);
      c.closest(".dk-chk").classList.toggle("on", c.checked); changed();
    }; });
    const ts = card.querySelector(`[data-ts="${q.id}"]`); if (ts) ts.oninput = () => { a.claim = ts.value.trim(); changed(); };
    const tsPull = card.querySelector(`[data-tspull="${q.id}"]`); if (tsPull) tsPull.onclick = () => this.pullTimestamp(q);
    const val = card.querySelector(`[data-val="${q.id}"]`); if (val) val.oninput = () => { a.claim = val.value.trim(); changed(); };

    // ioc: free-text add-chip (extraction skill — graded by exact match)
    const iocIn = card.querySelector(`[data-iocin="${q.id}"]`);
    const addIoc = () => {
      const v = (iocIn.value || "").trim();
      if (!v) return;
      a.claim = Array.isArray(a.claim) ? a.claim : [];
      if (!a.claim.some((x) => x.toLowerCase() === v.toLowerCase())) a.claim.push(v);
      iocIn.value = "";
      this.renderCardClaim(q);
      card.querySelector(`[data-iocin="${q.id}"]`)?.focus();
      changed();
    };
    if (iocIn) iocIn.onkeydown = (e) => { if (e.key === "Enter") { e.preventDefault(); addIoc(); } };
    const iocAdd = card.querySelector(`[data-iocadd="${q.id}"]`); if (iocAdd) iocAdd.onclick = addIoc;
    card.querySelectorAll("[data-iocrm]").forEach((b) => { b.onclick = () => { (a.claim || []).splice(+b.dataset.iocrm, 1); this.renderCardClaim(q); changed(); }; });

    card.querySelectorAll("[data-conf]").forEach((b) => { b.onclick = () => {
      a.confidence = b.dataset.conf.split(":")[1];
      card.querySelectorAll("[data-conf]").forEach((x) => x.classList.toggle("on", x === b));
    }; });

    const citeBtn = card.querySelector(`[data-cite="${q.id}"]`); if (citeBtn) citeBtn.onclick = () => this.openCitePicker(q);
    card.querySelectorAll("[data-uncite]").forEach((b) => { b.onclick = () => { const [, rid] = b.dataset.uncite.split(":"); a.cited.delete(rid); this.renderCardEvidence(q); changed(); }; });
    card.querySelectorAll("[data-chrm]").forEach((b) => { b.onclick = () => { const [, rid] = b.dataset.chrm.split(":"); a.claim = (a.claim || []).filter((x) => x !== rid); a.cited.delete(rid); this.renderCardClaim(q); changed(); }; });

    // drag-to-cite (primary gesture)
    const zone = card.querySelector(`[data-drop="${q.id}"]`);
    if (zone) {
      zone.ondragover = (e) => { e.preventDefault(); zone.classList.add("drag-over"); };
      zone.ondragleave = () => zone.classList.remove("drag-over");
      zone.ondrop = (e) => { e.preventDefault(); zone.classList.remove("drag-over"); const rid = e.dataTransfer.getData("text/plain"); if (rid) this.addCite(q, rid); };
    }
  },

  renderCardClaim(q) {
    const card = document.querySelector(`.dk-card[data-q="${q.id}"]`);
    const slot = card?.querySelector(".dk-q-claim");
    if (slot) { slot.innerHTML = this.claimInputHTML(q, this.answers.get(q.id)); this.wireCard(q); }
  },
  renderCardEvidence(q) {
    const card = document.querySelector(`.dk-card[data-q="${q.id}"]`);
    const slot = card?.querySelector(`[data-cited="${q.id}"]`);
    if (slot) { slot.innerHTML = this.citedHTML(q, this.answers.get(q.id)); this.wireCard(q); }
  },

  // citing auto-promotes (keeps one evidence pool)
  addCite(q, rowId) {
    if (!this.promoted.has(rowId)) this.promote(rowId, { silent: true });
    Activity.log("cite", { row: rowId, q: q.id });
    const a = this.answers.get(q.id);
    if (q.type === "chain") { a.claim = Array.isArray(a.claim) ? a.claim : []; if (!a.claim.includes(rowId)) a.claim.push(rowId); a.cited.add(rowId); this.renderCardClaim(q); }
    else { a.cited.add(rowId); this.renderCardEvidence(q); }
    this.emit();
  },

  pullTimestamp(q) {
    const a = this.answers.get(q.id);
    const first = [...a.cited][0];
    const p = first && this.promoted.get(first);
    if (!p) { this.toast("Cite a row first, then pull its time.", "error"); return; }
    a.claim = p.time; this.renderCardClaim(q); this.emit();
  },

  openCitePicker(q) {
    const rows = this.ordered();
    if (!rows.length) { this.toast("Promote rows to your timeline first.", "error"); return; }
    const a = this.answers.get(q.id);
    const wrap = document.createElement("div");
    wrap.className = "dk-picker-overlay";
    wrap.innerHTML = `<div class="dk-picker">
      <div class="dk-picker-hd">Cite promoted evidence — ${esc(q.id)}</div>
      <div class="dk-picker-list">${rows.map((r) => `
        <label class="dk-picker-row"><input type="checkbox" value="${esc(r.id)}" ${a.cited.has(r.id) ? "checked" : ""}>
          <span class="mono">${esc(r.time)}</span><span class="dk-picker-src">${esc(r.source)} · ${esc(r.event)}</span><span class="dk-picker-d">${esc(r.detail)}</span></label>`).join("")}</div>
      <div class="dk-picker-foot"><button class="dk-picker-done">Done</button></div>
    </div>`;
    document.body.appendChild(wrap);
    wrap.querySelector(".dk-picker-done").onclick = () => {
      wrap.querySelectorAll("input[type=checkbox]").forEach((c) => { if (c.checked) this.addCite(q, c.value); else { a.cited.delete(c.value); if (Array.isArray(a.claim)) a.claim = a.claim.filter((x) => x !== c.value); } });
      this.renderCardClaim(q); this.renderCardEvidence(q); this.emit(); wrap.remove();
    };
    wrap.onclick = (e) => { if (e.target === wrap) wrap.remove(); };
  },

  // ── lock → answers object for the deterministic grader ──
  lock() {
    const out = {};
    for (const q of this.assessment.questions) {
      const a = this.answers.get(q.id);
      out[q.id] = { claim: Array.isArray(a.claim) ? [...a.claim] : a.claim, cited: q.type === "chain" ? [...a.claim] : [...a.cited], confidence: a.confidence };
    }
    return out;
  },

  // wrong-tactic diagnostics for the debrief
  promotedTactics() { return this.promoted; },
  trueTactics() { return rowTactics(this.category); },
};

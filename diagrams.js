// ============================================================
// SOC TRAINER v4 — Diagram Renderers
// Pure functions → HTML strings. Every interactive element
// carries data-ent / data-ents / data-ev so the board can
// pivot-highlight an entity across ALL views at once.
// ============================================================
import { RISK, ENTITY_ICON, entityById } from "./case-data.js";
import { QUERY_HELP } from "./query.js";

const esc = (s) => String(s == null ? "" : s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const sevColor = { r: "var(--red)", o: "var(--orange)", a: "var(--amber)", c: "var(--cyan)", g: "var(--green)" };

// ─── 1 · TIMELINE ────────────────────────────────────────────
export function renderTimeline(c) {
  const rows = c.evidence.map((e) => {
    const ents = (e.iocs || []).join(" ");
    return `<div class="tl-row" data-ev="${e.id}" data-ents="${esc(ents)}">
      <div class="tl-time mono">${esc(e.time)}</div>
      <div class="tl-spine"><span class="tl-dot" style="background:${sevColor[e.sev] || "var(--t3)"}"></span></div>
      <div class="tl-card">
        <div class="tl-card-hd"><span class="tl-src">${esc(e.source)}</span><span class="tl-eid mono">${esc(e.event)}</span></div>
        <div class="tl-detail">${esc(e.detail)}</div>
        <div class="tl-ents">${(e.iocs || []).map((id) => entChip(c, id)).join("")}</div>
      </div>
    </div>`;
  }).join("");
  return `<div class="tl-wrap">${rows}</div>`;
}

// ─── 2 · ATTACK CHAIN (kill-chain flow) ──────────────────────
export function renderAttackChain(c) {
  const statusCls = { confirmed: "ac-confirmed", suspected: "ac-suspected", unknown: "ac-unknown" };
  const cards = c.attackChain.map((s, i) => {
    const ents = (s.entityIds || []).join(" ");
    return `<div class="ac-node ${statusCls[s.status] || ""}" data-ents="${esc(ents)}">
      <div class="ac-stage">${esc(s.stage)}</div>
      <div class="ac-tech mono">${esc(s.technique)}</div>
      <div class="ac-title">${esc(s.title)}</div>
      <div class="ac-detail">${esc(s.detail)}</div>
      <div class="ac-status">${s.status === "confirmed" ? "✓ CONFIRMED" : s.status === "suspected" ? "◐ SUSPECTED" : "? UNKNOWN"}</div>
      ${i < c.attackChain.length - 1 ? '<div class="ac-arrow">→</div>' : ""}
    </div>`;
  }).join("");
  return `<div class="ac-wrap">${cards}</div>`;
}

// ─── 3 · ENTITY GRAPH (force-free radial, edges from evidence co-occurrence) ──
export function renderEntityGraph(c) {
  // build adjacency from evidence iocs co-occurrence
  const adj = {};
  c.entities.forEach((e) => (adj[e.id] = new Set()));
  c.evidence.forEach((ev) => {
    const ids = ev.iocs || [];
    for (let i = 0; i < ids.length; i++) for (let j = i + 1; j < ids.length; j++) {
      if (adj[ids[i]] && adj[ids[j]]) { adj[ids[i]].add(ids[j]); adj[ids[j]].add(ids[i]); }
    }
  });
  const W = 760, H = 460, cx = W / 2, cy = H / 2;
  const ents = c.entities;
  const N = ents.length;
  const R = 168;
  const pos = {};
  ents.forEach((e, i) => {
    const a = (-90 + i * (360 / N)) * Math.PI / 180;
    pos[e.id] = { x: cx + Math.cos(a) * R, y: cy + Math.sin(a) * R };
  });
  // edges
  const seen = new Set();
  let edges = "";
  ents.forEach((e) => {
    adj[e.id].forEach((to) => {
      const key = [e.id, to].sort().join("|");
      if (seen.has(key)) return; seen.add(key);
      const a = pos[e.id], b = pos[to];
      edges += `<line class="eg-edge" data-pair="${esc(e.id)} ${esc(to)}" x1="${a.x.toFixed(1)}" y1="${a.y.toFixed(1)}" x2="${b.x.toFixed(1)}" y2="${b.y.toFixed(1)}"/>`;
    });
  });
  let nodes = "";
  ents.forEach((e) => {
    const p = pos[e.id], col = RISK[e.risk] || "var(--t3)";
    nodes += `<g class="eg-node" data-ent="${esc(e.id)}" data-ents="${esc(e.id)}" transform="translate(${p.x.toFixed(1)},${p.y.toFixed(1)})">
      <circle class="eg-halo" r="30" fill="${col}" opacity="0.10"/>
      <circle class="eg-core" r="20" fill="var(--bg-2)" stroke="${col}" stroke-width="2"/>
      <g transform="translate(-9,-9) scale(0.75)" stroke="${col}" stroke-width="2" fill="none"><svg width="24" height="24" viewBox="0 0 24 24">${ENTITY_ICON[e.type] || ""}</svg></g>
      <text class="eg-label" y="38" text-anchor="middle">${esc(e.label)}</text>
      <text class="eg-sub" y="50" text-anchor="middle">${esc(e.type.toUpperCase())}</text>
    </g>`;
  });
  return `<div class="eg-wrap"><svg viewBox="0 0 ${W} ${H}" class="eg-svg" preserveAspectRatio="xMidYMid meet">
    <g class="eg-edges">${edges}</g><g class="eg-nodes">${nodes}</g></svg>
    <div class="eg-hint">Click a node to pivot · edges = artifacts seen together in evidence</div></div>`;
}

// ─── 4 · PROCESS TREE ────────────────────────────────────────
export function renderProcessTree(c) {
  function node(n, depth) {
    const cls = n.bad ? "pt-bad" : "";
    const sig = n.signed === false ? '<span class="pt-tag pt-unsigned">UNSIGNED</span>' : "";
    const tech = n.technique ? `<span class="pt-tag pt-tech">${esc(n.technique)}</span>` : "";
    const kids = (n.children || []).map((k) => node(k, depth + 1)).join("");
    return `<div class="pt-node" style="--d:${depth}">
      <div class="pt-row ${cls}">
        <span class="pt-pid mono">${n.pid ? esc(n.pid) : "•"}</span>
        <span class="pt-name mono">${esc(n.name)}</span>
        ${n.args ? `<span class="pt-args mono">${esc(n.args)}</span>` : ""}
        ${sig}${tech}
      </div>
      ${kids ? `<div class="pt-children">${kids}</div>` : ""}
    </div>`;
  }
  return `<div class="pt-wrap">${node(c.processTree, 0)}</div>`;
}

// ─── 5 · NETWORK / LATERAL MAP ───────────────────────────────
export function renderNetwork(c) {
  const net = c.network;
  const W = 760, H = 360;
  const zoneW = 230;
  // zone bands
  let bands = net.zones.map((z) => `
    <div class="nm-zone" style="left:${z.x}px;--zc:${z.color}">
      <span class="nm-zone-label">${esc(z.label)}</span>
    </div>`).join("");
  // node lookup
  const nById = {}; net.nodes.forEach((n) => (nById[n.id] = n));
  const zById = {}; net.zones.forEach((z) => (zById[z.id] = z));
  const px = (n) => zById[n.zone].x + 64;
  const py = (n) => n.y;
  // edges (svg)
  let edges = net.edges.map((e) => {
    const a = nById[e.from], b = nById[e.to];
    if (!a || !b) return "";
    const x1 = px(a) + 60, y1 = py(a) + 22, x2 = px(b), y2 = py(b) + 22;
    const mx = (x1 + x2) / 2;
    return `<path class="nm-edge ${e.malicious ? "nm-mal" : ""}" d="M${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}" data-pair="${esc(a.entity)} ${esc(b.entity)}"/>
      <text class="nm-edge-label" x="${mx}" y="${(y1 + y2) / 2 - 6}" text-anchor="middle">${esc(e.label)}</text>`;
  }).join("");
  // nodes (html)
  let nodes = net.nodes.map((n) => {
    const col = n.compromised ? "var(--red)" : "var(--cyan)";
    return `<div class="nm-node ${n.compromised ? "nm-comp" : ""}" data-ent="${esc(n.entity)}" data-ents="${esc(n.entity)}" style="left:${px(n)}px;top:${py(n)}px;--nc:${col}">
      <span class="nm-ic"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">${ENTITY_ICON[{ host: "host", ip: "ip", user: "user", file: "file" }[n.kind] || "host"]}</svg></span>
      <span class="nm-label">${esc(n.label)}</span>
      ${n.compromised ? '<span class="nm-flag">⚠</span>' : ""}
    </div>`;
  }).join("");
  return `<div class="nm-wrap" style="height:${H}px">
    <div class="nm-bands">${bands}</div>
    <svg class="nm-svg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">${edges}</svg>
    <div class="nm-nodes">${nodes}</div>
  </div>`;
}

// ─── 6 · EVIDENCE LOG (queryable table) ──────────────────────
// Every row is loggable — whether it answers an objective is the
// trainee's call. No "noise" labels, no finding markers: deciding
// what matters IS the exercise.
export function renderEvidence(c) {
  const rows = c.evidence.map((e) => {
    const ents = (e.iocs || []).join(" ");
    return `<tr class="ev-row" data-ev="${e.id}" data-ents="${esc(ents)}" data-src="${esc(e.source)}" data-host="${esc(hostLabel(c, e.host))}" data-event="${esc(e.event)}" data-time="${esc(e.time)}" data-sev="${esc(e.sev)}">
      <td class="ev-time mono">${esc(e.time)}</td>
      <td><span class="ev-src">${esc(e.source)}</span></td>
      <td class="ev-host mono">${esc(hostLabel(c, e.host))}</td>
      <td class="ev-eid mono"><span class="ev-sev" style="background:${sevColor[e.sev] || "var(--t3)"}"></span>${esc(e.event)}</td>
      <td class="ev-detail">${esc(e.detail)}</td>
      <td class="ev-act"><button class="ev-pin" data-pin="${esc(e.id)}" title="Log this evidence against an objective">◆ LOG</button></td>
    </tr>`;
  }).join("");
  const sources = [...new Set(c.evidence.map((e) => e.source))];
  const filters = `<button class="ev-filter on" data-srcq="">ALL</button>` + sources.map((s) => `<button class="ev-filter" data-srcq="${esc(s)}">${esc(s)}</button>`).join("");
  const examples = QUERY_HELP.examples.map((ex) => `<button class="ev-ex mono" data-q="${esc(ex.q)}" title="${esc(ex.note)}">${esc(ex.q)}</button>`).join("");
  return `<div class="ev-wrap">
    <div class="ev-query">
      <input class="ev-q" placeholder="Search the log…  source=Sysmon host=WKS-*  ·  4624 OR 4625  ·  -sev=c" spellcheck="false" autocomplete="off" />
      <button class="ev-help-btn" title="Query syntax">?</button>
      <span class="ev-count mono"></span>
    </div>
    <div class="ev-cheat" style="display:none">
      <span class="ev-cheat-hd">try</span>${examples}
      <span class="ev-cheat-fields mono">fields: ${QUERY_HELP.fields.join(" ")} · OR · -exclude · *</span>
    </div>
    <div class="ev-filters">${filters}</div>
    <table class="ev-table"><thead><tr><th>Time</th><th>Source</th><th>Host</th><th>Event</th><th>Detail</th><th>Log</th></tr></thead>
    <tbody>${rows}</tbody></table></div>`;
}

function hostLabel(c, hid) {
  if (!hid || hid === "—") return "—";
  const e = entityById(c, hid);
  return e ? e.label : hid;
}

// small entity chip used in timeline
function entChip(c, id) {
  const e = entityById(c, id);
  if (!e) return "";
  const col = RISK[e.risk] || "var(--t3)";
  return `<span class="ent-chip" data-ent="${esc(id)}" data-ents="${esc(id)}" style="--ec:${col}">
    <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2">${ENTITY_ICON[e.type] || ""}</svg>${esc(e.label)}</span>`;
}

// ─── ARTIFACT BROWSER (pre-parsed forensic artifacts) ───────
const ART_ICON = {
  registry: '<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0110 0v4"/>',
  pcap: '<path d="M3 12h4l3 8 4-16 3 8h4"/>',
  evtx: '<path d="M4 6h16M4 12h16M4 18h10"/>',
  file: '<path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z"/><path d="M14 2v6h6"/>',
};
const flagCls = (f) => f === "malicious" ? "art-mal" : f === "suspicious" ? "art-susp" : "art-ben";

function regTable(d) {
  return `<div class="art-hive mono">${esc(d.hive)}</div>
    <table class="art-tbl"><thead><tr><th>Subkey</th><th>Value</th><th>Data</th></tr></thead><tbody>
    ${d.rows.map((r) => `<tr class="art-row ${flagCls(r.flag)}"><td class="mono">${esc(r.key)}</td><td class="mono">${esc(r.value)}</td><td class="mono art-d">${esc(r.data)}</td></tr>`).join("")}
    </tbody></table>`;
}
function pcapTable(d) {
  return `<table class="art-tbl"><thead><tr><th>Time</th><th>Source</th><th>Dest</th><th>Proto</th><th>Bytes</th><th>Note</th></tr></thead><tbody>
    ${d.flows.map((f) => `<tr class="art-row ${flagCls(f.flag)}"><td class="mono">${esc(f.time)}</td><td class="mono">${esc(f.src)}</td><td class="mono">${esc(f.dst)}</td><td>${esc(f.proto)}</td><td class="mono">${esc(f.bytes)}</td><td>${esc(f.note)}</td></tr>`).join("")}
    </tbody></table>`;
}
function evtxTable(d) {
  return `<table class="art-tbl"><thead><tr><th>Time</th><th>Event</th><th>Description</th></tr></thead><tbody>
    ${d.rows.map((r) => `<tr class="art-row ${flagCls(r.flag)}"><td class="mono">${esc(r.time)}</td><td class="mono">${esc(r.eid)}</td><td>${esc(r.desc)}</td></tr>`).join("")}
    </tbody></table>`;
}

export function renderArtifactPreview(a, c) {
  if (!a) return "";
  const rel = (a.related || []).map((id) => {
    const ev = (c.evidence || []).find((e) => e.id === id);
    return `<button class="art-rel" data-ev="${esc(id)}">${esc(ev ? `${ev.source} ${ev.event}` : id)}</button>`;
  }).join("");
  const body = a.type === "registry" ? regTable(a.data)
    : a.type === "pcap" ? pcapTable(a.data)
    : a.type === "evtx" ? evtxTable(a.data)
    : `<pre class="art-raw">${esc(JSON.stringify(a.data, null, 2))}</pre>`;
  return `<div class="art-pv-hd"><span class="art-pv-nm">${esc(a.name)}</span></div>
    ${rel ? `<div class="art-rel-row"><span class="art-rel-lbl">corroborates</span>${rel}</div>` : ""}
    ${body}`;
}
export function renderArtifacts(c) {
  const arts = c.artifacts || [];
  if (!arts.length) return `<div class="art-empty">No forensic artifacts attached to this case.</div>`;
  const list = arts.map((a, i) => `<button class="art-item${i === 0 ? " on" : ""}" data-art="${esc(a.id)}">
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">${ART_ICON[a.type] || ART_ICON.file}</svg>
    <span class="art-nm">${esc(a.name)}</span><span class="art-ty">${esc(a.type)}</span></button>`).join("");
  return `<div class="art-wrap"><div class="art-list">${list}</div><div class="art-pv" id="artPreview">${renderArtifactPreview(arts[0], c)}</div></div>`;
}

export const DIAGRAMS = {
  timeline: { label: "Timeline", icon: '<line x1="12" y1="2" x2="12" y2="22"/><circle cx="12" cy="6" r="2"/><circle cx="12" cy="14" r="2"/>', render: renderTimeline },
  artifacts: { label: "Artifacts", icon: '<path d="M20 7L12 3 4 7m16 0l-8 4m8-4v10l-8 4m0-10L4 7m8 4v10M4 7v10l8 4"/>', render: renderArtifacts },
  attack: { label: "Attack Chain", icon: '<path d="M4 12h6m4 0h6"/><circle cx="12" cy="12" r="3"/>', render: renderAttackChain },
  graph: { label: "Entity Graph", icon: '<circle cx="5" cy="6" r="2"/><circle cx="19" cy="6" r="2"/><circle cx="12" cy="18" r="2"/><path d="M6.7 7.2l4 9M17.3 7.2l-4 9"/>', render: renderEntityGraph },
  process: { label: "Process Tree", icon: '<rect x="9" y="2" width="6" height="5"/><rect x="3" y="17" width="6" height="5"/><rect x="15" y="17" width="6" height="5"/><path d="M12 7v5M6 17v-2h12v2"/>', render: renderProcessTree },
  network: { label: "Network Map", icon: '<rect x="2" y="3" width="6" height="5"/><rect x="16" y="16" width="6" height="5"/><rect x="9" y="16" width="6" height="5"/><path d="M5 8v4h14v4M12 12v4"/>', render: renderNetwork },
  evidence: { label: "Evidence Log", icon: '<path d="M3 5h18M3 12h18M3 19h18"/>', render: renderEvidence },
};

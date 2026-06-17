// ============================================================
// SOC TRAINER v6 — Question-Driven Assessment Data
// A case is a factual event. The analyst answers a fixed
// question set; each answer is a CLAIM + the promoted timeline
// rows that prove it. This file is the GROUND TRUTH: closed
// enum taxonomies + per-class question sets + hand-authored
// answer keys keyed to real evidence row ids. No LLM asserts
// any of this — the deterministic scorer grades against it.
// ============================================================

// ─── Closed, MITRE-aligned enum taxonomies ───────────────────
// Every `enum` question references one of these by id. Lists are
// CLOSED — if the right answer isn't here, the question is wrong,
// not the taxonomy. ATT&CK technique ids are advisory labels.
export const ENUM_TAXONOMIES = {
  attack_vector: {
    label: "Initial access vector",
    options: [
      { id: "phishing_attachment", label: "Phishing — malicious attachment", attack: "T1566.001" },
      { id: "phishing_link",       label: "Phishing — malicious link",       attack: "T1566.002" },
      { id: "valid_accounts",      label: "Valid / stolen credentials",      attack: "T1078" },
      { id: "exploit_public",      label: "Exploit public-facing app",       attack: "T1190" },
      { id: "external_remote",     label: "External remote service (VPN/RDP)", attack: "T1133" },
      { id: "supply_chain",        label: "Supply-chain compromise",         attack: "T1195" },
      { id: "drive_by",            label: "Drive-by compromise",             attack: "T1189" },
      { id: "removable_media",     label: "Removable media",                 attack: "T1091" },
    ],
  },
  ransomware_deploy: {
    label: "Ransomware deployment method",
    options: [
      { id: "gpo",            label: "Group Policy (GPO)",         attack: "T1484.001" },
      { id: "psexec",         label: "PsExec / remote service",    attack: "T1569.002" },
      { id: "scheduled_task", label: "Scheduled task",             attack: "T1053.005" },
      { id: "rmm_tool",       label: "RMM / remote admin tool",    attack: "T1219" },
      { id: "smb_shares",     label: "SMB / admin shares",         attack: "T1021.002" },
      { id: "manual_dropper", label: "Hands-on dropper execution", attack: "T1204.002" },
    ],
  },
  exfil_channel: {
    label: "Exfiltration channel",
    options: [
      { id: "c2_channel",    label: "Over the C2 channel",            attack: "T1041" },
      { id: "web_cloud",     label: "Web service / cloud storage",    attack: "T1567.002" },
      { id: "personal_email",label: "Personal webmail",               attack: "T1048" },
      { id: "usb_media",     label: "USB / removable media",          attack: "T1052.001" },
      { id: "dns_tunnel",    label: "DNS tunnelling",                 attack: "T1048.001" },
      { id: "physical_print",label: "Printed / physical",             attack: "T1052" },
      { id: "none",          label: "No exfiltration occurred",       attack: "" },
    ],
  },
  insider_access: {
    label: "Insider access nature",
    options: [
      { id: "legit_misused",  label: "Legitimate access, misused",  attack: "T1078" },
      { id: "priv_escalation",label: "Escalated privileges",        attack: "T1068" },
      { id: "shared_creds",   label: "Borrowed / shared credentials", attack: "T1078.003" },
    ],
  },
  insider_exfil: {
    label: "Insider exfiltration method",
    options: [
      { id: "usb_media",     label: "USB / removable media",   attack: "T1052.001" },
      { id: "personal_email",label: "Personal webmail",        attack: "T1048" },
      { id: "cloud_upload",  label: "Personal cloud upload",   attack: "T1567.002" },
      { id: "print",         label: "Printed documents",       attack: "T1052" },
      { id: "screenshot",    label: "Screen capture / photo",  attack: "T1113" },
    ],
  },
  cloud_identity: {
    label: "Cloud identity acquisition",
    options: [
      { id: "leaked_key",    label: "Leaked access key / secret", attack: "T1552.001" },
      { id: "phished_sso",   label: "Phished SSO / federation",   attack: "T1566" },
      { id: "misconfig",     label: "Public misconfiguration",    attack: "T1580" },
      { id: "token_theft",   label: "OAuth / session token theft",attack: "T1528" },
      { id: "valid_accounts",label: "Valid cloud account",        attack: "T1078.004" },
    ],
  },
  supply_entry: {
    label: "Supply-chain entry point",
    options: [
      { id: "update_channel", label: "Compromised update channel", attack: "T1195.002" },
      { id: "build_pipeline", label: "Build / CI pipeline",        attack: "T1195.002" },
      { id: "dependency",     label: "Malicious dependency",       attack: "T1195.001" },
      { id: "vendor_access",  label: "Trusted vendor access",      attack: "T1199" },
    ],
  },
  web_vuln: {
    label: "Web vulnerability class",
    options: [
      { id: "sqli",          label: "SQL injection",            attack: "T1190" },
      { id: "deserialization",label: "Insecure deserialization", attack: "T1190" },
      { id: "file_upload",   label: "Unrestricted file upload", attack: "T1505.003" },
      { id: "auth_bypass",   label: "Authentication bypass",    attack: "T1190" },
      { id: "ssrf",          label: "Server-side request forgery", attack: "T1190" },
      { id: "rce_component", label: "Vulnerable component RCE",  attack: "T1190" },
    ],
  },
  web_impact: {
    label: "Web exploitation outcome",
    options: [
      { id: "rce",          label: "Remote code execution", attack: "T1190" },
      { id: "data_access",  label: "Data access only",      attack: "T1213" },
    ],
  },

  // ─── Tier-1 triage taxonomies (the fast verdict) ───────────
  // The three-way call every analyst makes before anything else.
  // "Benign True Positive" is first-class: the activity is real but
  // authorized — escalating it is a mistake, NOT escalating earns credit.
  triage_verdict: {
    label: "Triage verdict",
    options: [
      { id: "true_positive",        label: "True Positive — real malicious activity",          attack: "" },
      { id: "benign_true_positive", label: "Benign True Positive — real but authorized/benign", attack: "" },
      { id: "false_positive",       label: "False Positive — the alert's premise is wrong",     attack: "" },
    ],
  },
  triage_reason: {
    label: "Triage justification",
    options: [
      { id: "known_malicious_ioc",  label: "Confirmed-malicious IOC / signature match" },
      { id: "anomalous_auth",       label: "Anomalous authentication (impossible travel, rogue MFA…)" },
      { id: "unauthorized_exfil",   label: "Unauthorized data egress to an untrusted destination" },
      { id: "attacker_ttp",         label: "Behaviour matches attacker TTP (recon / lateral / persistence)" },
      { id: "sanctioned_admin",     label: "Sanctioned admin / maintenance activity" },
      { id: "authorized_scanner",   label: "Authorized vulnerability scan / pentest" },
      { id: "known_baseline",       label: "Matches known-good baseline / expected process" },
      { id: "rule_misfire",         label: "Detection rule / log parser misfire" },
      { id: "false_correlation",    label: "False correlation (e.g. stale threat-intel label)" },
    ],
  },
};

// ─── ATT&CK tactics the analyst assigns when promoting a row ──
// (used by promote-to-timeline; the attack chain is DERIVED from
//  the sequence of tactics the analyst tags, not given.)
export const ATTACK_TACTICS = [
  { id: "initial_access",   label: "Initial Access" },
  { id: "execution",        label: "Execution" },
  { id: "persistence",      label: "Persistence" },
  { id: "priv_esc",         label: "Privilege Escalation" },
  { id: "defense_evasion",  label: "Defense Evasion" },
  { id: "credential_access",label: "Credential Access" },
  { id: "discovery",        label: "Discovery" },
  { id: "lateral_movement", label: "Lateral Movement" },
  { id: "collection",       label: "Collection" },
  { id: "command_control",  label: "Command & Control" },
  { id: "exfiltration",     label: "Exfiltration" },
  { id: "impact",           label: "Impact" },
];

// ─── Disciplines the skill radar rolls up to ─────────────────
export const DISCIPLINES = {
  initial_access: "Initial Access",
  execution:      "Execution / Lateral",
  persistence:    "Persistence",
  scope:          "Scope",
  exfil:          "Exfiltration",
  impact:         "Impact",
  triage:         "Triage / Verdict",
};

// ─── Shared 5-question spine (asked in every case) ───────────
// `key` here is per-case; the spine only defines prompts/types.
const SPINE = [
  { id: "S1", prompt: "How did the attacker get in?", sub: "Initial access vector", type: "enum",   taxonomy: "attack_vector", evidence: "required", discipline: "initial_access" },
  { id: "S2", prompt: "When did the compromise actually begin?", sub: "Dwell vs. detection — first malicious action", type: "timestamp", evidence: "required", discipline: "initial_access" },
  { id: "S3", prompt: "What did they do once inside?", sub: "Reconstruct the sequence of actions", type: "chain", evidence: "required", discipline: "execution" },
  { id: "S4", prompt: "What systems, accounts and data were touched?", sub: "Blast radius", type: "multi-entity", evidence: "required", discipline: "scope" },
  { id: "S5", prompt: "Are they still in / how would they return?", sub: "Persistence mechanisms", type: "multi-entity", evidence: "required", discipline: "persistence" },
];

// ─── Per-class specialisation questions ──────────────────────
// Composite spec questions ("ynx + entity") are modelled as two
// linked, single-typed questions (e.g. A4 ynx + A4b entity) so the
// deterministic grader stays single-type per card.
const CLASS_QUESTIONS = {
  ransomware: [
    { id: "R1", prompt: "Was data exfiltrated before encryption?", sub: "Double-extortion check", type: "ynx", evidence: "required", discipline: "exfil" },
    { id: "R2", prompt: "How was the ransomware deployed across hosts?", sub: "Deployment method", type: "enum", taxonomy: "ransomware_deploy", evidence: "required", discipline: "execution" },
    { id: "R3", prompt: "Which systems were encrypted / impacted?", sub: "Impacted hosts", type: "multi-entity", evidence: "required", discipline: "impact" },
    { id: "R4", prompt: "Was backup / shadow-copy deletion attempted?", sub: "Recovery inhibition", type: "ynx", evidence: "required", discipline: "impact" },
    { id: "R5", prompt: "Trace the lateral path from entry to the impacted hosts.", sub: "Entry → impact", type: "chain", evidence: "required", discipline: "scope" },
  ],
  apt: [
    { id: "A1", prompt: "What C2 infrastructure was used?", sub: "Command-and-control channel", type: "entity", evidence: "required", discipline: "execution" },
    { id: "A2", prompt: "Reconstruct the privilege-escalation / lateral-movement path.", sub: "Cred access → lateral", type: "chain", evidence: "required", discipline: "scope" },
    { id: "A3", prompt: "What data or systems were the actual target?", sub: "Objective, not just transit", type: "multi-entity", evidence: "required", discipline: "scope" },
    { id: "A4", prompt: "Did data leave the environment?", sub: "Exfiltration occurred?", type: "ynx", evidence: "required", discipline: "exfil" },
    { id: "A4b", prompt: "By what channel / to what infrastructure did it leave?", sub: "Exfil channel", type: "entity", evidence: "required", discipline: "exfil" },
  ],
};

// ─── Ground-truth ANSWER KEYS (hand-authored per case) ───────
// row ids reference case-data.js evidence rows. red_herrings are
// the trap rows (e16 jumpbox, e17 Akamai backup) plus benign noise.
const RANSOMWARE_KEY = {
  S1: { claim: "phishing_attachment", supporting: ["e1", "e2", "e3"], redHerrings: ["e16"] },
  S2: { claim: "03:11:20", toleranceSec: 360, supporting: ["e2", "e1", "e3"], redHerrings: ["e15"] }, // foothold at first execution; detection was 09:15
  S3: { claim: ["e2", "e7", "e10", "e11", "e13"], supporting: ["e2", "e7", "e10", "e11", "e13"], redHerrings: ["e16", "e17"] },
  S4: { claim: ["wks", "filesrv", "findb", "svcbackup", "rivera"], supporting: ["e7", "e9", "e10", "e11", "e14"], redHerrings: ["e16", "e17"], decoyEntities: ["dc"] },
  S5: { claim: ["runkey", "dropper"], supporting: ["e5", "e6"], redHerrings: [] },
  R1: { claim: "yes", supporting: ["e11"], redHerrings: ["e17"] },          // 2.4GB out 09:02, before staging 09:14; Akamai backup is the decoy
  R2: { claim: "smb_shares", supporting: ["e14", "e10"], redHerrings: [] },  // unsigned proc writing to 32 SMB shares
  R3: { claim: ["findb", "filesrv"], supporting: ["e13", "e14"], redHerrings: ["e17"], decoyEntities: ["dc", "wks"] },
  R4: { claim: "yes", supporting: ["e13"], redHerrings: [] },               // vssadmin delete shadows
  R5: { claim: ["e2", "e7", "e9", "e10"], supporting: ["e2", "e7", "e9", "e10"], redHerrings: ["e16"] },
};

// ─── APT key (Operation SILENT QUILL, 23-day dwell) ──────────
// The whole point is dwell-vs-detection: the answer to "when did it
// begin" is Day 1 (e1), NOT the Day 23 alert (e18). Decoys: e8 noise,
// e11 sanctioned RDP from the jump box, e15 the legit Azure backup.
const APT_KEY = {
  S1: { claim: "exploit_public", supporting: ["e1", "e2"], redHerrings: [] },
  S2: { claim: "Day 1 02:14:30", toleranceSec: 1800, supporting: ["e1"], redHerrings: ["e18"] },
  S3: { claim: ["e1", "e3", "e4", "e5", "e9", "e12", "e14", "e17"], supporting: ["e1", "e3", "e4", "e5", "e9", "e12", "e14", "e17"], redHerrings: ["e11", "e15"] },
  S4: { claim: ["vpnfw", "hrws", "dc", "app", "fileeng", "svc"], supporting: ["e1", "e3", "e12", "e13", "e14"], redHerrings: ["e11", "e15"], decoyEntities: ["jumpbox", "itadmin"] },
  S5: { claim: ["wmi", "task", "implant"], supporting: ["e2", "e5", "e7"], redHerrings: [] },
  A1: { claim: "c2", supporting: ["e6", "e17"], redHerrings: [] },
  A2: { claim: ["e9", "e10", "e12", "e13"], supporting: ["e9", "e10", "e12", "e13"], redHerrings: ["e11"] },
  A3: { claim: ["fileeng", "archive"], supporting: ["e14", "e16"], redHerrings: [], decoyEntities: ["dc", "hrws"] },
  A4: { claim: "yes", supporting: ["e17"], redHerrings: ["e15"] },
  A4b: { claim: "c2", supporting: ["e17"], redHerrings: [] },
};

// ─── Tier-1 TRIAGE: the fast verdict (presentation difficulty axis) ──
// A triage case opens as a single alert. The analyst makes the call —
// no reconstruction. Same deterministic scorer, tiny question set.
const TRIAGE_SPINE = [
  { id: "TG1", prompt: "What is your verdict on this alert?", sub: "True / Benign True / False Positive", type: "enum", taxonomy: "triage_verdict", evidence: "required", discipline: "triage" },
  { id: "TG2", prompt: "What is the primary justification?", sub: "The reason that decides the call", type: "enum", taxonomy: "triage_reason", evidence: "required", discipline: "triage" },
  { id: "TG3", prompt: "Which entity is the subject of your verdict?", sub: "The host / account / IP the call is about", type: "entity", evidence: "required", discipline: "triage" },
];

// Per-case triage keys (row ids reference the triage boards in triage-data.js)
const TRIAGE_KEYS = {
  // TP — account takeover: impossible travel + rogue MFA + forwarding rule
  triage_identity: {
    TG1: { claim: "true_positive",  supporting: ["e2", "e3", "e4"], redHerrings: ["e1", "e5"] },
    TG2: { claim: "anomalous_auth", supporting: ["e2", "e3"],       redHerrings: ["e1"] },
    TG3: { claim: "mchen",          supporting: ["e2", "e3", "e4"], redHerrings: [] },
  },
  // BENIGN TP — authorized vulnerability scanner lighting up the IDS
  triage_scan: {
    TG1: { claim: "benign_true_positive", supporting: ["e3", "e4", "e5"], redHerrings: ["e1", "e2"] },
    TG2: { claim: "authorized_scanner",   supporting: ["e3", "e4"],       redHerrings: [] },
    TG3: { claim: "scanner",              supporting: ["e3", "e4"],       redHerrings: [] },
  },
  // FALSE POSITIVE — EDR signature misfire; no credential dumping ever happened
  triage_intel: {
    TG1: { claim: "false_positive", supporting: ["e3", "e4"], redHerrings: ["e1"] },
    TG2: { claim: "rule_misfire",   supporting: ["e4", "e3"], redHerrings: [] },
    TG3: { claim: "wks",            supporting: ["e3"],       redHerrings: [] },
  },
};

// ─── Tier-2 ENRICHMENT: extract IOCs, cross-reference, then decide ──
// The new mechanic: free-text IOC extraction graded by normalised exact
// match (recall, not recognition). Benign IOCs typed as malicious hurt —
// so you must enrich (the inspector's simulated VT) before you trust one.
const ENRICH_SPINE = [
  { id: "EN1", prompt: "Which indicators are confirmed malicious?", sub: "Type each IP / domain / hash — enrich before you trust it", type: "ioc", evidence: "required", discipline: "scope" },
  { id: "EN2", prompt: "What is your verdict on this alert?", sub: "After enrichment", type: "enum", taxonomy: "triage_verdict", evidence: "required", discipline: "triage" },
  { id: "EN3", prompt: "Which host is compromised?", sub: "The entity to action", type: "entity", evidence: "required", discipline: "scope" },
];
const DROPPER_SHA = "a3f5c9b1e2d8740c9b2f1a6e4d3c8b7a0f9e2d1c6b5a4938271605f4e3d2c1b0";
const ENRICH_KEYS = {
  enrich_proxy: {
    EN1: {
      claim: ["cdn-telemetry-sync[.]xyz", "45.137.21.9", DROPPER_SHA],
      supporting: ["e1", "e2", "e3"], redHerrings: ["e4", "e5", "e7"],
      decoyIocs: ["23.56.111.40", "updates-corp.com", "5d41402abc4b2a76b9719d911017c592"],
    },
    EN2: { claim: "true_positive", supporting: ["e2", "e3", "e6"], redHerrings: ["e4", "e5", "e7"] },
    EN3: { claim: "wks", supporting: ["e1", "e6"], redHerrings: [] },
  },
};

// ─── Insider threat: no break-in, so the spine is reframed ───
// (S1/S2 → "when did behaviour diverge"; the rest pivot to
//  authorization, intent and exfiltration.) Custom question list.
const INSIDER_QUESTIONS = [
  { id: "I1",  prompt: "Which account is the insider?", sub: "The actor — not a colleague doing routine work", type: "entity", evidence: "required", discipline: "initial_access" },
  { id: "IS2", prompt: "When did the first unauthorized access occur?", sub: "Behaviour divergence vs. detection", type: "timestamp", evidence: "required", discipline: "initial_access" },
  { id: "I3",  prompt: "Was access legitimate-but-misused, or did they escalate privileges?", sub: "Nature of the access", type: "enum", taxonomy: "insider_access", evidence: "required", discipline: "execution" },
  { id: "I2",  prompt: "What did they access outside their legitimate role?", sub: "Out-of-role data only", type: "multi-entity", evidence: "required", discipline: "scope" },
  { id: "IX",  prompt: "Reconstruct the staging-to-exfiltration sequence.", sub: "Stage → archive → exfil", type: "chain", evidence: "required", discipline: "exfil" },
  { id: "I4",  prompt: "Method of exfiltration?", sub: "The channel the data actually left by", type: "enum", taxonomy: "insider_exfil", evidence: "required", discipline: "exfil" },
  { id: "I5",  prompt: "What volume of data left? (GB)", sub: "Total exfiltrated volume", type: "value", evidence: "required", discipline: "exfil" },
  { id: "I5b", prompt: "Which data left?", sub: "Every dataset in the archive", type: "multi-entity", evidence: "required", discipline: "scope" },
  { id: "I6",  prompt: "What indicates premeditation?", sub: "Staging, off-hours, searches", type: "multi-entity", evidence: "optional", discipline: "persistence" },
];
const INSIDER_KEY = {
  I1:  { claim: "user", supporting: ["e5", "e6", "e11"], redHerrings: ["e3"] },                 // e3 = colleague decoy
  IS2: { claim: "Day 3 19:40:00", toleranceSec: 1800, supporting: ["e5"], redHerrings: ["e15"] }, // detection (e15) is the decoy
  I3:  { claim: "legit_misused", supporting: ["e4"], redHerrings: [] },                           // over-permissioned, no escalation
  I2:  { claim: ["hrshare", "mashare"], supporting: ["e5", "e6"], redHerrings: ["e3"], decoyEntities: ["share"] }, // share = in-role
  IX:  { claim: ["e8", "e9", "e11"], supporting: ["e8", "e9", "e11"], redHerrings: ["e12", "e13"] },
  I4:  { claim: "cloud_upload", supporting: ["e11"], redHerrings: ["e2", "e12", "e13"] },          // USB / print / email decoys
  I5:  { claim: "1.8 GB", supporting: ["e11"], redHerrings: [] },
  I5b: { claim: ["share", "hrshare", "mashare"], supporting: ["e8", "e11"], redHerrings: [], decoyEntities: [] },
  I6:  { claim: ["search", "archive"], supporting: ["e1", "e8"], redHerrings: [], decoyEntities: [] },
};

// ─── Assembled question sets per class ───────────────────────
// Each entry: ordered question definitions with their key merged in.
function assemble(classId, classQs, key) {
  const all = [...SPINE, ...classQs];
  return all.map((q) => ({ ...q, key: key[q.id] || null })).filter((q) => q.key);
}
// for classes whose questions don't use the shared attacker-framed spine
function assembleList(qs, key) {
  return qs.map((q) => ({ ...q, key: key[q.id] || null })).filter((q) => q.key);
}
function assembleTriage(key) {
  return TRIAGE_SPINE.map((q) => ({ ...q, key: key[q.id] || null })).filter((q) => q.key);
}
function assembleEnrich(key) {
  return ENRICH_SPINE.map((q) => ({ ...q, key: key[q.id] || null })).filter((q) => q.key);
}

export const ASSESSMENTS = {
  ransomware: {
    event: "At 09:15 today, CrowdStrike Falcon raised a critical alert on FIN-DB-03: vssadmin had wiped every shadow copy and an unsigned process was writing encrypted blobs to 32 SMB shares. This is a confirmed ransomware detonation. Your job is to reconstruct what already happened — how they got in, what they took, and how far they reached.",
    questions: assemble("ransomware", CLASS_QUESTIONS.ransomware, RANSOMWARE_KEY),
    decisions: [
      { id: "D1", at: 60, prompt: "The CFO wants the first 30-minute update. You've confirmed the phishing entry but not yet whether data left. What do you send?", options: [
        { id: "a", label: "Preliminary update: confirmed ransomware, scope still being established", consequence: "Honest and timely — sets expectations without overcommitting to facts you haven't verified.", judgment: 0.9 },
        { id: "b", label: "Say nothing until you've confirmed whether data was exfiltrated", consequence: "Leadership is left blind during a live incident for another 30 minutes — poor stakeholder management.", judgment: 0.4 },
        { id: "c", label: "Wipe and reimage WKS-RIVERA immediately to stop the spread", consequence: "A legal hold forbids wipe-before-preservation — you've destroyed evidence and tipped your hand.", judgment: 0.05 } ] },
      { id: "D2", at: 150, prompt: "You spot a 2.4 GB outbound transfer from FIN-DB-03 to the C2 minutes before the encryption staging. Payday runs in 18 hours. Containment call?", options: [
        { id: "a", label: "Image the disk, then isolate FIN-DB-03 and block the C2 at the perimeter", consequence: "Right call — stops exfil and spread while preserving evidence under the legal hold.", judgment: 0.95 },
        { id: "b", label: "Pull the network on every server to be safe", consequence: "Over-containment halts payroll 18h before payday with no triage — disproportionate to the confirmed scope.", judgment: 0.3 },
        { id: "c", label: "Keep watching to collect more intel before acting", consequence: "Exfil is active and encryption is imminent — watching now loses both data and systems.", judgment: 0.1 } ] },
    ],
  },
  apt: {
    event: "On Day 23, Microsoft Sentinel flagged an anomalous WMI event subscription on HR-WS-114. Triage confirms a nation-state actor has been resident for weeks and that 4.1 GB of project AURORA engineering schematics already left the building. The alert is the END of the story, not the start. Reconstruct the full intrusion — where it actually began, how they moved, what they took, and how it got out.",
    questions: assemble("apt", CLASS_QUESTIONS.apt, APT_KEY),
    decisions: [
      { id: "D1", at: 60, prompt: "You've found the WMI persistence and svc-backup authenticating to the DC. You're mid-SOC2-audit — pulling prod hosts triggers a disclosure. The actor has 3-week dwell. Next move?", options: [
        { id: "a", label: "Quietly map the full footprint and prep a coordinated eviction before touching anything", consequence: "Correct for a resident nation-state actor — premature action tips them off and they re-enter through a path you haven't found.", judgment: 0.9 },
        { id: "b", label: "Isolate DC-02 right now", consequence: "Isolating one host tips the actor off while leaving the appliance webshell and second persistence intact — they'll simply return.", judgment: 0.35 },
        { id: "c", label: "Open a P1 and pull every suspect host immediately", consequence: "Triggers the audit disclosure and burns your visibility before you've scoped the intrusion — premature.", judgment: 0.15 } ] },
      { id: "D2", at: 150, prompt: "You confirm the 4.1 GB archive already left over the DNS channel. You've now mapped two persistence mechanisms plus the appliance webshell. Eviction call?", options: [
        { id: "a", label: "Stage a simultaneous takedown of all persistence + the appliance, then rotate svc-backup", consequence: "Right — a resident actor with multiple footholds must be evicted all at once or they recover.", judgment: 0.95 },
        { id: "b", label: "Kill the WMI consumer now to cut them off", consequence: "They still hold the scheduled task and the gateway webshell — you've alerted them and they persist.", judgment: 0.3 },
        { id: "c", label: "Keep monitoring to learn their objectives", consequence: "The objective is already met — schematics are gone. Continued monitoring just extends the exposure.", judgment: 0.15 } ] },
    ],
  },
  insider: {
    event: "DLP raised INC-7741 after j.okafor — a financial analyst on his last week — uploaded a 1.8 GB archive to a personal Google Drive at 23:47. There was no break-in. Reconstruct what he accessed outside his role, how the data left, and what shows this was premeditated rather than a careless mistake.",
    questions: assembleList(INSIDER_QUESTIONS, INSIDER_KEY),
    decisions: [
      { id: "D1", at: 60, prompt: "You've confirmed out-of-role access to HR and M&A data and a 1.8 GB upload to a personal cloud. The employee is still active and on-site until Friday. First action?", options: [
        { id: "a", label: "Preserve evidence and loop in HR and Legal before any account action", consequence: "Correct — insider cases carry wrongful-termination risk; HR/Legal own the action and chain of custody must hold.", judgment: 0.95 },
        { id: "b", label: "Disable j.okafor's account immediately", consequence: "Tips him off, may be premature without HR/Legal, and risks the chain of custody — act through process, not reflex.", judgment: 0.35 },
        { id: "c", label: "Confront the employee directly about the upload", consequence: "Destroys the investigation and creates an HR/legal liability — never confront before Legal is engaged.", judgment: 0.05 } ] },
    ],
  },

  // ─── Tier-1 triage alerts (make the call; don't reconstruct) ──
  triage_identity: {
    kind: "triage",
    event: "Okta fired 'Impossible Travel' on m.chen — a Boston login at 08:00 and a Lagos login four minutes later, followed by a new MFA device and a mailbox forwarding rule. Make the call: is this a real takeover, authorized, or a false alarm? Cite the rows that decide it.",
    questions: assembleTriage(TRIAGE_KEYS.triage_identity),
  },
  triage_scan: {
    kind: "triage",
    event: "The IDS raised 4,300 'port scan' and 'failed authentication' alerts across 10.20.0.0/16, all sourced from 10.20.50.9 in twenty minutes. Looks like an internal attacker sweeping the network. Make the call before you wake the on-call.",
    questions: assembleTriage(TRIAGE_KEYS.triage_scan),
  },
  triage_intel: {
    kind: "triage",
    event: "EDR raised a critical 'Mimikatz / LSASS credential-dumping' alert on WKS-ENG-12 (user d.park). Before you isolate the host and force-reset every credential that touched it, confirm the detection is real.",
    questions: assembleTriage(TRIAGE_KEYS.triage_intel),
  },

  // ─── Tier-2 enrichment (extract IOCs, cross-reference, decide) ──
  enrich_proxy: {
    kind: "enrichment",
    event: "The proxy flagged WKS-MKT-19 (j.flores) making periodic POSTs to external domains, plus a downloaded executable and a spread of outbound IPs. Some of these indicators are malicious, some are routine. Extract them, enrich each one (the inspector runs a reputation lookup), then call it.",
    questions: assembleEnrich(ENRICH_KEYS.enrich_proxy),
  },
};

// ─── True ATT&CK tactic per evidence row (for the promote-time
//     "found it, misread it" diagnostic). Benign rows = null. ──
export const ROW_TACTICS = {
  ransomware: {
    e1: "initial_access", e2: "execution", e3: "execution", e4: "command_control",
    e5: "persistence", e6: "persistence", e7: "credential_access", e8: "discovery",
    e9: "lateral_movement", e10: "lateral_movement", e11: "exfiltration",
    e12: "defense_evasion", e13: "impact", e14: "impact", e15: null,
    e16: null, e17: null,
  },
  apt: {
    e1: "initial_access", e2: "persistence", e3: "lateral_movement", e4: "execution",
    e5: "persistence", e6: "command_control", e7: "persistence", e8: null,
    e9: "credential_access", e10: "discovery", e11: null, e12: "lateral_movement",
    e13: "lateral_movement", e14: "collection", e15: null, e16: "collection",
    e17: "exfiltration", e18: null,
  },
  insider: {
    e1: "discovery", e2: null, e3: null, e4: null, e5: "collection",
    e6: "collection", e7: null, e8: "collection", e9: "collection",
    e10: "collection", e11: "exfiltration", e12: null, e13: null,
    e14: null, e15: null,
  },
};

// quick lookup used by the UI + scorer
export function assessmentFor(categoryId) {
  return ASSESSMENTS[categoryId] || null;
}
export function rowTactics(categoryId) {
  return ROW_TACTICS[categoryId] || {};
}
export function enumOptions(taxId) {
  return ENUM_TAXONOMIES[taxId]?.options || [];
}

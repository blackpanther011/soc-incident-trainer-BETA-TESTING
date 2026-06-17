# SOC Trainer — Incident Command

**An AI-powered incident-response range for cybersecurity analysts.** Generate hyper-realistic SOC incidents, work them in a war-room console, and get brutally honest AI evaluation against NIST SP 800-61 and MITRE ATT&CK — entirely in the browser, no backend required.

> Runs instantly in **Demo Mode** with zero setup. Add a free API key for live AI generation and grading.

---

## Why this exists

Most IR practice tools are either too theoretical (textbooks) or too expensive (enterprise cyber ranges). SOC Trainer sits in the middle: realistic, adaptive incidents with real IOCs, Event IDs, ATT&CK techniques and genuine business constraints — the kind of tradeoffs that make decisions *hard* — wrapped in an interface that feels like a real security operations console.

It's a single-page app. No build step, no framework, no server.

---

## Highlights

- **Three-stage operator flow** — Mission Setup → Analyze & Respond → Evaluation, modelled on a real incident lifecycle.
- **War-room console UI** — live severity gauge, dual incident clock (elapsed + countdown to a business deadline), auto-tracking response objectives, and a live activity log.
- **Five engagement modes** — Incident Response, Threat Hunt, Forensics, Executive Brief, and CTF Hunt — each with its own writing guide, template, and evaluation rubric.
- **Gamified progression** — XP, seven analyst ranks, streaks, and a **skill radar** that charts your average score per mode so you can see exactly what to train next.
- **Demo Mode** — six baked incidents and an adaptive keyword-scored evaluator let the entire flow run with no API key.
- **Bring-your-own-AI** — drop in a free Groq, Gemini, or OpenAI key for live scenario generation and word-by-word grading.
- **Live threat intel** — add a free VirusTotal key to run real IOC lookups (IP / domain / hash) on board entities, right from the inspector — no backend, no proxy.
- **Operator profiles** — optional local login/register keeps each analyst's XP, ranks, and history separate on a shared machine.
- **Local-first** — XP, ranks, and full session history persist in `localStorage`. Nothing leaves your machine except the direct call to your chosen AI provider.

---

## The flow

| Stage | What happens |
|---|---|
| **01 · Mission Setup** | Choose a threat tier (Junior → Nation-State), an incident class, and your access mode. An operator dossier shows your rank, XP, stats, skill radar, and recent operations. |
| **02 · Analyze & Respond** | The incident goes live. Read the intel feed (alert, process tree, IOCs, ATT&CK mapping, business constraints), pick an engagement mode, and draft your response in a console editor. A severity gauge, countdown clock, objectives checklist, and activity log keep the pressure on. |
| **03 · Evaluation** | Transmit for grading. An animated score gauge, verdict, and XP award land alongside the commander's evaluation — strengths, critical failures, missing actions, and "the one thing that would have gotten you fired." |

---

## Quick start — three deployment tiers, one codebase

### Tier 1 · Static (personal, free hosting)
No server, no keys. Because the app uses ES modules, serve it over HTTP rather than opening the file directly:

```bash
git clone https://github.com/blackpanther011/soc-trainer.git
cd soc-trainer
npx serve .                        # or: python3 -m http.server 8080
```

Demo Mode runs baked scenarios end-to-end. Paste a free **Groq** key (or Gemini/OpenAI) on the Setup screen for live generation/grading, and a **VirusTotal** key for live IOC lookups — keys stay in the browser tab. Deploys free to **GitHub Pages** (Settings → Pages → `main`, root `/`).

### Tier 2 · Managed server (personal or team)
A zero-dependency Node server (Node ≥ 22.5, **no `npm install` needed**) adds real accounts, server-held keys, server-side Groq grading, dynamic AI-generated evidence boards seeded with **real threat intel** (CISA KEV + ThreatFox/OTX IOCs), a cached VirusTotal proxy, and a team leaderboard:

```bash
cp .env.example .env               # add GROQ_API_KEY (and optionally VT/OTX/ThreatFox)
npm start                          # → http://localhost:8090
```

The first account registered becomes **admin**. Set `ALLOW_REGISTER=false` after your team signs up. SQLite state lives in `./data`.

### Tier 3 · Company (Docker)
```bash
docker build -t soc-trainer .
docker run -d -p 8090:8090 --env-file .env -v soc_data:/app/data soc-trainer
```

Put it behind your reverse proxy with TLS; session cookies pick up `Secure` automatically via `X-Forwarded-Proto`. Server security: scrypt password hashing, hashed session tokens, HttpOnly/SameSite=Strict cookies, per-IP login throttling, per-user API rate limits, and a static-file denylist for `server/`, `data/`, and `.env`.

> The frontend auto-detects the server via `/api/health` — the same files work in all three tiers with zero configuration.

---

## Project structure

```
soc-trainer/
├── index.html     # App shell — three stages, top HUD, all markup
├── theme.css      # "Incident Command" design system (HUD + SIEM density)
├── app.js         # Core logic: stage flow, gauges, XP/ranks, skill radar, state
├── demo.js        # No-key engine: baked scenarios + adaptive evaluation
├── prompts.js     # Prompt engineering — shared by browser AND server
├── api.js         # Client AI layer — auto-detect, timeouts, retries, typed errors
├── backend.js     # Managed-server bridge: detection + API wrapper
├── scoring.js     # Composite triage score: accuracy 60% · coverage 25% · speed 15%
├── intel.js       # VirusTotal IOC lookups (server proxy first, BYO key fallback)
├── auth.js        # Operator auth — server accounts when managed, local PBKDF2 otherwise
├── security.js    # Input validation, rate limiting, markdown sanitization
├── extras.css     # Auth modal, score breakdown, leaderboard, raw log viewer
├── server/        # Zero-dependency Node backend (managed tier)
│   ├── index.js   #   HTTP server, routing, static files, security headers
│   ├── db.js      #   node:sqlite schema (users/sessions/attempts/scenarios/cache)
│   ├── auth.js    #   scrypt accounts, hashed session tokens, throttling
│   ├── ai.js      #   Groq engine — retry/backoff, JSON mode
│   ├── casegen.js #   dynamic incident + evidence-board generator with validator
│   └── intel.js   #   CISA KEV / ThreatFox / OTX seeds + cached VT proxy
├── .env.example   # All server keys documented (every one optional)
├── Dockerfile     # Company deployment
└── README.md
```

The modules are deliberately decoupled:

- **Swap the AI provider** → edit `api.js` only (one `PROVIDER` constant).
- **Tune scenario or grading quality** → edit `prompts.js` only.
- **Adjust the look** → edit `theme.css` (all design tokens are CSS custom properties).
- **Add UI / mechanics** → `app.js` + `index.html`.

---

## Design

The interface is a deliberate aesthetic: a tense, cinematic **war-room HUD** (atmospheric glow, scanlines, corner brackets, a sweeping radar gauge) grounded by the **data density of a real SIEM** (IOC tables, ATT&CK mapping, a streaming activity log). The palette is ops-coded — cyan for the operator, orange for live threat, green for confirmed/safe, red for critical — and the type system pairs Chakra Petch (HUD), IBM Plex Sans (UI), and JetBrains Mono (data). Every color, font, and spacing value is a CSS variable in `theme.css`.

---

## Prompt engineering

**Scenario generation** forces the model to emit real observable data (never placeholders), difficulty-scaled complexity, business constraints that create genuine tradeoffs, occasional red herrings, and a MITRE ATT&CK ID for every behaviour.

**Evaluation** grades against NIST SP 800-61 with a fixed rubric:

| Score | Meaning |
|---|---|
| 9–10 | All phases covered, specific, proactive hunting |
| 7–8  | Solid with minor gaps |
| 5–6  | Core phases present but vague |
| 3–4  | Significant gaps — would likely fail containment |
| 1–2  | Dangerous — would destroy evidence or tip off the attacker |

In Demo Mode, `demo.js` approximates this with per-mode keyword coverage, structure and length signals, and a difficulty penalty — so feedback feels real without an API call.

---

## Switching AI provider

`api.js` exposes a single function — `callAPI(apiKey, systemPrompt, userMessage) → Promise<string>` — and supports `groq`, `gemini`, and `openai` out of the box. Change the `PROVIDER` constant at the top of the file to switch. Adding another provider is a single `fetch` wrapper following the same signature.

---

## Security notes

- AI output is rendered through a Markdown parser and **sanitized with DOMPurify** before it touches the DOM.
- A **Content-Security-Policy** restricts network connections to the supported AI endpoints only.
- Inputs are validated and lightly rate-limited (`security.js`).
- Your API key lives in memory for the tab session — it is never persisted or sent anywhere except your chosen provider.
- Operator profiles are **local-only**: passcodes are PBKDF2-hashed (210k iterations, Web Crypto) and never leave the browser. They separate training progress between people sharing a machine — they are *not* real authentication; a multi-user deployment needs a backend.

---

## Tech

Vanilla **HTML / CSS / JavaScript (ES modules)** — no framework, no build. External libraries are limited to [marked](https://github.com/markedjs/marked) (Markdown) and [DOMPurify](https://github.com/cure53/DOMPurify) (sanitization), loaded from a CDN.

---

## Roadmap

- Hint-costs-XP and time-bonus mechanics for sharper pressure
- Achievement badges (first 9+, clear all classes, APT survivor)
- First-run mission brief overlay
- Offline local-LLM mode (Ollama)

---

## License

MIT — use, fork, and deploy freely.

---

*Built as a portfolio piece demonstrating AI-integrated application development, prompt engineering, and frontend/UX engineering.*

# Graph Report - .  (2026-06-17)

## Corpus Check
- cluster-only mode — file stats not available

## Summary
- 403 nodes · 728 edges · 17 communities (15 shown, 2 thin omitted)
- Extraction: 98% EXTRACTED · 2% INFERRED · 0% AMBIGUOUS · INFERRED: 12 edges (avg confidence: 0.86)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- [[_COMMUNITY_Community 0|Community 0]]
- [[_COMMUNITY_Community 1|Community 1]]
- [[_COMMUNITY_Community 2|Community 2]]
- [[_COMMUNITY_Community 3|Community 3]]
- [[_COMMUNITY_Community 4|Community 4]]
- [[_COMMUNITY_Community 5|Community 5]]
- [[_COMMUNITY_Community 6|Community 6]]
- [[_COMMUNITY_Community 7|Community 7]]
- [[_COMMUNITY_Community 8|Community 8]]
- [[_COMMUNITY_Community 9|Community 9]]
- [[_COMMUNITY_Community 10|Community 10]]
- [[_COMMUNITY_Community 11|Community 11]]
- [[_COMMUNITY_Community 12|Community 12]]
- [[_COMMUNITY_Community 13|Community 13]]
- [[_COMMUNITY_Community 14|Community 14]]
- [[_COMMUNITY_Community 15|Community 15]]

## God Nodes (most connected - your core abstractions)
1. `$()` - 29 edges
2. `submitAssessment()` - 18 edges
3. `submitCapstone()` - 14 edges
4. `loadHistoryEntry()` - 12 edges
5. `escapeHTML()` - 12 edges
6. `init()` - 11 edges
7. `now()` - 10 edges
8. `toast()` - 8 edges
9. `renderRadar()` - 8 edges
10. `proceedToRespond()` - 8 edges

## Surprising Connections (you probably didn't know these)
- `submitAssessment()` --calls--> `scoreMethodology()`  [EXTRACTED]
  app.js → activity.js
- `submitCapstone()` --calls--> `callAPI()`  [EXTRACTED]
  app.js → api.js
- `rowChip()` --calls--> `escapeHTML()`  [EXTRACTED]
  app.js → security.js
- `submitAssessment()` --calls--> `gradeAssessment()`  [EXTRACTED]
  app.js → assessment.js
- `submitAssessment()` --calls--> `tacticDiagnostic()`  [EXTRACTED]
  app.js → assessment.js

## Import Cycles
- None detected.

## Communities (17 total, 2 thin omitted)

### Community 0 - "Community 0"
Cohesion: 0.06
Nodes (72): addHistory(), animateScore(), $(), assessmentResultsMarkdown(), awardXP(), buildCapstoneFindings(), buildModeGrid(), claimToText() (+64 more)

### Community 1 - "Community 1"
Cohesion: 0.05
Nodes (42): apt, CASES_EXTRA, cloud, insider, supply_chain, web, CASES, ENTITY_ICON (+34 more)

### Community 2 - "Community 2"
Cohesion: 0.06
Nodes (31): Activity, scoreMethodology(), renderRadar(), APT_KEY, assessmentFor(), ASSESSMENTS, ATTACK_TACTICS, CLASS_QUESTIONS (+23 more)

### Community 3 - "Community 3"
Cohesion: 0.12
Nodes (34): createSession(), createUser(), destroySession(), getUser(), hashPassword(), httpErr(), loginHits, publicUser() (+26 more)

### Community 4 - "Community 4"
Cohesion: 0.06
Nodes (21): Auth, b64(), hashPasscode(), Backend, cache, Intel, VT_API, VT_GUI (+13 more)

### Community 5 - "Community 5"
Cohesion: 0.08
Nodes (25): MITRE ATT&CK, NIST SP 800-61, buildEvaluationMessage(), buildEvaluationPrompt(), buildScenarioPrompt(), CATEGORY_LABELS, DIFFICULTY_LABELS, RESPONSE_MODES (+17 more)

### Community 6 - "Community 6"
Cohesion: 0.14
Nodes (17): APIError, callAPI(), callGemini(), callGroq(), callOpenAI(), chatBody(), detectProvider(), extractChatContent() (+9 more)

### Community 7 - "Community 7"
Cohesion: 0.11
Nodes (13): buckets, CATS, DIFFS, envFile, limit(), MIME, MODES, PORT (+5 more)

### Community 8 - "Community 8"
Cohesion: 0.14
Nodes (13): artifacts, case_id, description, difficulty, ground_truth, containment_priority, evidence_checklist, key_iocs (+5 more)

### Community 9 - "Community 9"
Cohesion: 0.21
Nodes (10): create_case(), main(), Run log simulator with better control, run_log_simulator(), Path, router, CASES_DIR, __dirname (+2 more)

### Community 10 - "Community 10"
Cohesion: 0.15
Nodes (12): dependencies, description, engines, node, license, main, name, scripts (+4 more)

### Community 11 - "Community 11"
Cohesion: 0.38
Nodes (8): claimScore(), gradeQuestion(), inter(), lcs(), parseValue(), setOf(), tacticDiagnostic(), toSeconds()

### Community 12 - "Community 12"
Cohesion: 0.43
Nodes (4): buildCaseFromManifest(), HHMMSS(), parseWinEvents(), SHORT()

### Community 14 - "Community 14"
Cohesion: 0.50
Nodes (4): server/ai.js, server/auth.js, server/db.js, server/index.js

## Knowledge Gaps
- **110 isolated node(s):** `FRIENDLY`, `PROVIDERS`, `state`, `RANKS`, `MODE_ICON` (+105 more)
  These have ≤1 connection - possible missing edges or undocumented components.
- **2 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `buildScenarioPrompt()` connect `Community 5` to `Community 0`?**
  _High betweenness centrality (0.117) - this node is a cross-community bridge._
- **Why does `now()` connect `Community 3` to `Community 7`?**
  _High betweenness centrality (0.088) - this node is a cross-community bridge._
- **Why does `limit()` connect `Community 7` to `Community 3`?**
  _High betweenness centrality (0.072) - this node is a cross-community bridge._
- **What connects `FRIENDLY`, `PROVIDERS`, `state` to the rest of the system?**
  _111 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `Community 0` be split into smaller, more focused modules?**
  _Cohesion score 0.0636030636030636 - nodes in this community are weakly interconnected._
- **Should `Community 1` be split into smaller, more focused modules?**
  _Cohesion score 0.05201636469900643 - nodes in this community are weakly interconnected._
- **Should `Community 2` be split into smaller, more focused modules?**
  _Cohesion score 0.06280193236714976 - nodes in this community are weakly interconnected._
# ATIDEP Software Requirements Specification (SRS) - Source Data

This file is the single source of project facts for the SRS. Its sections follow the FAST School of Computing FYP-I SRS template in the same order and with the same numbering. Values marked **[TO FILL]** are not known from the repository and must be supplied by the team.

---

## Cover Page

| Field | Value |
|---|---|
| Document title | Software Requirements Specification |
| Project title | Automated Threat-Informed Detection Engineering Platform (ATIDEP) |
| Version | 2.0 |
| Project Code | [TO FILL: code from the FYP office; the proposal's "Project ID (for office use)" field is blank] |
| Supervisor | Dr. Shahbaz Siddiqui |
| Co-Supervisor | N/A |
| Project Team | Abdul Ahad - 23P-0625 (Group Leader); Abdul Rafy - 23P-0560; Muhammad Owais - 23K-5544 |
| Submission Date | [TO FILL: DD Month YYYY] |
| School | FAST School of Computing |
| University | National University of Computer and Emerging Sciences, Karachi Campus |
| Session | Fall 2026, Final Year Project Phase 1 (FYP-I) |

Running header on every page after the cover: "ATIDEP – Software Requirements Specification".
Running footer: "FAST School of Computing, NUCES Karachi | Page N".

---

## Document History

| Version | Name of person | Date | Description of change |
|---|---|---|---|
| 1.0 | Abdul Rafy | [TO FILL: DD/MM/YY] | Document created. Requirements FR-01 to FR-27 for process creation pipeline, gate, coverage, dashboard and experiment infrastructure. |
| 2.0 | Abdul Rafy | 01/12/26 | Restructured to the FAST FYP-I SRS template. Requirement IDs renumbered to FR-### and NFR-### (old to new mapping in Appendix C). Added multi-logsource support, rule export, IOC extraction, threat-informed prioritisation and the Priority Backlog view. Added use cases, business rules, acceptance criteria and full traceability. |

## Distribution List

| Name | Role | Date sent |
|---|---|---|
| Dr. Shahbaz Siddiqui | Supervisor | [TO FILL] |
| N/A | Co-Supervisor | N/A |
| Abdul Ahad, Abdul Rafy, Muhammad Owais | Project team | [TO FILL] |

## Document Sign-Off

| Version | Sign-off authority | Signature | Sign-off date |
|---|---|---|---|
| 2.0 | Supervisor (Dr. Shahbaz Siddiqui) | | |

---

## 1. Introduction

### 1.1 Purpose of Document
This SRS specifies the functional and non-functional requirements of ATIDEP (Automated Threat-Informed Detection Engineering Platform), version 2.0 of the FYP-I prototype. It is the agreed basis for design (see the SDS), implementation and testing. It describes what was built and tested in Phase 1, and records which parts of the original proposal remain for Phase 2.

### 1.2 Intended Audience

| Audience | How they use this document |
|---|---|
| Supervisor / Co-supervisor | Review and approve the requirements and the Phase 1 scope. |
| Project team (designer, developer, tester) | Basis for the SDS, the code, and the automated test suite (258 tests). |
| Evaluation committee / jury | Assess scope, completeness, and whether each requirement is tested. |
| Future developers (FYP-II) | Know what exists, what is tested, and what is left out of scope. |

### 1.3 Definitions, Acronyms and Abbreviations

| Term | Definition |
|---|---|
| SRS | Software Requirements Specification |
| SDS | Software Design Specification |
| ATIDEP | Automated Threat-Informed Detection Engineering Platform |
| ATT&CK | MITRE Adversarial Tactics, Techniques and Common Knowledge, a public catalogue of attacker behaviour |
| Technique | One ATT&CK attacker behaviour, identified by an ID such as T1547.001 |
| CTI | Cyber Threat Intelligence |
| TTP | Tactics, Techniques and Procedures |
| IOC | Indicator of Compromise: an IP address, domain, URL or file hash linked to an attack |
| LLM | Large Language Model |
| Ollama | A local server that runs LLMs on the user's own machine |
| SIEM | Security Information and Event Management system |
| SOC | Security Operations Centre |
| Sigma | An open, vendor-neutral YAML format for writing detection rules |
| pySigma | Python library that parses Sigma rules and converts them to queries for a target system |
| SPL | Search Processing Language, the Splunk query language |
| KQL | Kusto Query Language, used by Microsoft Defender and Microsoft Sentinel |
| Sysmon | System Monitor, a Windows service that logs process, registry, file and network activity |
| STIX | Structured Threat Information Expression, version 2.1 |
| TAXII | Trusted Automated Exchange of Intelligence Information, version 2.1 |
| Gate | ATIDEP's validation step that tests a rule on synthetic events before it can be marked ready |
| Shown event | The synthetic attack event whose command line (or key value) is given to the model |
| Variant event | A hidden synthetic event of the same attack with different values, flags or paths; never shown to the model |
| Benign event | A harmless near-miss synthetic event of the same program or log type |
| Strict gate | Gate that requires: valid syntax, fires on the shown event, fires on the variant event, quiet on the benign event |
| Single gate | Gate that checks only the shown and benign events (no variant) |
| Verdict | Gate result: SYNTAX_ERROR, MISSED_SHOWN, NOISY, TOO_NARROW or PASS |
| Set 1, 2, 3 | The three process creation test sets (12, 12 and 20 techniques) |
| Frozen file | A prompt, test set or scoring file whose SHA-256 hash is recorded in FROZEN.md |
| MoSCoW | Priority scheme: Must, Should, Could, Won't (this release) |

### 1.4 Document Conventions
- Font: Arial. Body text is 10 pt. Headings are 16, 13 and 11 pt for levels 1, 2 and 3. Section numbers are part of the heading text (1, 1.1, 1.1.1).
- Requirement IDs: FR-### for functional requirements, NFR-### for non-functional requirements, UC-<ROLE>-## for use cases (roles: DE = Detection Engineer, SOC = SOC Manager, RES = Researcher), BR-## for business rules, TC-## for test cases.
- Priority follows MoSCoW: Must have, Should have, Could have, Won't have (this release).
- Requirement wording: "shall" = mandatory; "should" = desirable. Every requirement is testable. Three requirements (FR-001, FR-029, FR-035) also state what the system does when the normal case does not apply, in a second sentence.
- Every reported result states: model, quantisation, prompt version, set, gate, temperature, repeats and date.

---

## 2. Overall Description

### 2.1 Project Background
Detection engineering is the work of turning cyber threat intelligence into detection rules that can run in security monitoring tools such as a SIEM. It is central to how a Security Operations Centre works. The MITRE ATT&CK framework [1] catalogues attacker techniques and keeps growing, but writing, testing and deploying a rule for each technique is still mostly manual.

Industry reports describe the size of the gap. The CardinalOps 2025 report [2] states that on average 79% of ATT&CK techniques have no detection coverage in enterprise SIEMs and that about 13% of deployed rules are broken and never fire. The Anvilogic and SANS 2025 report [3] describes a new rule taking over a week to write, test and deploy.

Recent work applies NLP and LLMs to parts of this workflow. ThreatPilot [4] extracts ATT&CK TTPs from CTI reports. LLMCloudHunter [5] generates Sigma rules from cloud-focused CTI. RuleGenie [6] finds redundant Sigma rules. CTI-REALM [7] benchmarks agents on detection rule generation. None of these tests a generated rule on attack and benign logs before it is used. LLM output that is not checked can be wrong in ways that are hard to see, so ATIDEP puts an automated test (the gate) between the model and deployment.

### 2.2 Problem Statement
- P1. Turning a CTI report into a tested, deployable detection rule is manual and slow.
- P2. Generated or hand-written rules are deployed without functional testing, so broken rules (about 13% industry-wide [2]) reach production.
- P3. A rule that matches only the exact example it was written from looks correct but misses the same attack with small changes (over-narrow rules). Simple checks (syntax, one example) do not catch this.
- P4. Teams have no single, open, low-cost view of which ATT&CK techniques have a working rule.
- P5. Teams lack a simple way to decide which uncovered techniques to work on first.

Mapping: P1 to O1 and O2; P2 to O3; P3 to O3 and O4; P4 to O5; P5 to O6 (objectives in Section 2.6).

### 2.3 Product Perspective
ATIDEP is a standalone, local-first system. It is not a replacement for a SIEM; it produces and tests Sigma rules that a SIEM can use after export. It runs on one Windows 11 PC.

External entities (for the context diagram, Figure 1):
- Detection Engineer: enters threat report text or a Sigma rule; receives a rule, a verdict, IOCs and exported queries.
- SOC Manager: views coverage, runs and the priority backlog.
- Researcher: runs batch experiments from the command line; reads result files.
- Ollama (local LLM server, http://localhost:11434): receives prompts; returns generated text.
- MITRE ATT&CK TAXII 2.1 server (https://attack-taxii.mitre.org/api/v21/): supplies techniques, threat groups and their relationships.
- File system (results/, coverage/, data/): stores runs, rules, coverage reports and the ATT&CK lookup.
- Target SIEM (Splunk, Microsoft Defender): receives exported queries by copy and paste; not connected directly.

Context diagram source (Mermaid, for Figure 1):
```mermaid
flowchart LR
  DE[Detection Engineer] -- threat text, Sigma rule --> A((ATIDEP))
  A -- rule, verdict, IOCs, SPL/KQL --> DE
  SOC[SOC Manager] -- view requests --> A
  A -- coverage, runs, backlog --> SOC
  RES[Researcher] -- CLI experiment commands --> A
  A -- run folders, CSV, summaries --> RES
  A -- prompt --> OL[Ollama local LLM]
  OL -- generated text --> A
  A -- TAXII 2.1 request --> TX[MITRE ATT&CK TAXII server]
  TX -- STIX objects --> A
  A -- read/write --> FS[(Local files: results, coverage, data)]
  A -. exported query, manual copy .-> SIEM[Target SIEM]
```
Caption: "Figure 1: Context diagram showing the system and its external entities"

### 2.4 Product Functions
- Extract the ATT&CK technique and attack command line from threat report text.
- Pull threat groups and their techniques from MITRE's TAXII 2.1 server, with a local fallback.
- Generate Sigma detection rules with a local LLM through Ollama (no cloud APIs).
- Test every rule with the validation gate on shown, variant and benign synthetic events, and give one of five verdicts.
- Support four Sysmon log types: process creation (Event ID 1), registry (Event ID 12/13), file creation (Event ID 11) and network connection (Event ID 3).
- Export Sigma rules to Splunk SPL, Microsoft Defender KQL and SQLite.
- Extract IOCs (IPv4, domains, URLs, MD5/SHA1/SHA256 hashes) from report text.
- Rank ATT&CK techniques by how many threat groups use them.
- Track per-technique ATT&CK coverage and show it in a web dashboard.
- Run batch experiments with full provenance and protect the final test set.

### 2.5 Project Scope

**In scope (FYP-I, delivered):**
- Text-based CTI input and STIX/TAXII group-to-technique ingestion (proposal Module 1, partial).
- Local LLM Sigma rule generation with frozen prompts (Module 2, Sigma only).
- Synthetic-log validation gate with hidden variants, the main research contribution (Module 3).
- 68 technique definitions with hand-written synthetic events: 44 process creation techniques in Sets 1 to 3, plus 8 registry, 8 file creation and 8 network connection techniques.
- ATT&CK coverage template for the 44 process creation techniques (Module 4).
- Threat-informed prioritisation by threat group count (Module 6, partial).
- React and Flask dashboard with six views, and rule export to SPL, KQL and SQLite (Module 7, partial).
- IOC extraction from report text.
- Experiment infrastructure: batch runs, frozen files, Set 3 guard, 258 automated tests.

**Not in scope (FYP-I):**
- NLP extraction with spaCy NER and fine-tuned BERT, and PDF/HTML parsing: planned for FYP-II; FYP-I uses pattern matching (dashboard) and LLM extraction (CLI demo).
- YARA rule generation and Elastic EQL export: planned for FYP-II.
- Malware sandbox and LSTM behavioural profiling (Module 5): planned for FYP-II; no malware is handled in FYP-I.
- Automatic synthetic log generation from ATT&CK: FYP-I logs are hand-written templates.
- Spring Boot, Kafka, PostgreSQL, Redis and Docker deployment from the proposal: replaced by Flask and local files for the prototype.
- Direct connection to a real SIEM: exported queries are copied by hand.
- Prompt tuning for file creation and network connection logs: only baselines were run.
- User accounts and authentication: the dashboard runs on localhost only.

### 2.6 Project Objectives
- O1. Extract the technique and attack command line from a threat report paragraph for the supported techniques (CLI demo: refuses cleanly when the technique is not supported).
- O2. Generate Sigma rules with a local model at zero licensing cost, at about 6 seconds per rule on the reference PC.
- O3. Test every generated rule with the strict gate and report how many rules a weaker single gate would have wrongly approved (RQ2).
- O4. Measure how often local LLMs write rules that pass the strict gate on a pre-registered, run-once test set (RQ1). Result on Set 3 (20 techniques, 3 repeats, temperature 0.2): qwen2.5-coder:14b with prompt v3b 57/60 (95.0%); qwen2.5-coder:7b with prompt v3a 58/60 (96.7%); prompt v1 baselines 47/60 and 35/60.
- O5. Produce an ATT&CK coverage template (CSV, HTML, Markdown) listing technique, rule and validation status for all 44 process creation techniques.
- O6. Rank all techniques in the ATT&CK lookup (706) by threat group usage so uncovered, high-use techniques appear first.

### 2.7 Stakeholders

| Stakeholder | Interest / role | Key concerns |
|---|---|---|
| Dr. Shahbaz Siddiqui (Supervisor) | Guides and approves the project | Research rigour, honest results, meeting FYP-I deliverables |
| Project team | Build, test and document the system | Working prototype, reproducible experiments, deadlines |
| FYP evaluation committee | Grades the project | Clear scope, tested requirements, evidence for RQ1 and RQ2 |
| Detection engineers (future users) | Write and maintain detection rules | Rules that catch real variants without false alarms |
| SOC managers (future users) | Track detection coverage | Accurate coverage status, clear priorities |
| Security researchers | Compare LLMs and prompts | Fair, pre-registered tests and full provenance |

### 2.8 User Classes and Characteristics

| User class | Description | Technical skill | Main functions used |
|---|---|---|---|
| Detection Engineer | Turns threat reports into Sigma rules and checks them | High | Pipeline view, Gate Validator, rule export, IOC extraction, TAXII ingestion, CLI demo |
| SOC Manager | Reviews coverage and decides what to build next | Medium | Overview, Coverage Matrix, Priority Backlog, Experiment Runs |
| Researcher | Runs and reproduces LLM experiments | High | run_experiment.py, run_registry_experiment.py, check_frozen.py, results files |

### 2.9 Operating Environment
- Hardware (reference PC, the only machine tested): Dell Precision 3680, Intel Core i7-14700, 32 GB RAM, NVIDIA RTX 4000 Ada Generation with 20 GB VRAM.
- Operating system: Windows 11 Pro.
- Runtime: Python 3.13 (3.13.5 installed), Ollama (0.40.7 for the recorded experiments in FROZEN.md; 0.40.18 currently installed), Node.js 18 or later for the frontend (v22.20.0 installed).
- Browser: a current desktop browser (Chrome, Edge or Firefox) for the dashboard.
- Network: none needed for rule generation, validation, export, IOC extraction or the dashboard. Internet is needed only for live TAXII ingestion and TAXII refresh.
- Deployment: single machine, localhost only. Flask at http://127.0.0.1:5000 (built frontend at /app/), Vite dev server at http://localhost:5173.

### 2.10 Design and Implementation Constraints
- All LLM inference is local through Ollama. No cloud APIs or paid services.
- Only open-source components; zero licensing cost.
- Allowed Python libraries for the core: standard library, PyYAML, pySigma and its SQLite backend. Export adds the pySigma Splunk and Microsoft 365 Defender backends; dashboard adds Flask; TAXII adds taxii2-client and stix2.
- Models: qwen2.5-coder:14b and qwen2.5-coder:7b, both Q4_K_M quantisation, must fit in 20 GB VRAM. Only one model run at a time.
- Synthetic logs are hand-written, flat Sysmon-style events. Only the four listed log types are supported.
- Prompt, test set and scoring files are frozen with SHA-256 hashes and must not be edited.
- Time: FYP-I runs from early October 2026 to about early December 2026.
- Commands and scripts target Windows PowerShell.

### 2.11 Assumptions and Dependencies

**Assumptions:**
- Ollama is installed and running at http://localhost:11434 with qwen2.5-coder:14b and qwen2.5-coder:7b pulled.
- The hand-written shown, variant and benign events are fair examples of each technique. If they are not, gate results for that technique change.
- A rule that passes the strict gate on synthetic events is a good first sign of a working rule; it does not prove the rule works on real logs.
- Public models may have seen SigmaHQ rules in training; results are reported with this caveat.

**Dependencies:**
- Ollama local API: no rate limit; speed depends on the GPU.
- MITRE ATT&CK TAXII 2.1 server: public and free; availability not guaranteed. Requests time out after 60 seconds (connector) or 30 seconds (prioritisation default). Local data is used if it fails.
- pySigma 2.0.1 and its backends: SQLite 2.1.0, Splunk 3.0.1, Microsoft 365 Defender 0.3.2.
- Local ATT&CK lookup file data/attack_lookup.json (706 techniques), built from the MITRE STIX 2.1 bundle.
- SigmaHQ reference rules (44 in use: 12 for Set 1, 12 for Set 2, 20 for Set 3) used for sanity tests of the synthetic logs. The Set 3 folder also holds 2 unused rule files left from techniques that were replaced during the Set 3 review.

### 2.12 Business Rules

| ID | Rule | Source |
|---|---|---|
| BR-01 | Only a rule with verdict PASS under the strict gate may be marked ready for deployment. | Project research design (Module 3) |
| BR-02 | Set 3 is the final test set. It may run only with the --final flag and a --reason text, only after FROZEN.md exists and the frozen hash check passes, and every run is logged to results/set3_use_log.csv. | FROZEN.md pre-registration |
| BR-03 | Prompt files in llm/prompts/ are frozen once created and are never edited. A new prompt gets a new file. | Project protocol (AGENTS.md) |
| BR-04 | Set 2 is the baseline for prompt v1 only and is not run again. | Project protocol (AGENTS.md) |
| BR-05 | No prompt, gate code or test data may be changed to improve a score. | Project protocol (AGENTS.md) |
| BR-06 | Every reported result states model, quantisation, prompt version, set, gate, temperature, repeats and date. | Project protocol (AGENTS.md) |
| BR-07 | Only one model process runs at a time. | Project protocol (AGENTS.md) |
| BR-08 | A rule that copies the shown command line must receive TOO_NARROW from the pipeline's own scoring code. | Project protocol (AGENTS.md, rule 8) |

### 2.13 Legal, Ethical and Regulatory Requirements
- Privacy: ATIDEP processes no personal data. Threat report text and synthetic events stay on the local machine because the LLM runs locally.
- No real malware: all logs are harmless text strings. The malware sandbox is out of scope for FYP-I.
- Licensing: all components are open source. SigmaHQ reference rules are used with their original author fields kept. Each model and library licence is the one published by its project. ATT&CK content is used under MITRE's terms of use, with attribution [2].
- Responsible AI: LLM output is never trusted directly. Every generated rule must pass the gate, and the system reports failures instead of hiding them.
- Research integrity: test sets, prompts and scoring code are frozen with SHA-256 hashes before the final test, and the final test was run once.
- Institutional policy: the reports must pass the FAST similarity check before submission.

---

## 3. External Interface Requirements
The context diagram is Figure 1 in Section 2.3.

### 3.1 User Interfaces
- Web dashboard: React 19 single-page app served by Flask. Six views reached from a fixed left sidebar: Overview, Coverage Matrix, Experiment Runs, Gate Validator, Pipeline Studio, Priority Backlog.
- Header bar: search, Ollama status indicator, and light/dark theme toggle. Dark theme is the default.
- Verdicts use the same coloured badge and text label in every view (PASS, TOO_NARROW, NOISY, MISSED_SHOWN, SYNTAX_ERROR), so colour is never the only signal.
- Errors: API errors return a JSON body with an "error" field; the view shows the message instead of failing silently. Each non-PASS gate result shows a one-line reason (for example "Catches shown attack line but misses hidden evasion variant").
- Command-line interface: demo/demo.py, demo/gate_demo.py, llm/run_experiment.py, llm/run_registry_experiment.py, coverage/build_coverage.py and tools/check_frozen.py print plain-text step-by-step output.
- Detailed screen layouts are in the SDS.

### 3.2 Hardware Interfaces
ATIDEP has no direct hardware interface. It uses the GPU only through Ollama. The tested configuration is an NVIDIA RTX 4000 Ada Generation with 20 GB VRAM. The minimum hardware has not been measured; both models are Q4_K_M quantised and ran on this GPU.

### 3.3 Software Interfaces

| External software / API | Version | Purpose | Data exchanged |
|---|---|---|---|
| Ollama HTTP API | 0.40.7 (recorded runs); 0.40.18 installed | Run qwen2.5-coder:14b and 7b locally | Sent: model, prompt, temperature, seed, num_ctx, max tokens. Received: generated text and timing |
| MITRE ATT&CK TAXII 2.1 server | TAXII 2.1, STIX 2.1 | Techniques, threat groups and "uses" relationships | Received: attack-pattern, intrusion-set and relationship objects (JSON) |
| taxii2-client / stix2 | 2.3.0 / 3.0.2 | Python TAXII client and STIX parsing | STIX 2.1 objects |
| pySigma + SQLite backend | 2.0.1 / 2.1.0 | Parse Sigma rules and convert to SQL for the gate | Sigma YAML in, SQL query out |
| pySigma Splunk backend | 3.0.1 | Export to Splunk SPL | Sigma YAML in, SPL out |
| pySigma Microsoft 365 Defender backend | 0.3.2 | Export to KQL | Sigma YAML in, KQL out |
| SQLite (Python standard library) | Bundled with Python 3.13 | In-memory table for gate evaluation | One synthetic event row per check |
| Flask | 3.1.3 | REST API and page serving | JSON |
| React, Vite, TypeScript, Tailwind CSS | 19.3, 8.3, 6.0, 4.3 | Dashboard frontend | JSON from the REST API |
| PyYAML | 6.0.3 | Read rule YAML | YAML text |

### 3.4 Communication Interfaces
- Browser to Flask: HTTP on localhost, JSON request and response bodies. Status codes: 200 success, 400 missing or bad input (including a body that is not a JSON object), 404 not found, 422 rule uses a field the chosen log type does not have, 500 server error, 503 TAXII unreachable.
- TAXII-based results (threat groups and the priority backlog) are kept in memory for 1 hour, because MITRE answers repeated requests with HTTP 429. A result that came from the local fallback is not cached.
- Flask and CLI to Ollama: HTTP POST to http://localhost:11434/api/generate with a JSON body.
- ATIDEP to MITRE TAXII server: HTTPS, TAXII 2.1, no authentication, paginated fetches. Called only on user action (ingest, groups, refresh, priority backlog); no scheduled sync.
- No email, SMS or WebSocket interfaces.

REST endpoints (17):

| Endpoint | Method | Purpose |
|---|---|---|
| /api/overview | GET | Dashboard metrics |
| /api/tactics | GET | Coverage by tactic |
| /api/techniques | GET | All techniques with verdicts |
| /api/technique/{id} | GET | One technique with events and rules |
| /api/runs | GET | Experiment run list |
| /api/run/{folder} | GET | One run in detail |
| /api/gate | POST | Run the gate on a rule |
| /api/pipeline/run | POST | Run the pipeline on threat text |
| /api/export | POST | Convert a Sigma rule to sigma, splunk, kql or sqlite |
| /api/export/formats | GET | List export formats |
| /api/ioc/extract | POST | Extract IOCs from text |
| /api/priority-backlog | GET | Ranked techniques (filter: all, uncovered, in_pipeline; limit) |
| /api/taxii/status | GET | TAXII reachability |
| /api/taxii/groups | GET | Threat groups with coverage counts |
| /api/taxii/ingest | POST | Techniques for one group |
| /api/taxii/refresh | POST | Refresh the ATT&CK lookup from TAXII |
| /api/sets | GET | Test sets and their techniques |

---

## 4. Functional Requirements

### 4.1 Functional Hierarchy
- 1. CTI Ingestion
  - 1.1 Free-text technique and command extraction (FR-001)
  - 1.2 STIX/TAXII ingestion and fallback (FR-002 to FR-005)
  - 1.3 IOC extraction (FR-006 to FR-008)
- 2. Rule Generation
  - 2.1 Local LLM generation (FR-009, FR-010)
  - 2.2 Frozen prompts (FR-011)
  - 2.3 Syntax repair retry (FR-012)
- 3. Validation Gate
  - 3.1 Syntax check and SQL conversion (FR-013)
  - 3.2 Three-event test and verdicts (FR-014 to FR-017)
  - 3.3 Multi-logsource support (FR-018 to FR-021)
- 4. Rule Export (FR-022 to FR-024)
- 5. ATT&CK Coverage Tracking (FR-025 to FR-027)
- 6. Threat-Informed Prioritisation (FR-028 to FR-030)
- 7. Dashboard (FR-031 to FR-037)
- 8. Experiment Infrastructure (FR-038 to FR-041)

### 4.2 Use Case Diagram
Actors: Detection Engineer, SOC Manager, Researcher. Secondary actors (external systems): Ollama, MITRE TAXII Server.

Use cases: UC-DE-01 Generate Rule from Threat Report; UC-DE-02 Validate Sigma Rule; UC-DE-03 Export Rule; UC-DE-04 Extract IOCs; UC-DE-05 Ingest Threat Group Techniques; UC-SOC-01 View ATT&CK Coverage; UC-SOC-02 Review Priority Backlog; UC-SOC-03 View Experiment Runs; UC-RES-01 Run Batch Experiment; UC-RES-02 Run Final Set 3 Test; UC-RES-03 Verify Frozen Files.

Relationships: UC-DE-01 includes UC-DE-02 and UC-DE-04. UC-DE-02 is extended by UC-DE-03. UC-RES-02 includes UC-RES-03. Ollama is linked to UC-DE-01, UC-RES-01 and UC-RES-02. MITRE TAXII Server is linked to UC-DE-05 and UC-SOC-02.

Diagram source (Mermaid, for Figure 2):
```mermaid
flowchart LR
  DE([Detection Engineer])
  SOC([SOC Manager])
  RES([Researcher])
  OL([Ollama])
  TX([MITRE TAXII Server])
  subgraph ATIDEP
    U1[UC-DE-01 Generate Rule from Threat Report]
    U2[UC-DE-02 Validate Sigma Rule]
    U3[UC-DE-03 Export Rule]
    U4[UC-DE-04 Extract IOCs]
    U5[UC-DE-05 Ingest Threat Group Techniques]
    S1[UC-SOC-01 View ATT&CK Coverage]
    S2[UC-SOC-02 Review Priority Backlog]
    S3[UC-SOC-03 View Experiment Runs]
    R1[UC-RES-01 Run Batch Experiment]
    R2[UC-RES-02 Run Final Set 3 Test]
    R3[UC-RES-03 Verify Frozen Files]
  end
  DE --- U1 & U2 & U3 & U4 & U5
  SOC --- S1 & S2 & S3
  RES --- R1 & R2 & R3
  U1 -. include .-> U2
  U1 -. include .-> U4
  U3 -. extend .-> U2
  R2 -. include .-> R3
  U1 --- OL
  R1 --- OL
  R2 --- OL
  U5 --- TX
  S2 --- TX
```
Caption: "Figure 2: Use case diagram"

### 4.3 Use Case Descriptions

#### UC-DE-01 - Generate Rule from Threat Report

| Field | Value |
|---|---|
| Use case ID | UC-DE-01 |
| Use case name | Generate Rule from Threat Report |
| Actor(s) | Detection Engineer; secondary: Ollama |
| Priority | Must |
| Description | Turns a threat report paragraph into a Sigma rule, tests it with the gate, and lists the IOCs found in the text. |
| Trigger | The engineer runs demo/demo.py with --text or --file, or submits text in the Pipeline view. |
| Pre-conditions | Ollama is running with the frozen model (CLI demo). FROZEN.md exists. |
| Post-conditions | The technique, command line, rule, verdict and reason are shown. CLI demo: a JSON summary and the YAML rule are saved to demo/output/. Pipeline view: IOCs are also shown. |
| Related requirements | FR-001, FR-006, FR-008, FR-009, FR-010, FR-011, FR-013, FR-014, FR-015, FR-016, FR-036, NFR-001 |

Main scenario

| Step # | Actor action | System response |
|---|---|---|
| 1 | Enters or loads threat report text. | Accepts the text. |
| 2 | Starts the run. | Identifies the technique and the attack command line (CLI demo: asks the frozen model; Pipeline view: finds one of the 44 supported program names in the text). |
| 3 | - | Builds the frozen prompt and drafts a Sigma rule through Ollama with the frozen model and prompt (both the CLI demo and the Pipeline view). |
| 4 | - | Runs the gate and shows the verdict and reason. |
| 5 | Reads the result. | Shows IOCs (Pipeline view) and saves outputs (CLI demo). |

Alternate scenarios and exceptions

| At step | Condition | System response |
|---|---|---|
| 1a | Text is empty (Pipeline view). | Returns HTTP 400 "Missing report text". |
| 2a | Technique is not supported, or the command line is not in the text. | CLI demo: prints "no supported technique found" and exits with code 2. Pipeline view: shows "No supported technique found" and no rule or verdict. No rule is generated in either case. |
| 2b | Ollama cannot be reached (CLI demo). | Prints "Error calling Ollama" and exits with code 1. |
| 3a | Ollama cannot be reached or the frozen model is missing (Pipeline view). | Shows the stored SigmaHQ reference rule for the technique, labelled "SigmaHQ reference rule (no model used)", with a note saying why. The gate still tests it. |
| 4b | The gate raises an error while testing the rule (Pipeline view). | Shows verdict ERROR and the reason. It never shows PASS. |
| 4a | Rule fails syntax, misses an event, or fires on the benign event. | Shows SYNTAX_ERROR, MISSED_SHOWN, NOISY or TOO_NARROW with a reason; the rule is not marked ready. |

#### UC-DE-02 - Validate Sigma Rule

| Field | Value |
|---|---|
| Use case ID | UC-DE-02 |
| Use case name | Validate Sigma Rule |
| Actor(s) | Detection Engineer |
| Priority | Must |
| Description | Tests a pasted Sigma rule on the shown, variant and benign events of a chosen technique. |
| Trigger | The engineer clicks Run in the Gate Validator view, posts to /api/gate, or runs demo/gate_demo.py. |
| Pre-conditions | The chosen technique exists in the chosen set. |
| Post-conditions | The four checks (syntax, shown, variant, benign) and the verdict with reason are shown. No files are changed. |
| Related requirements | FR-013, FR-014, FR-015, FR-016, FR-017, FR-018, FR-019, FR-020, FR-021, FR-035, NFR-002, NFR-004 |

Main scenario

| Step # | Actor action | System response |
|---|---|---|
| 1 | Pastes a Sigma rule and picks a set and technique. | Loads the technique's three synthetic events. |
| 2 | Clicks Run. | Converts the rule to SQL with pySigma. |
| 3 | - | Runs the SQL on each event in an in-memory SQLite table with the matching field schema. |
| 4 | - | Shows the checklist and the verdict (first match: SYNTAX_ERROR, MISSED_SHOWN, NOISY, TOO_NARROW, PASS). |

Alternate scenarios and exceptions

| At step | Condition | System response |
|---|---|---|
| 1a | Rule text or technique is missing. | Returns HTTP 400 "Missing rule_yaml or technique". |
| 1b | The technique is not in the chosen set, or the set is unknown. | Returns HTTP 400 and lists the techniques that are in that set (or the valid set names). |
| 2a | pySigma cannot convert the rule. | Verdict SYNTAX_ERROR with the pySigma error message. |
| 3a | The rule uses a field that the chosen log type does not have (for example a registry field on a process creation set). | Returns HTTP 422 naming the field and asking the user to check the rule's logsource. |
| 3b | Evaluation raises an unexpected error. | Returns HTTP 500 with "Evaluation error" and the message. |

#### UC-DE-03 - Export Rule

| Field | Value |
|---|---|
| Use case ID | UC-DE-03 |
| Use case name | Export Rule |
| Actor(s) | Detection Engineer |
| Priority | Should |
| Description | Converts a Sigma rule into a query for Splunk, Microsoft Defender or SQLite. |
| Trigger | The engineer picks a format in the Gate Validator export panel, or posts to /api/export. |
| Pre-conditions | A Sigma rule is present. |
| Post-conditions | The converted query is shown and can be copied. |
| Related requirements | FR-022, FR-023, FR-024 |

Main scenario

| Step # | Actor action | System response |
|---|---|---|
| 1 | Chooses a format (sigma, splunk, kql, sqlite). | Lists available formats from /api/export/formats. |
| 2 | Requests export. | Converts the rule with the matching pySigma backend. |
| 3 | Copies the query. | Shows the query text. |

Alternate scenarios and exceptions

| At step | Condition | System response |
|---|---|---|
| 2a | Format is unknown. | Returns HTTP 400 naming the supported formats. |
| 2b | Rule text is missing. | Returns HTTP 400 "Missing rule_yaml". |
| 2c | The backend cannot convert the rule. | Returns HTTP 500 with the error message. |

#### UC-DE-04 - Extract IOCs

| Field | Value |
|---|---|
| Use case ID | UC-DE-04 |
| Use case name | Extract IOCs |
| Actor(s) | Detection Engineer |
| Priority | Could |
| Description | Lists the IP addresses, domains, URLs and file hashes found in report text. |
| Trigger | The pipeline runs (Pipeline view), or the engineer posts text to /api/ioc/extract. |
| Pre-conditions | Text is supplied. |
| Post-conditions | Four lists (ipv4, domains, urls, hashes with type) are returned; defanged values are returned in normal form. |
| Related requirements | FR-006, FR-007, FR-008 |

Main scenario

| Step # | Actor action | System response |
|---|---|---|
| 1 | Supplies text. | Refangs defanged values (hxxp, [.], [dot], [:]). |
| 2 | - | Extracts IPv4, URLs, domains and hashes, removing known benign values and duplicates. |
| 3 | Reads the IOC panel. | Shows the four lists. |

Alternate scenarios and exceptions

| At step | Condition | System response |
|---|---|---|
| 1a | Text is missing (/api/ioc/extract). | Returns HTTP 400 "Missing text". |
| 2a | No IOCs are present. | Returns four empty lists. |

#### UC-DE-05 - Ingest Threat Group Techniques

| Field | Value |
|---|---|
| Use case ID | UC-DE-05 |
| Use case name | Ingest Threat Group Techniques |
| Actor(s) | Detection Engineer; secondary: MITRE TAXII Server |
| Priority | Should |
| Description | Lists the ATT&CK techniques a threat group uses and marks which ones ATIDEP can test. |
| Trigger | The engineer clicks Load Threat Groups, then Ingest on a group, in the Pipeline view, or posts {"group": name} to /api/taxii/ingest. |
| Pre-conditions | taxii2-client and stix2 are installed. |
| Post-conditions | The group's techniques are shown with supported status and set number. |
| Related requirements | FR-002, FR-003, FR-004, FR-005, FR-036 |

Main scenario

| Step # | Actor action | System response |
|---|---|---|
| 1 | Clicks Load Threat Groups. | Fetches intrusion sets and relationships from TAXII and lists groups. |
| 2 | Clicks Ingest on a group. | Builds the group's technique list from "uses" relationships. |
| 3 | Reads the list. | Shows each technique as supported (with set number) or not supported. |

Alternate scenarios and exceptions

| At step | Condition | System response |
|---|---|---|
| 1a | TAXII server cannot be reached (groups list). | Returns HTTP 503 "TAXII server unreachable". |
| 2a | TAXII server cannot be reached (ingest). | Returns the 44 supported techniques with source "local_fallback". |
| 2b | Group name is missing. | Returns HTTP 400 "Missing 'group' in request body". |

#### UC-SOC-01 - View ATT&CK Coverage

| Field | Value |
|---|---|
| Use case ID | UC-SOC-01 |
| Use case name | View ATT&CK Coverage |
| Actor(s) | SOC Manager |
| Priority | Must |
| Description | Shows which techniques have a passing rule, grouped by ATT&CK tactic. |
| Trigger | The manager opens the Overview or Coverage Matrix view, or opens coverage/coverage.html. |
| Pre-conditions | coverage/build_coverage.py has been run. |
| Post-conditions | Each technique's ID, name, tactics, sets and best verdict are shown. |
| Related requirements | FR-025, FR-026, FR-027, FR-031, FR-032, FR-033 |

Main scenario

| Step # | Actor action | System response |
|---|---|---|
| 1 | Opens the Overview view. | Shows metric cards, tactic radar chart and Set 3 benchmark bars. |
| 2 | Opens the Coverage Matrix view. | Shows the tactic-grouped grid with verdict badges and progress bars. |
| 3 | Clicks a technique. | Shows its details; its rule can be opened in the Gate Validator. |

Alternate scenarios and exceptions

| At step | Condition | System response |
|---|---|---|
| 3a | Technique ID is not known. | Returns HTTP 404 "Technique not found". |
| 2a | A technique has no passing rule. | It is listed as not covered, with its best non-PASS verdict. |

#### UC-SOC-02 - Review Priority Backlog

| Field | Value |
|---|---|
| Use case ID | UC-SOC-02 |
| Use case name | Review Priority Backlog |
| Actor(s) | SOC Manager; secondary: MITRE TAXII Server |
| Priority | Could |
| Description | Ranks ATT&CK techniques so that uncovered techniques used by many threat groups appear first. |
| Trigger | The manager opens the Priority Backlog view, or calls GET /api/priority-backlog. |
| Pre-conditions | data/attack_lookup.json exists. |
| Post-conditions | A ranked list is shown with group count, top groups, pipeline status, coverage status and set. |
| Related requirements | FR-028, FR-029, FR-030, FR-037 |

Main scenario

| Step # | Actor action | System response |
|---|---|---|
| 1 | Opens the view. | Fetches group data from TAXII and builds the ranked list. |
| 2 | Chooses a filter (all, uncovered, in pipeline) or searches. | Shows the filtered list. |
| 3 | Expands a technique. | Shows the top threat groups that use it. |

Alternate scenarios and exceptions

| At step | Condition | System response |
|---|---|---|
| 1a | TAXII server cannot be reached. | Source shows "local_only"; group counts are 0; pipeline and coverage status are still shown. |
| 1b | Server error while building the list. | Returns HTTP 500 with the error message. |

#### UC-SOC-03 - View Experiment Runs

| Field | Value |
|---|---|
| Use case ID | UC-SOC-03 |
| Use case name | View Experiment Runs |
| Actor(s) | SOC Manager, Researcher |
| Priority | Should |
| Description | Lists every recorded experiment run and its scores. |
| Trigger | The user opens the Experiment Runs view. |
| Pre-conditions | At least one run folder exists in results/runs/. |
| Post-conditions | Runs are listed with date, set, prompt, model, strict pass, single pass and syntax errors. |
| Related requirements | FR-034, FR-039, FR-040 |

Main scenario

| Step # | Actor action | System response |
|---|---|---|
| 1 | Opens the view. | Lists all runs. |
| 2 | Sorts by a column. | Re-orders the table. |
| 3 | Opens one run. | Shows its per-rule results. |

Alternate scenarios and exceptions

| At step | Condition | System response |
|---|---|---|
| 3a | Run folder does not exist. | Returns HTTP 404 "Run not found". |

#### UC-RES-01 - Run Batch Experiment

| Field | Value |
|---|---|
| Use case ID | UC-RES-01 |
| Use case name | Run Batch Experiment |
| Actor(s) | Researcher; secondary: Ollama |
| Priority | Must |
| Description | Generates and scores rules for every technique in a set, for chosen models, prompt, repeats, temperature and seed. |
| Trigger | The researcher runs llm/run_experiment.py (process creation) or llm/run_registry_experiment.py (registry, file, network). |
| Pre-conditions | Ollama is running; no other model run is active (BR-07). |
| Post-conditions | A new timestamped folder under results/runs/ holds the raw, first-try and final rules, a CSV of results and a summary. |
| Related requirements | FR-009, FR-010, FR-011, FR-012, FR-018, FR-019, FR-020, FR-021, FR-038, FR-039, FR-040, NFR-001, NFR-005 |

Main scenario

| Step # | Actor action | System response |
|---|---|---|
| 1 | Runs the command with set, prompt, models, repeats, temperature and seed. | Creates the run folder. |
| 2 | - | For each model, technique and repeat: builds the prompt, calls Ollama, extracts the YAML. |
| 3 | - | If syntax fails, asks the model once to repair the rule. |
| 4 | - | Scores each rule with the gate and saves it. |
| 5 | Reads the summary. | Writes the CSV and prints strict pass, single pass and syntax error counts. |

Alternate scenarios and exceptions

| At step | Condition | System response |
|---|---|---|
| 1a | Set 2 is chosen without the validation-set flag and a reason. | Refuses to run. |
| 1b | Set 3 is chosen. | Handled by UC-RES-02. |
| 2a | The run crashes or stalls. | The researcher marks the folder with INVALID_PARTIAL.txt and does not start another run on top. |

#### UC-RES-02 - Run Final Set 3 Test

| Field | Value |
|---|---|
| Use case ID | UC-RES-02 |
| Use case name | Run Final Set 3 Test |
| Actor(s) | Researcher; secondary: Ollama |
| Priority | Must |
| Description | Runs the pre-registered final test on Set 3 under the guard. |
| Trigger | The researcher runs llm/run_experiment.py --set 3 --final --reason "...". |
| Pre-conditions | FROZEN.md exists; the frozen hash check passes (UC-RES-03). |
| Post-conditions | The run is saved and a line (date, models, prompt, reason) is added to results/set3_use_log.csv. |
| Related requirements | FR-041, NFR-007, NFR-008, NFR-009 |

Main scenario

| Step # | Actor action | System response |
|---|---|---|
| 1 | Runs the command with --final and --reason. | Checks that FROZEN.md exists and that the frozen hashes match. |
| 2 | - | Runs the experiment as in UC-RES-01. |
| 3 | - | Appends the run to results/set3_use_log.csv. |

Alternate scenarios and exceptions

| At step | Condition | System response |
|---|---|---|
| 1a | --final or --reason is missing, FROZEN.md is missing, or the hash check fails. | Prints that Set 3 is locked and refuses; no run folder and no log line are created. |

#### UC-RES-03 - Verify Frozen Files

| Field | Value |
|---|---|
| Use case ID | UC-RES-03 |
| Use case name | Verify Frozen Files |
| Actor(s) | Researcher |
| Priority | Must |
| Description | Confirms that prompts, test sets and scoring code match the hashes recorded in FROZEN.md. |
| Trigger | The researcher runs python tools/check_frozen.py, or UC-RES-02 calls it. |
| Pre-conditions | FROZEN.md exists. |
| Post-conditions | Each frozen file is reported as matching or not; exit code 0 only if all match. |
| Related requirements | NFR-007, NFR-008 |

Main scenario

| Step # | Actor action | System response |
|---|---|---|
| 1 | Runs the check. | Computes SHA-256 for each file listed in FROZEN.md. |
| 2 | - | Compares with the recorded hash and prints the result. |

Alternate scenarios and exceptions

| At step | Condition | System response |
|---|---|---|
| 2a | A hash does not match. | Reports the file and exits with a non-zero code. |

### 4.4 Functional Requirements List
Source codes: M1 to M7 = proposal Modules 1 to 7; RP = research protocol (AGENTS.md, FROZEN.md); SUP = supervisor direction for FYP-I scope.

| ID | Requirement | Priority | Use case | Source |
|---|---|---|---|---|
| FR-001 | The system shall extract the ATT&CK technique ID, process image and attack command line from free-text threat report input, for the 44 supported process creation techniques. If the text names no supported program, the system shall report that no technique was found and shall not draft a rule. | Must | UC-DE-01 | M1 |
| FR-002 | The system shall fetch attack-pattern, intrusion-set and relationship objects from the MITRE ATT&CK TAXII 2.1 server. | Should | UC-DE-05 | M1 |
| FR-003 | The system shall map a threat group name to its ATT&CK technique IDs using STIX "uses" relationships, and mark each technique as supported or not supported by the pipeline. | Should | UC-DE-05 | M1 |
| FR-004 | If the TAXII server cannot be reached during ingestion, the system shall return the 44 supported techniques with source "local_fallback" instead of failing. | Should | UC-DE-05 | M1 |
| FR-005 | When refreshing the ATT&CK lookup from TAXII, the system shall keep the local data/attack_lookup.json unchanged if the server cannot be reached or returns fewer than 500 techniques. | Should | UC-DE-05 | M1 |
| FR-006 | The system shall extract IPv4 addresses, domain names, URLs and MD5/SHA1/SHA256 hashes from report text, removing duplicates and listed benign values. | Could | UC-DE-04 | M1 |
| FR-007 | The system shall convert defanged indicators (hxxp, hxxps, [.], [dot], [:]) to normal form before extraction. | Could | UC-DE-04 | M1 |
| FR-008 | The system shall return extracted IOCs in the Pipeline view output and through POST /api/ioc/extract. | Could | UC-DE-01, UC-DE-04 | M1 |
| FR-009 | The system shall generate Sigma rules with a locally hosted LLM through the Ollama HTTP API, with no cloud API. | Must | UC-DE-01, UC-RES-01 | M2 |
| FR-010 | Generated rules shall use the logsource category that matches the technique's log type: process_creation, registry_set, file_event or network_connection (product windows). | Must | UC-DE-01, UC-RES-01 | M2 |
| FR-011 | The rule prompt shall give the technique ID, a plain description, the process image and one observed event, and shall come from a frozen prompt file in llm/prompts/. | Must | UC-DE-01, UC-RES-01 | M2, RP |
| FR-012 | In batch experiments, if a generated rule fails the syntax check, the system shall ask the model once to repair it and record both the first-try and final rule. | Should | UC-RES-01 | M2 |
| FR-013 | The system shall convert each Sigma rule to SQL with the pySigma SQLite backend and give verdict SYNTAX_ERROR if conversion fails. | Must | UC-DE-02 | M3 |
| FR-014 | The system shall test each rule on three synthetic events per technique: the shown event, a hidden variant event and a benign event. | Must | UC-DE-02 | M3 |
| FR-015 | The gate shall give the first matching verdict in this order: SYNTAX_ERROR, MISSED_SHOWN, NOISY, TOO_NARROW, PASS. | Must | UC-DE-02 | M3 |
| FR-016 | The system shall mark a rule ready only when its verdict is PASS. | Must | UC-DE-01, UC-DE-02 | M3, RP |
| FR-017 | The system shall report the strict gate result as the primary metric, and the single gate result alongside it. | Must | UC-DE-02, UC-RES-01 | RP |
| FR-018 | The system shall define field schemas for four Sysmon log types: process creation (10 fields), registry (5), file creation (3) and network connection (7). | Should | UC-DE-02, UC-RES-01 | M3 |
| FR-019 | The gate shall choose the SQLite table columns from the event's fields, so one gate serves all four log types. | Should | UC-DE-02, UC-RES-01 | M3 |
| FR-020 | The system shall provide 8 technique definitions each for registry, file creation and network connection, each with shown, variant and benign events. | Should | UC-DE-02, UC-RES-01 | M3 |
| FR-021 | The scoring module shall route the set IDs "registry", "file" and "network" to the matching event generator. | Should | UC-DE-02, UC-RES-01 | M3 |
| FR-022 | The system shall convert a Sigma rule to Splunk SPL. | Should | UC-DE-03 | M7 |
| FR-023 | The system shall convert a Sigma rule to Microsoft Defender KQL. | Should | UC-DE-03 | M7 |
| FR-024 | The system shall offer export through POST /api/export (formats sigma, splunk, kql, sqlite), GET /api/export/formats, and an export panel in the Gate Validator view. | Should | UC-DE-03 | M7 |
| FR-025 | The system shall build a coverage report (CSV, HTML and Markdown) for the 44 process creation techniques from the saved run results. | Must | UC-SOC-01 | M4 |
| FR-026 | Each coverage row shall show technique ID, official ATT&CK name, tactics, sets and best verdict across tested configurations. | Must | UC-SOC-01 | M4 |
| FR-027 | The coverage report shall list both covered and not-covered techniques, with ATT&CK links. | Must | UC-SOC-01 | M4 |
| FR-028 | The system shall rank ATT&CK techniques by the number of threat groups that use them, from TAXII group-to-technique data. | Could | UC-SOC-02 | M6 |
| FR-029 | Each backlog entry shall show technique ID, name, tactics, group count, up to 5 group names, pipeline status, coverage status and set; uncovered pipeline techniques shall be listed first. | Could | UC-SOC-02 | M6 |
| FR-030 | The backlog shall be available through GET /api/priority-backlog with filter (all, uncovered, in_pipeline) and limit parameters. | Could | UC-SOC-02 | M6 |
| FR-031 | The system shall serve a web dashboard at http://127.0.0.1:5000/app/ from a Flask REST backend. | Must | UC-SOC-01 | M7 |
| FR-032 | The Overview view shall show total techniques, coverage percentage, rules tested, the latest run, a tactic radar chart and Set 3 benchmark bars. | Should | UC-SOC-01 | M7 |
| FR-033 | The Coverage Matrix view shall show a tactic-grouped grid with verdict badges, per-tactic progress and technique details. | Must | UC-SOC-01 | M4, M7 |
| FR-034 | The Experiment Runs view shall list all runs with sortable date, set, prompt, model, strict pass, single pass and syntax error columns. | Should | UC-SOC-03 | M7 |
| FR-035 | The Gate Validator view shall let a user paste a Sigma rule, pick a set (Sets 1 to 3, registry, file creation or network connection) and a technique, run the gate, and see the four checks and the verdict with its reason. Before a run, the checks shall show "not run" instead of a result. | Must | UC-DE-02 | M3, M7 |
| FR-036 | The Pipeline view shall provide threat report input with sample scenarios, a STIX/TAXII ingestion panel, a four-stage progress display (extraction, mapping, drafting, validation) and an IOC panel. | Should | UC-DE-01, UC-DE-05 | M1, M7 |
| FR-037 | The Priority Backlog view shall show the ranked techniques with filter buttons, search and expandable group details. | Could | UC-SOC-02 | M6, M7 |
| FR-038 | The system shall run batch experiments across models, prompts, sets, repeats, temperatures and seeds from one command. | Must | UC-RES-01 | RP |
| FR-039 | Each batch run shall be saved to a new timestamped folder under results/runs/ with the rule files, a results CSV and a summary. | Must | UC-RES-01, UC-SOC-03 | RP |
| FR-040 | Each run shall record model, prompt version, set, temperature, repeats, seed and date. | Must | UC-RES-01, UC-SOC-03 | RP |
| FR-041 | The system shall refuse a Set 3 run unless --final and --reason are given, FROZEN.md exists and the frozen hash check passes, and shall log each Set 3 run to results/set3_use_log.csv. | Must | UC-RES-02 | RP |

---

## 5. Non-Functional Requirements
Caption for the tables in this section: "Table 2: Non-functional requirements".

### 5.1 Performance Requirements

| ID | Requirement | Measure / how verified | Priority |
|---|---|---|---|
| NFR-001 | Rule generation shall take at most 10 seconds per rule on the reference PC. | Measured in experiment runs: about 6 seconds per rule for qwen2.5-coder (7b about 62 tokens/s, 14b about 34 tokens/s). Timing is in each run CSV. | Must |
| NFR-002 | One gate evaluation (three events) shall finish within 1 second. | Measured: 0.02 to 0.05 seconds per rule on the reference PC. | Must |
| NFR-003 | Each dashboard view shall load within 3 seconds on the reference PC. | Measured 03/12/26 in headless Edge. Five views load in under 0.2 s after the start-up warm-up. Priority Backlog needs MITRE and is network bound. | Should |

### 5.2 Safety Requirements

| ID | Requirement | Measure / how verified | Priority |
|---|---|---|---|
| NFR-004 | A rule that does not pass every gate check shall never be marked ready (no false "ready" from the gate). | test_scoring_pipeline.py: copied, broken, never-firing and always-firing rules get TOO_NARROW, SYNTAX_ERROR, MISSED_SHOWN and NOISY. test_gap_fixes.py: a scoring error in the dashboard pipeline gives verdict ERROR, never PASS. | Must |
| NFR-005 | The repository shall contain no real malware; all synthetic events shall be plain text strings. | Inspection of generator/ and data/. | Must |
| NFR-006 | Saved run folders in results/ shall not be overwritten; each run writes a new folder. | Inspection; test_gate_demo.py checks results/ is unchanged by the demo. | Must |

### 5.3 Security Requirements

| ID | Requirement | Measure / how verified | Priority |
|---|---|---|---|
| NFR-007 | Prompt, test set, generator and scoring files shall be checked against SHA-256 hashes in FROZEN.md. | tools/check_frozen.py; test_check_frozen.py checks both a pass and a detected mismatch. | Must |
| NFR-008 | Prompt files in llm/prompts/ shall not change after creation. | Hash check (NFR-007). | Must |
| NFR-009 | Set 3 shall be protected from accidental runs. | test_set3_guard.py: refuses without --final, without --reason, without FROZEN.md, and creates no log or folder when refusing. | Must |
| NFR-010 | Threat report text and generated rules shall not leave the machine during generation. | All LLM calls go to localhost:11434; inspection of llm/ and demo/. | Must |
| NFR-011 | The dashboard shall listen on localhost only and stores no credentials or secrets. | Inspection of dashboard/app.py and the repository. Authentication is out of scope for FYP-I. | Should |

### 5.4 Reliability and Availability

| ID | Requirement | Measure / how verified | Priority |
|---|---|---|---|
| NFR-012 | The gate shall give the same verdict every time for the same rule, technique and set. | Repeat runs of the test suite; the gate has no random parts. | Must |
| NFR-013 | The same model, prompt, seed and temperature shall give the same rule. | Verified: runs 20261104_1503 and 20261106_1338 gave identical results. | Should |
| NFR-014 | If the TAXII server cannot be reached, ingestion, refresh and prioritisation shall continue with local data and not crash. | test_taxii_ingest.py (test_fallback_when_taxii_down), test_taxii_connector.py (test_server_down_keeps_local_lookup), test_prioritisation.py (test_local_fallback). | Must |
| NFR-015 | API errors shall return a JSON error message with status 400, 404, 500 or 503, not an unhandled crash. | test_dashboard.py (test_export_api_bad_format, test_export_api_missing_rule); inspection of dashboard/app.py. | Should |

### 5.5 Usability Requirements

| ID | Requirement | Measure / how verified | Priority |
|---|---|---|---|
| NFR-016 | Every gate verdict shall be shown with a text label and a one-line reason, not by colour alone. | Inspection of the Gate Validator and Pipeline views; test_gate_api_* in test_dashboard.py check the returned verdict and reason. | Must |
| NFR-017 | The Pipeline view shall offer sample threat report scenarios so a new user can run it without writing text. | Inspection of the Pipeline view. | Should |
| NFR-018 | The dashboard shall offer light and dark themes. | Manual check in the browser. | Could |
| NFR-019 | The interface language shall be English. | Inspection. | Must |

### 5.6 Maintainability, Portability and Scalability

| ID | Requirement | Measure / how verified | Priority |
|---|---|---|---|
| NFR-020 | The system shall keep an automated test suite that runs without a GPU or Ollama. | 258 pytest tests across 26 files, all passing (02/12/26). | Must |
| NFR-021 | Each stage (ingestion, generation, validation, coverage, export, IOC, prioritisation) shall be a separate Python module that can run and be tested alone. | Inspection of the folder layout; one test file per module. | Should |
| NFR-022 | The system shall run on Windows 11 with Python 3.13, with no cloud service, paid API or Docker. | Installation on the reference PC. | Must |
| NFR-023 | The whole platform shall run on open-source components at zero licensing cost. | Inspection of dependencies (Section 3.3). | Must |
| NFR-024 | A new log type shall be addable by adding a field schema and a technique file, without changing the gate's verdict logic. | Registry, file creation and network were added this way (FR-018 to FR-021). | Should |
| NFR-025 | The prioritisation and coverage modules shall handle the full ATT&CK lookup (706 techniques). | test_prioritisation.py; test_attack_lookup.py. | Should |

---

## 6. Data Requirements

| Data entity | Description | Key attributes |
|---|---|---|
| Technique definition | A supported technique with its synthetic events (68 in total) | technique ID, image, shown command line or value, variant, benign, description, set, log type, reference rule file |
| Synthetic event | One flat Sysmon-style event used by the gate | Process creation: Image, CommandLine, ParentImage, ParentCommandLine, OriginalFileName, User, IntegrityLevel, Description, Product, Company. Registry: EventType, TargetObject, Details, Image, User. File: TargetFilename, Image, User. Network: Image, DestinationIp, DestinationPort, DestinationHostname, Initiated, Protocol, User |
| Sigma rule | A YAML detection rule written by a model or taken from SigmaHQ | title, logsource (category, product), detection (selections, condition), level, tags |
| Gate result | The outcome of testing one rule | syntax_ok, fires_shown, fires_variant, fires_benign, single_pass, strict_pass, verdict, error |
| Experiment run | One batch run saved in results/runs/<timestamp>_<set>_<prompt>/ | date, models, prompt version, set, temperature, repeats, seed, per-rule rows, summary |
| Coverage row | One technique in the coverage template | technique ID, ATT&CK name, tactics, sets, best verdict, URL |
| ATT&CK lookup entry | One technique from MITRE's catalogue (706) | ID, name, tactics, URL |
| Threat group mapping | A group and the techniques it uses (from TAXII) | group name, technique IDs |
| Backlog entry | One ranked technique | ID, name, tactics, group_count, top_groups, in_pipeline, covered, set |
| IOC result | Indicators from one text | ipv4, domains, urls, hashes (value, type) |
| Frozen record | Pre-registered configuration | file path, SHA-256 hash, model, quantisation, prompt, temperature, seed |
| Set 3 use log | Audit record of each final test run | date, models, prompt, reason |

**Data retention, backup and privacy:** All data is stored as local files (CSV, JSON, YAML, Markdown). There is no database; the gate's SQLite table exists in memory only for one evaluation. Run folders are kept permanently and never overwritten; the project's working rules forbid deleting them. Backup is through the git repository; the 55 MB STIX bundle and the TAXII cache are excluded by .gitignore and can be downloaded again. Only the local user of the PC has access. No personal data is stored.

---

## 7. User Documentation
- README.md: installation, running the demo, dashboard, tests, coverage builder and experiments; folder map.
- docs/DEMO_SCRIPT.md: five-minute demonstration plan.
- docs/FYP1_LLM_testing_report.md and docs/FYP1_FINAL_RESULTS.md: full experiment results and reproduction steps.
- results/FINAL_set3_report.md: final Set 3 evaluation.
- coverage/README.md and coverage/COVERAGE.md: coverage template definition and results.
- demo/sample_rules/README.md: the four real model rules used in the gate demo.
- docs/SDS_README.md: design reference for developers.
- FROZEN.md and SET3_LOCK.md: pre-registered configuration and Set 3 lock.
- In-app help: each gate verdict shows a reason; the Pipeline view has sample scenarios. No separate online help system.

---

## 8. Acceptance Criteria
Approval: the supervisor accepts the system when the criteria below are met at the FYP-I evaluation. Test evidence is the pytest output (258 passed) and a live demonstration.

| Req. ID | Acceptance criterion | Verification method |
|---|---|---|
| FR-001 | Given a paragraph that contains "whoami.exe /priv", when the CLI demo runs, then the supported technique and that command line are identified. | Demo (demo/samples/sample1.txt); test_demo.py |
| FR-001 | Given a paragraph about an unsupported technique, when the CLI demo runs, then it prints "no supported technique found" and makes no rule. | Demo (sample4.txt); test_demo.py (test_demo_wrong_technique) |
| FR-004 | Given TAXII cannot be reached, when a group is ingested, then source is "local_fallback" and 44 techniques are returned. | Test (test_fallback_when_taxii_down) |
| FR-006, FR-007 | Given text with "hxxp://evil[.]com" and a SHA256 hash, when IOCs are extracted, then the URL is returned as http://evil.com and the hash is typed sha256. | Test (test_ioc_extract.py) |
| FR-013, FR-015 | Given broken YAML, when the gate runs, then the verdict is SYNTAX_ERROR. | Test (test_pipeline_set*_broken_yaml) |
| FR-014, FR-015 | Given a rule that copies the shown command line, when the strict gate runs, then the verdict is TOO_NARROW. | Test (test_pipeline_set*_copy_rules_too_narrow; test_copy_rules_pass_single_and_fail_strict) |
| FR-015 | Given a rule that fires on every event, when the gate runs, then the verdict is NOISY. | Test (test_pipeline_set*_always_fires_noisy) |
| FR-016 | Given a rule with any verdict other than PASS, when results are shown, then it is not marked ready. | Test and demo (demo/gate_demo.py with rules a to d) |
| FR-018 to FR-021 | Given a registry, file or network technique, when its reference-style rule is scored, then the gate uses the matching field schema and returns a verdict. | Test (test_logsources.py, test_file_network_logsources.py) |
| FR-022 to FR-024 | Given a valid Sigma rule, when it is exported to splunk and kql, then non-empty queries are returned; an unknown format returns HTTP 400. | Test (test_rule_export.py; test_export_api_*) |
| FR-025 to FR-027 | Given the saved runs, when build_coverage.py runs, then 44 rows are written with names, tactics and best verdicts. | Test (test_coverage.py, test_rows_count) |
| FR-028 to FR-030 | Given TAXII group data, when the backlog is built, then uncovered pipeline techniques come first and each entry has the required fields. | Test (test_prioritisation.py) |
| FR-031 to FR-037 | Given the Flask server is running, when each API endpoint is called, then it returns HTTP 200 with JSON. | Test (test_dashboard.py, test_json_api_endpoints); demo |
| FR-041 | Given no --final flag, when a Set 3 run is requested, then it is refused and no folder or log line is created. | Test (test_set3_guard.py) |
| NFR-002 | Given any rule, when the gate runs, then it finishes in under 1 second. | Measured timing |
| NFR-007 | Given unmodified frozen files, when check_frozen.py runs, then it exits with code 0. | Test (test_check_frozen_current_passes) |
| NFR-020 | Given the repository, when pytest runs, then all 258 tests pass. | Test run |

---

## 9. Requirements Traceability Matrix
Design references are the section numbers of the SDS (docs/ATIDEP_SDS.docx). Test case IDs are defined in Appendix A. Status values: Tested = implemented and covered by an automated test; Implemented = built and checked by inspection or demo, no automated test; Measured = checked by a recorded measurement; Planned = not yet verified.

| Req. ID | Use case | Design reference (SDS section) | Test case ID | Status | Priority |
|---|---|---|---|---|---|
| FR-001 | UC-DE-01 | SDS 5.4.1 | TC-05, TC-07 | Tested | Must |
| FR-002 | UC-DE-05 | SDS 5.4.4 | TC-17 | Tested | Should |
| FR-003 | UC-DE-05 | SDS 5.4.4 | TC-18 | Tested | Should |
| FR-004 | UC-DE-05 | SDS 5.4.4 | TC-18 | Tested | Should |
| FR-005 | UC-DE-05 | SDS 5.4.4 | TC-17 | Tested | Should |
| FR-006 | UC-DE-04 | SDS 5.4.8 | TC-10 | Tested | Could |
| FR-007 | UC-DE-04 | SDS 5.4.8 | TC-10 | Tested | Could |
| FR-008 | UC-DE-01, UC-DE-04 | SDS 5.4.8, 5.5.2 | TC-10 | Tested | Could |
| FR-009 | UC-DE-01, UC-RES-01 | SDS 5.4.2 | TC-07, TC-20 | Tested | Must |
| FR-010 | UC-DE-01, UC-RES-01 | SDS 5.4.2, 5.4.6 | TC-11, TC-12 | Tested | Must |
| FR-011 | UC-DE-01, UC-RES-01 | SDS 5.4.2 | TC-14, TC-15, TC-16 | Tested | Must |
| FR-012 | UC-RES-01 | SDS 5.4.2 | TC-20 | Tested | Should |
| FR-013 | UC-DE-02 | SDS 5.4.3 | TC-08, TC-13 | Tested | Must |
| FR-014 | UC-DE-02 | SDS 5.4.3, 5.4.5 | TC-13, TC-23 | Tested | Must |
| FR-015 | UC-DE-02 | SDS 5.4.3 | TC-02, TC-13, TC-21 | Tested | Must |
| FR-016 | UC-DE-01, UC-DE-02 | SDS 5.4.3 | TC-06, TC-13 | Tested | Must |
| FR-017 | UC-DE-02, UC-RES-01 | SDS 5.4.3 | TC-21 | Tested | Must |
| FR-018 | UC-DE-02, UC-RES-01 | SDS 5.4.6 | TC-11 | Tested | Should |
| FR-019 | UC-DE-02, UC-RES-01 | SDS 5.4.6 | TC-11 | Tested | Should |
| FR-020 | UC-DE-02, UC-RES-01 | SDS 5.4.5, 5.4.6 | TC-11, TC-12 | Tested | Should |
| FR-021 | UC-DE-02, UC-RES-01 | SDS 5.4.6 | TC-11, TC-12 | Tested | Should |
| FR-022 | UC-DE-03 | SDS 5.4.7 | TC-19 | Tested | Should |
| FR-023 | UC-DE-03 | SDS 5.4.7 | TC-19 | Tested | Should |
| FR-024 | UC-DE-03 | SDS 5.4.7, 5.5.2 | TC-05, TC-19 | Tested | Should |
| FR-025 | UC-SOC-01 | SDS 5.4.10 | TC-04 | Tested | Must |
| FR-026 | UC-SOC-01 | SDS 5.4.10, 5.1.2 | TC-04, TC-01 | Tested | Must |
| FR-027 | UC-SOC-01 | SDS 5.4.10 | TC-04 | Tested | Must |
| FR-028 | UC-SOC-02 | SDS 5.4.9 | TC-09 | Tested | Could |
| FR-029 | UC-SOC-02 | SDS 5.4.9 | TC-09 | Tested | Could |
| FR-030 | UC-SOC-02 | SDS 5.4.9, 5.5.2 | TC-09 | Tested | Could |
| FR-031 | UC-SOC-01 | SDS 3.1, 5.5.2 | TC-05 | Tested | Must |
| FR-032 | UC-SOC-01 | SDS 5.5.1 | TC-05 | Tested (API); view by demo | Should |
| FR-033 | UC-SOC-01 | SDS 5.5.1 | TC-05 | Tested (API); view by demo | Must |
| FR-034 | UC-SOC-03 | SDS 5.5.1 | TC-05 | Tested (API); view by demo | Should |
| FR-035 | UC-DE-02 | SDS 5.5.1, 5.5.2 | TC-05 | Tested (API); view by demo | Must |
| FR-036 | UC-DE-01, UC-DE-05 | SDS 5.5.1, 5.3.2 | TC-05, TC-18 | Tested (API); view by demo | Should |
| FR-037 | UC-SOC-02 | SDS 5.5.1 | TC-09 | Tested (API); view by demo | Could |
| FR-038 | UC-RES-01 | SDS 5.3.2, 5.4.2 | TC-20 | Tested | Must |
| FR-039 | UC-RES-01, UC-SOC-03 | SDS 5.1.2 | TC-25 | Tested | Must |
| FR-040 | UC-RES-01, UC-SOC-03 | SDS 5.1.2 | TC-20, TC-25 | Tested | Must |
| FR-041 | UC-RES-02 | SDS 5.3.3, 5.6 | TC-22 | Tested | Must |
| NFR-001 | UC-RES-01 | SDS 5.4.2 | Run CSV timing | Measured | Must |
| NFR-002 | UC-DE-02 | SDS 5.4.3 | Run timing | Measured | Must |
| NFR-003 | UC-SOC-01 | SDS 5.5.1 | - | Timed 03/12/26 (5 of 6 views) | Should |
| NFR-004 | UC-DE-02 | SDS 5.4.3, 5.6 | TC-13, TC-21 | Tested | Must |
| NFR-005 | - | SDS 5.6 | Inspection | Implemented | Must |
| NFR-006 | UC-RES-01 | SDS 5.1.2, 5.6 | TC-06 | Tested | Must |
| NFR-007 | UC-RES-03 | SDS 5.6 | TC-03 | Tested | Must |
| NFR-008 | UC-RES-03 | SDS 5.6 | TC-03 | Tested | Must |
| NFR-009 | UC-RES-02 | SDS 5.3.3, 5.6 | TC-22 | Tested | Must |
| NFR-010 | UC-DE-01 | SDS 3.3, 5.6 | Inspection | Implemented | Must |
| NFR-011 | - | SDS 3.3, 5.6 | Inspection | Implemented | Should |
| NFR-012 | UC-DE-02 | SDS 5.4.3 | TC-13 | Tested | Must |
| NFR-013 | UC-RES-01 | SDS 5.4.2 | Run comparison | Measured | Should |
| NFR-014 | UC-DE-05, UC-SOC-02 | SDS 5.4.4, 5.4.9 | TC-09, TC-17, TC-18 | Tested | Must |
| NFR-015 | All | SDS 5.5.2, 5.6 | TC-05 | Tested | Should |
| NFR-016 | UC-DE-02 | SDS 5.5.1 | TC-05 | Tested | Must |
| NFR-017 | UC-DE-01 | SDS 5.5.1 | Demo | Implemented | Should |
| NFR-018 | All | SDS 5.5.1 | Demo | Implemented | Could |
| NFR-019 | All | SDS 5.5.1 | Inspection | Implemented | Must |
| NFR-020 | - | SDS 7 | All TC | Tested | Must |
| NFR-021 | - | SDS 3.1, 3.2 | All TC | Tested | Should |
| NFR-022 | - | SDS 3.3, 3.4 | Installation | Implemented | Must |
| NFR-023 | - | SDS 3.4 | Inspection | Implemented | Must |
| NFR-024 | - | SDS 5.4.6 | TC-11, TC-12 | Tested | Should |
| NFR-025 | UC-SOC-02 | SDS 5.4.9 | TC-01, TC-09 | Tested | Should |

---

## References
[1] The MITRE Corporation, "MITRE ATT&CK." [Online]. Available: https://attack.mitre.org/

[2] CardinalOps, "State of SIEM Detection Risk," 5th Annual Report, Jun. 2025. [Online]. Available: https://cardinalops.com/wp-content/uploads/2025/06/25-CardinalOps-2025-State-of-SIEM-Report.pdf

[3] Anvilogic and SANS Institute, "2025 State of Detection Engineering Report," Feb. 2025. [Online]. Available: https://www.anvilogic.com/report/state-of-detection-engineering

[4] M. Xu, H. Wang, J. Liu, X. Li, Z. Yu, W. Han, H. W. Lim, J. S. Dong, and J. Zhang, "ThreatPilot: Attack-Driven Threat Intelligence Extraction," arXiv:2412.10872, Dec. 2024.

[5] Y. Schwartz, L. Ben-Shimol, D. Mimran, Y. Elovici, and A. Shabtai, "LLMCloudHunter: Harnessing LLMs for Automated Extraction of Detection Rules from Cloud-Based CTI," arXiv:2407.05194, 2024.

[6] A. Shukla, P. A. Gandhi, Y. Elovici, and A. Shabtai, "RuleGenie: SIEM Detection Rule Set Optimization," arXiv:2505.06701, May 2025.

[7] "CTI-REALM: Benchmark to Evaluate Agent Performance on Security Detection Rule Generation Capabilities," arXiv:2603.13517, Mar. 2026.

[8] IEEE Std 830-1998, IEEE Recommended Practice for Software Requirements Specifications.

References [2] to [7] are taken from the approved project proposal (ATIDEP_FYP1_Proposal.md). [1] and [8] are standard sources. Accessed dates for [1], [2] and [3]: [TO FILL].

---

## Appendices

### Appendix A: Test Case Catalogue
All tests run with `python -m pytest tests/ -v` (258 passed on 02/12/26). Counts are the number of test functions per file.

| Test case ID | File | Tests | What it checks |
|---|---|---|---|
| TC-01 | tests/test_attack_lookup.py | 12 | ATT&CK lookup names, tactics and URLs |
| TC-02 | tests/test_analyze_results.py | 4 | Failure analysis: duplicate YAML keys, padded values, copied line is TOO_NARROW on Set 2 |
| TC-03 | tests/test_check_frozen.py | 2 | Frozen hash check passes and detects a mismatch |
| TC-04 | tests/test_coverage.py | 16 | Coverage rows, verdicts, HTML, frozen configuration numbers |
| TC-05 | tests/test_dashboard.py | 19 | Data loader and all REST endpoints, including gate, pipeline and export |
| TC-06 | tests/test_gate_demo.py | 5 | Gate demo on the four sample rules; results/ unchanged |
| TC-07 | tests/test_demo.py | 9 | CLI demo: extraction, refusal of unsupported input, gate (Ollama mocked) |
| TC-08 | tests/test_diagnose_run.py | 2 | A bad modifier chain is a syntax error; modifier chains are extracted |
| TC-09 | tests/test_prioritisation.py | 17 | Backlog ranking, fields, fallback, API filters and limit |
| TC-10 | tests/test_ioc_extract.py | 29 | IOC extraction, refanging, false positives, pipeline integration |
| TC-11 | tests/test_logsources.py | 25 | Field schemas, field inference, registry techniques and scoring |
| TC-12 | tests/test_file_network_logsources.py | 19 | File and network techniques and scoring |
| TC-13 | tests/test_scoring_pipeline.py | 13 | Verdicts for copied, broken, never-firing, always-firing and good rules on Sets 1 to 3 |
| TC-14 | tests/test_prompts.py | 2 | Prompt v1 and v2 structure |
| TC-15 | tests/test_prompt_v2_1.py | 2 | Prompt v2_1 structure |
| TC-16 | tests/test_prompts_v3.py | 5 | Prompt v3a and v3b structure |
| TC-17 | tests/test_taxii_connector.py | 4 | TAXII refresh: server down, too few techniques, good result, check mode |
| TC-18 | tests/test_taxii_ingest.py | 7 | Group ingestion, unknown group, fallback, revoked objects |
| TC-19 | tests/test_rule_export.py | 20 | SPL, KQL and SQLite export |
| TC-20 | tests/test_runner_options.py | 4 | Runner options (temperature, seed, num_ctx) reach the Ollama request; repair hint is opt-in; prompts v2_1, v3a, v3b accepted |
| TC-21 | tests/test_strict_gate_sanity.py | 2 | Copied rules pass single gate and fail strict gate |
| TC-22 | tests/test_set3_guard.py | 4 | Set 3 guard refusals |
| TC-23 | tests/test_set3_sanity.py | 4 | Set 3 has 20 techniques with no overlap; copied rules are TOO_NARROW; variant types; descriptions |
| TC-24 | tests/test_gap_fixes.py | 26 | Dashboard pipeline extraction and drafting (all 44 attack lines found, no-technique result, scoring error gives ERROR, model fallback is labelled); API input checks (non-JSON bodies, wrong types, technique not in set, field from another log type, all six sets); TAXII cache; coverage numbers agree across dashboard, backlog and template; old runs re-scored; CLI demo verdict order |
| TC-25 | tests/test_run_folder.py | 3 | Each batch run is saved in its own timestamped folder with rule files, results CSV, summary and settings (FR-039, FR-040; fake model) |
| TC-26 | tests/test_group_cache.py | 3 | Priority backlog saves MITRE group data and uses the saved copy when MITRE is down |

Validator sanity scripts (run separately, not counted in the 258): validator/test_real.py, validator/test_set1_variants.py, validator/test_set2_real_rules.py, validator/test_set3_real_rules.py. They check that real SigmaHQ rules behave as expected on the synthetic events.

### Appendix B: Open Issues (TBD List)

| Issue # | Open issue / TBD | Owner | Due date |
|---|---|---|---|
| 1 | The dashboard Pipeline view finds the technique by matching program names in the text, not with an NLP model. It supports only the 44 process creation techniques. It is not yet tested with a full set of real threat reports. | Abdul Rafy | FYP-II |
| 2 | File creation and network connection prompts are at baseline (v1) only. Strict pass: file 0/8 for both models, network 1/8 for both (temperature 0, 1 repeat, 26/11/26). | Abdul Rafy | FYP-II |
| 3 | Dashboard load time (NFR-003) was measured on 03/12/26 for five views. Priority Backlog depends on MITRE (about 3 minutes for the first download, then cached for one hour). | Abdul Rafy | [TO FILL] |
| 4 | Synthetic logs are hand-written, one benign event per technique; some Set 2 variants need knowledge the prompt does not give (T1489, T1090, T1490, T1059). | Muhammad Owais | FYP-II |
| 5 | MITRE's TAXII server answers repeated requests with HTTP 429. ATIDEP caches TAXII results for 1 hour and falls back to local data, so group counts show 0 until the server answers again. | Abdul Rafy | FYP-II |
| 6 | Project code, submission date, document v1.0 date and reference access dates. | Abdul Ahad | [TO FILL] |

### Appendix C: Requirement ID Mapping (version 1.0 to 2.0)

| v1.0 ID | v2.0 ID | Note |
|---|---|---|
| FR-01 | FR-001 | |
| FR-02 | FR-002 | |
| FR-03 | FR-003 | |
| FR-04 | FR-004, FR-005 | Split: ingestion fallback and lookup refresh threshold |
| FR-05 | FR-009 | |
| FR-06 | FR-010 | |
| FR-07 | FR-011 | |
| FR-08 | FR-012 | |
| FR-09 | FR-013 | |
| FR-10 | FR-014 | |
| FR-11 | FR-015 | |
| FR-12 | FR-016 | |
| FR-13 | FR-017 | |
| FR-14 | NFR-002 | Timing is a performance requirement |
| FR-15 to FR-17 | FR-025 to FR-027 | |
| FR-18 | FR-031 | |
| FR-19 | FR-032 | |
| FR-20 | FR-033 | |
| FR-21 | FR-034 | |
| FR-22 | FR-035 | |
| FR-23 | FR-036 | |
| FR-23b | FR-037 | |
| FR-24 to FR-27 | FR-038 to FR-041 | |
| FR-28 to FR-31 | FR-018 to FR-021 | |
| FR-32 to FR-34 | FR-022 to FR-024 | |
| FR-35 to FR-37 | FR-006 to FR-008 | |
| FR-38 to FR-40 | FR-028 to FR-030 | |
| NFR-01 to NFR-03 | NFR-001 to NFR-003 | |
| NFR-04 to NFR-06 | NFR-012 to NFR-014 | |
| NFR-07 to NFR-09 | NFR-007 to NFR-009 | |
| NFR-10 | NFR-022 | |
| NFR-11 | NFR-020 | |
| NFR-12 | NFR-023 | |

### Appendix D: Test Sets and Results Summary

Process creation sets:

| Set | Techniques | Purpose | Prompt tuning | Status |
|---|---|---|---|---|
| Set 1 | 12 | Development | Yes | Closed after prompt round 3 (2026-11-11) |
| Set 2 | 12 | Baseline for prompt v1 only | No | Run once, not run again |
| Set 3 | 20 | Final clean test | No | Pre-registered 2026-11-11, run once |

Final results on Set 3 (strict gate, first try, temperature 0.2, 3 repeats, seed 100, Q4_K_M, 60 rules per row):

| Model | Prompt | Role | Strict pass | Techniques passed (at least 2 of 3) |
|---|---|---|---|---|
| qwen2.5-coder:14b | v3b | Primary | 57/60 (95.0%) | 19/20 |
| qwen2.5-coder:7b | v3a | Comparison | 58/60 (96.7%) | 20/20 |
| qwen2.5-coder:14b | v1 | Baseline | 47/60 (78.3%) | 16/20 |
| qwen2.5-coder:7b | v1 | Baseline | 35/60 (58.3%) | 11/20 |

Multi-logsource baselines (strict gate, temperature 0, 1 repeat, 8 rules per model, 2026-11-26):

| Log type | Prompt | qwen2.5-coder:14b | qwen2.5-coder:7b | Syntax errors |
|---|---|---|---|---|
| Registry | registry_v1 | 4/8 | 3/8 | 0 |
| Registry | registry_v2 | 4/8 | 4/8 | 0 |
| File creation | file_v1 | 0/8 | 0/8 | 2 (7b) |
| Network connection | network_v1 | 1/8 | 1/8 | 0 |

These multi-logsource numbers are first-prompt baselines. They show that the gate works on the new log types; they are not tuned accuracy results.

Research question evidence:
- RQ1 (can a local LLM write correct Sigma rules?): Set 3 results above.
- RQ2 (does automated validation reduce broken rules?): under prompt v1, 37.5% of rules from qwen2.5-coder:7b that a single gate approved failed the hidden variant on Set 3; the strict gate rejected them. With the frozen prompts this gap fell to 5% or less. On Set 2 (prompt v1), a single gate would have approved 10, 9 and 6 of 12 rules for qwen2.5-coder:7b, qwen2.5-coder:14b and mistral-rules; the strict gate approved 2, 2 and 0.

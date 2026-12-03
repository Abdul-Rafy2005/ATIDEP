# ATIDEP Software Design Specification (SDS) - Source

Source file for `docs/ATIDEP_SDS.docx`. Built by a script; edit this file and rebuild. Requirement IDs, use case IDs and test case IDs are those of SRS version 2.0 (`docs/SRS_README.md`). Facts checked against the code on 2 December 2026 (255 tests passing).

## Cover Page

| Field | Value |
|---|---|
| Document title | ATIDEP - Software Design Specification |
| Subtitle | Automated Threat-Informed Detection Engineering Platform |
| Version | 1.0 |
| Project Code | [TO FILL] |
| Supervisor | Dr. Shahbaz Siddiqui |
| Co-Supervisor | N/A |
| Project Team | Abdul Rafy - 23P-0560; Abdul Ahad - 23P-0625; Muhammad Owais - 23K-5544 |
| Submission Date | 05 December 2026 |
| School | FAST School of Computing |
| University | National University of Computer and Emerging Sciences, Karachi Campus |

## Document Information

| Field | Value |
|---|---|
| Customer | N/A - academic project, FAST School of Computing, NUCES Karachi |
| Project | Automated Threat-Informed Detection Engineering Platform (ATIDEP) |
| Document | Software Design Specification (SDS) |
| Document version | 1.0 |
| Related SRS version | 2.0 |
| Status | Draft |
| Author(s) | Abdul Rafy, Abdul Ahad, Muhammad Owais |
| Approver(s) | Dr. Shahbaz Siddiqui (Supervisor) |
| Issue date | 05/12/2026 |
| Document location | https://github.com/Abdul-Rafy2005/ATIDEP (file docs/ATIDEP_SDS.docx) |

## Document History

| Version | Name of person | Date | Description of change |
|---|---|---|---|
| 1.0 | Abdul Rafy | 05/12/26 | Document created |

## Document Sign-Off

| Version | Sign-off authority | Signature | Sign-off date |
|---|---|---|---|
| 1.0 | Supervisor | | |

## Definitions, Acronyms and Abbreviations

| Term | Description |
|---|---|
| API | Application programming interface; here, the HTTP endpoints of the Flask server and of Ollama. |
| ATIDEP | Automated Threat-Informed Detection Engineering Platform. |
| ATT&CK | MITRE's knowledge base of adversary tactics and techniques, with IDs such as T1547.001. |
| Benign event | A harmless near-miss execution of the same program or log type; a rule that fires on it is NOISY. |
| CLI | Command-line interface. |
| CSV | Comma-separated values, a plain-text table format. |
| CTI | Cyber threat intelligence. |
| DFD | Data flow diagram. |
| ER | Entity-relationship (diagram or model). |
| FR / NFR | Functional / non-functional requirement, numbered as in the SRS. |
| Frozen file | A prompt, test set or scoring file whose SHA-256 hash is recorded in FROZEN.md and not changed afterwards. |
| FYP, FYP-1, FYP-2 | Final Year Project; its first phase (Fall 2026, this document) and its second phase. |
| Gate | The validation stage that tests a Sigma rule: syntax, shown event, variant event, benign event. |
| IOC | Indicator of compromise: an IP address, domain, URL or file hash. |
| JSON | JavaScript Object Notation. |
| KQL | Kusto Query Language (Microsoft Defender). |
| LLM | Large language model. |
| Log type | One of four Sysmon event types the gate supports: process creation, registry, file creation, network connection. |
| Ollama | A server that runs LLMs locally and exposes an HTTP API. |
| pySigma | Python library that parses Sigma rules and converts them to backend queries. |
| RDBMS | Relational database management system. |
| REST | Representational State Transfer; an interface style using HTTP endpoints and JSON. |
| SDS / SRS | Software Design / Requirements Specification. |
| Set 1, 2, 3 | The three process creation test sets: 12 techniques for development, 12 for a baseline, 20 for the final test (44 in total). |
| Shown, variant event | The event with the attack line given to the model / a hidden variant with altered flags, values or order. |
| SHA-256 | A hash function that gives a 256-bit digest; used to detect changes to frozen files. |
| SIEM | Security information and event management system. |
| Sigma | An open, vendor-neutral YAML format for detection rules. |
| SPA | Single-page application. |
| SPL | Search Processing Language (Splunk). |
| SQLite | A file-based relational engine; here it runs in memory to evaluate rules. |
| STIX / TAXII | Format / protocol for exchanging CTI (version 2.1). |
| Strict gate, single gate | Strict: the rule must fire on the shown and variant events and stay quiet on the benign event. Single: shown and benign events only. |
| Sysmon | Windows system monitor; Event ID 1 is process creation, 3 network connection, 11 file creation, 12 and 13 registry. |
| TTP | Tactics, techniques and procedures. |
| UC | Use case, identified as UC-<role>-<number> in the SRS. |
| UML | Unified Modeling Language. |
| Verdict | The gate outcome: SYNTAX_ERROR, MISSED_SHOWN, NOISY, TOO_NARROW, PASS (the dashboard pipeline can also show ERROR). |
| YAML | A human-readable data format; Sigma rules are written in it. |

## 1. Introduction

### 1.1 Purpose of Document
This document describes how the FYP-1 prototype of ATIDEP is designed to meet the requirements in the SRS, version 2.0 [1]. It follows the layout of IEEE Std 1016-2009 [2] as adapted by the FAST School of Computing template. It records the architecture, the module decomposition, the data stores, the interfaces and the reasons for the main design decisions. Section 6 traces every SRS requirement to a design element.

### 1.2 Intended Audience
The supervisor, Dr. Shahbaz Siddiqui, uses this document to review the design before sign-off. The evaluation committee uses it to judge how the system is built and why. The project team and any developer who extends the system in FYP-2 use it as the reference for module boundaries and interfaces.

### 1.3 Project Overview
ATIDEP turns the techniques described in a threat report, or the techniques of a threat group published through STIX/TAXII, into Sigma detection rules. A local large language model drafts each rule. An automated gate then tests it on synthetic Windows events (process creation, registry, file creation, network connection) before the rule is called ready. Coverage over 44 ATT&CK techniques is reported on a six-view dashboard. The system also exports rules to Splunk SPL and Microsoft Defender KQL, extracts IOCs from report text, and ranks techniques by threat group usage. The problem, objectives and use cases are in SRS Sections 2.2, 2.6 and 4.3 and are not repeated here.

### 1.4 Scope of the Design
The design covers every functional and non-functional requirement in SRS Sections 4.4 and 5. Work that the SRS defers to FYP-2 is outside this design: NLP extraction, YARA generation, Elastic EQL export, behavioural profiling with an LSTM, automatic log generation, a relational database, dashboard login, and deployment on commercial SIEMs. Where the design leaves a deliberate hook for that work, it is named in Section 4.

### 1.5 Document Conventions and References
Diagrams use UML 2.x notation [3]. Data flow diagrams use rounded boxes for processes, open boxes for data stores and plain boxes for external entities. Each figure has a number and a caption below it and is explained in the text. Module, file and endpoint names are written as they appear in the repository. Requirement and use case IDs (FR-###, NFR-###, UC-<role>-##) are those of the SRS. The external specifications used here are cited where they appear and listed in References in order of first citation.

## 2. Design Considerations

Four questions had to be settled first: how a rule can be tested without a SIEM, how every reported number can be reproduced later, how the system keeps working when the TAXII server or the model server is unavailable, and where a prototype with 44 process creation techniques should keep its data. The answers appear as goals in Section 2.3 and as decisions in Section 4.

### 2.1 Assumptions and Dependencies
The assumptions of SRS Section 2.11 apply. At design level the system also assumes that Ollama listens on localhost:11434 with qwen2.5-coder:14b and qwen2.5-coder:7b pulled, and that the Python packages in Section 3.4 are installed. The lookup file `data/attack_lookup.json` is rebuilt by `data/build_attack_lookup.py` from the 55 MB STIX bundle, which is downloaded once and kept out of the repository. The React front end is built with `npm run build` and served by Flask from `dashboard/frontend/dist/`. The only external service is the public MITRE TAXII server, which needs no credentials.

### 2.2 Design Constraints
Five constraints from SRS Section 2.10 shape the design most. All inference is local, so the LLM layer talks only to Ollama on the same machine. Rules are tested on flat Sysmon-style events of four log types; the validator picks the table columns from the event (Section 5.4.6). Prompts use a 4096-token context and temperature 0.2, and prompts, test sets and scoring logic are frozen by hash before the Set 3 evaluation. The back end is Flask and the front end is React 19 with Vite 8, TypeScript and Tailwind CSS v4. The timing limits of NFR-001 to NFR-003 (10 s per generated rule, 1 s per gate evaluation, 3 s dashboard load) apply on the reference workstation.

### 2.3 Design Goals and Principles
The goals are ranked; where two conflict, the lower number wins.

| Quality goal | Priority | How the design supports it |
|---|---|---|
| Reproducibility | 1 | Prompts are frozen files whose SHA-256 hashes are pre-registered in FROZEN.md and checked by tools/check_frozen.py (NFR-007, NFR-008). Runs use a fixed seed and temperature (NFR-013) and write to new timestamped folders that are never rewritten (NFR-006). Set 3 is locked in SET3_LOCK.md and runs only with --final and --reason (NFR-009). |
| Local-first operation | 2 | Inference goes only to Ollama on localhost:11434. The only outbound connection is HTTPS to the MITRE TAXII server for public ATT&CK data. No report text, rule or log leaves the machine (NFR-010, NFR-022, NFR-023). |
| Fallback by default | 3 | If the TAXII server fails or times out, ingestion returns the 44 supported techniques with source local_fallback, and the backlog uses local data (FR-004, NFR-014). A lookup refresh that returns fewer than 500 techniques is rejected and the local file is kept (FR-005). In the dashboard pipeline, a missing Ollama or model falls back to the stored SigmaHQ reference rule, labelled as such. |
| Modularity and testability | 4 | Extraction, generation, validation, coverage, export, IOC extraction and prioritisation are separate Python modules that run and are tested alone. 255 tests in 25 files exercise them without a GPU or Ollama (NFR-020, NFR-021). |
| Deterministic, fast validation | 5 | pySigma converts the rule to SQL and a fresh in-memory SQLite table evaluates it, so the same inputs always give the same verdict (NFR-012), in about 4 ms per rule (re-scoring 868 saved rules took 3.6 s), against the 1 s limit of NFR-002. |
| Safety of evaluation | 6 | Events are rows of text. Nothing in a report, an event or a rule is executed; a rule can only be turned into a query and run on those rows (NFR-004, NFR-005). A gate error gives verdict ERROR, never PASS. |
| Usability | 7 | Six views with a fixed sidebar, a live four-check list in the Gate Validator, a text label and a reason with every verdict, and real error messages. Dark mode is the default with a light toggle (NFR-016, NFR-017, NFR-018). |
| Extensibility to FYP-2 | 8 | Stage boundaries are function calls with plain inputs and outputs. A new log type needs only a field schema and a technique file (NFR-024). All reads for the dashboard pass through dashboard/data_loader.py, so storage can change without touching the views. |

Two trade-offs deserve mention. Reproducibility is bought with rigidity: a frozen prompt cannot be improved in place, so every improvement is a new file and a new run. Local inference removes cost and data exposure but ties generation speed to one GPU: the 14b model averaged 6.27 s per rule on Set 3 and 8.21 s on Set 1 with the frozen prompt, so the 10 s limit of NFR-001 holds on average with limited margin.

### 2.4 Risks and Volatile Areas
Impact is rated high (H), medium (M) or low (L).

| Risk / volatile area | Impact | Design mitigation |
|---|---|---|
| Model availability: Ollama stopped or a model not pulled | H | The Gate Validator, coverage views and run list do not call Ollama and keep working. The dashboard pipeline falls back to the stored reference rule and says so. The CLI demo stops with an error and exit code 1. |
| TAXII server outage, slow response or rate limit (HTTP 429 was seen) | M | 30 s timeout for group calls, 15 s for status and backlog, 60 s for refresh; results cached for one hour; local fallback (Section 5.4.4). |
| Only one benign event per technique | M | The NOISY check is therefore weak and is reported as a known limitation. Each technique is a dictionary, so more benign events can be added in FYP-2 by changing the make_triple functions and the scoring step. |
| File-based storage growth | L | At 68 technique definitions and 18 runs the data is under 100 MB. Run folders are append-only and data_loader.py is the single read point, which limits a later PostgreSQL migration to one module. |
| Pattern-based extraction mislabels a report | M | The extraction result is shown as its own stage. If no supported program is named, no technique and no rule are produced. NLP extraction is planned for FYP-2. |
| Hand-written synthetic events are unrealistic | M | Sets are frozen and reviewed as data; FYP-2 plans events generated from ATT&CK procedure examples and a replay on real attack logs. |
| Log types beyond process creation have weak prompts | M | Registry, file and network have first-prompt baselines only (registry 4/8 and 3/8, file 0/8, network 1/8 strict). The gate works on them; prompt tuning is FYP-2. |
| Prompt or test-set drift invalidates results | H | Hash pre-registration, tools/check_frozen.py, SET3_LOCK.md and the Set 3 use log. |
| Dashboard without login | L | The server binds only to 127.0.0.1 (NFR-011); login is deferred to FYP-2. It runs with Flask debug mode on, which is acceptable only on loopback. |
| A scoring bug gives wrong numbers | H | One scoring module (llm/scoring.py) serves the batch runner, the dashboard and the coverage builder, and tests check that a copied line is TOO_NARROW for Sets 1 to 3. |

## 3. System Architecture

ATIDEP is a single-machine system built from five layers. A browser talks to a Flask server; the server calls the LLM, validation and data layers; two external services, Ollama and the MITRE TAXII server, are reached over HTTP. Sections 3.1 to 3.3 show the same system as components, as layers and as deployed nodes.

### 3.1 System Level Architecture
Figure 1 groups the modules into subsystems and shows their dependencies. The Flask server is the only entry point for the browser. The command-line tools (run_experiment.py, run_registry_experiment.py, build_coverage.py, check_frozen.py, demo.py) bypass it and use the same modules and files.

```mermaid
%% Figure 1: System-level architecture (component diagram)
flowchart TB
  SPA[React SPA: six views] -- REST JSON --> APP[app.py: Flask server, 17 documented endpoints]
  APP --> PS[pipeline_service.py]
  APP --> DL[data_loader.py]
  APP --> EX[export/: rule_export, ioc_extract, prioritisation]
  APP --> TI[data/: taxii_ingest, taxii_connector]
  PS --> LLM[llm/: prompts, Ollama client, extract_yaml]
  PS --> SC[llm/scoring.py]
  XR[run_experiment.py and CLI tools] --> LLM
  XR --> SC
  SC --> RUN[validator/runner.py: pySigma and in-memory SQLite]
  SC --> GEN[generator/: 68 technique definitions]
  DL --> FS[(results/, coverage/, data/)]
  EX --> FS
  XR --> FS
  LLM --> OL[(Ollama)]
  TI --> TX[(MITRE TAXII server)]
```

| Component | Responsibility | Interfaces |
|---|---|---|
| React SPA (dashboard/frontend/) | Renders six views, header and sidebar; holds no business logic. | REST JSON calls to /api/*. |
| app.py (dashboard/) | Flask server; routes /api/*, serves the built SPA at /app/ and the older templates at /. Checks input and returns JSON errors; caches TAXII results for one hour. | HTTP on 127.0.0.1:5000. |
| pipeline_service.py | Finds the technique in report text, drafts a rule with the frozen model (or the stored reference rule), scores it, extracts IOCs. | extract_technique_and_command; draft_rule_with_llm; find_reference_rule; run_pipeline; score_rule. |
| data_loader.py | Aggregates run folders, coverage.csv, attack_lookup.json and events into the JSON the API returns; re-scores saved rules with the current gate. | File reads; called by app.py. |
| taxii_ingest.py, taxii_connector.py (data/) | Map a threat group to techniques; fetch STIX objects; refresh the ATT&CK lookup. | ingest_by_group; ingest_all_groups; fetch_all_types; update_lookup. |
| rule_export.py, ioc_extract.py, prioritisation.py (export/) | Convert rules to SPL, KQL, SQLite; extract IOCs; rank techniques. | to_splunk, to_kql, to_sqlite, convert; extract_iocs; build_priority_backlog. |
| Prompts (llm/prompts/) | Frozen templates v1, v2, v2_1, v3a, v3b and registry, file, network prompts. | build_prompt(tech, techniques, descriptions). |
| compare_models.py (llm/) | Ollama client for batch runs and the YAML extractor. | ask_ollama; extract_yaml. |
| run_experiment.py, run_registry_experiment.py (llm/) | Batch experiments; Set 3 guard; run folders; repair retry; Set 3 log. | Command-line options; writes under results/. |
| scoring.py (llm/) | Scores one rule on the three events of a technique and assigns the verdict. | score_rule(set_id, technique_id, rule_yaml) returning ScoreResult. |
| runner.py (validator/) | Converts a rule to SQL and evaluates it on one event in an in-memory SQLite table. | rule_to_sql; rule_matches. |
| generator/ | 68 technique definitions and the functions that build shown, variant and benign events; field schemas per log type. | make_triple (Set 1, 2), make_triple3, make_triple_registry, make_triple_file, make_triple_network. |
| build_coverage.py (coverage/) | Computes the best verdict per technique and writes the coverage reports. | Reads results/runs/ and data/attack_lookup.json; writes coverage.csv, coverage.html, COVERAGE.md. |
| check_frozen.py (tools/) | Recomputes SHA-256 hashes of frozen files and compares them with FROZEN.md. | Command line. |
| demo.py (demo/) | Command-line pipeline: model finds the technique, drafts the rule, gate, save. | Command-line options. |

### 3.2 Software Architecture
Figure 2 shows the layering. The presentation layer is the React app. The application layer is the Flask server with the pipeline service, data loader, export modules and TAXII modules. Below it, three layers work independently: the LLM layer, the validation layer and the data layer.

```mermaid
%% Figure 2: Layered software architecture
flowchart TB
  subgraph P[Presentation layer]
    A1[React 19 SPA, Vite, TypeScript, Tailwind CSS]
  end
  subgraph A[Application layer]
    A2[Flask API, pipeline service, data loader, export, IOC, prioritisation, TAXII ingest]
  end
  subgraph L[LLM layer]
    L1[Frozen prompts, Ollama client, YAML extraction, experiment runner]
  end
  subgraph V[Validation layer]
    V1[pySigma SQLite backend, in-memory logs table, scoring]
  end
  subgraph D[Data layer]
    D1[ATT and CK lookup, synthetic events, run folders, coverage files]
  end
  P --> A
  A --> L
  A --> V
  A --> D
  L --> V
  V --> D
```

Calls go downward. The browser reaches everything below the application layer through REST JSON. The LLM and validation layers do not know Flask, so the same scoring code serves the dashboard, the batch runner and the coverage builder. One exception is noted: pipeline_service.py loads the Ollama client and the FROZEN.md reader from demo/demo.py by file path; moving them into llm/ is a clean-up listed in Appendix A.

### 3.3 Deployment Architecture
Figure 3 shows the deployment on the reference workstation of SRS Section 2.9. The Flask process hosts the REST API and the built front end and creates the in-memory SQLite database in the same process. Ollama runs as a separate local server and uses the GPU. The command-line tools run in their own Python processes. In development, the Vite server on port 5173 replaces the built files and calls the Flask API.

```mermaid
%% Figure 3: Deployment diagram
flowchart LR
  subgraph WS[Lab workstation: Windows 11, Python 3.13, Node.js, RTX 4000 Ada GPU]
    B[Browser] -- HTTP 5000 or 5173 --> F[Flask process: API, built SPA, in-memory SQLite]
    F -- HTTP 11434 --> O[Ollama server with qwen2.5-coder 14b and 7b]
    F --> FS[(Files: results, coverage, data)]
    C[CLI tools: run_experiment, build_coverage, check_frozen, demo] --> FS
    C -- HTTP 11434 --> O
  end
  F -- HTTPS --> T[(MITRE TAXII server)]
```

The only link that leaves the workstation is the HTTPS connection to the MITRE TAXII server. Every other connection is on the loopback interface, so no container, cloud account or network configuration is needed (NFR-010, NFR-011, NFR-022).

### 3.4 Technology Stack
Versions are those installed on 2 December 2026.

| Layer / purpose | Technology | Version | Justification |
|---|---|---|---|
| Front end | React with TypeScript | React 19.3.1; TypeScript 6.0.3 | Reusable components such as the verdict badge and the metric card, and interactive views. |
| Front-end build | Vite | 8.3.6 | Fast builds; the output in dist/ is served by Flask. |
| Styling | Tailwind CSS, Geist font, lucide icons | Tailwind 4.3.5 | Token-based design with dark and light themes. |
| Back end | Python and Flask | Python 3.13.5; Flask 3.1.3 | Small REST server with no extra infrastructure. |
| LLM serving | Ollama with qwen2.5-coder:14b and :7b (Q4_K_M) | Ollama 0.40.7 (recorded runs), 0.40.18 now installed | Local inference on consumer hardware; no cloud API. |
| Rule validation | pySigma, pysigma-backend-sqlite, SQLite (in memory) | pySigma 2.0.1; backend 2.1.0 | No external database; deterministic, fast. |
| Rule export | pysigma-backend-splunk, pysigma-backend-microsoft365defender | 3.0.1; 0.3.2 | Convert Sigma to SPL and KQL. |
| CTI access | taxii2-client, stix2 | 2.3.0; 3.0.2 | Standard client for the MITRE TAXII 2.1 server. |
| Data formats | PyYAML, JSON, CSV | PyYAML 6.0.3 | Sigma rules are YAML; results and coverage are plain files. |
| Testing | pytest | 9.2.0 | 255 tests in 25 files (NFR-020). |
| Front-end runtime | Node.js | 18 or later required (SRS 2.9); 22.20.0 installed | Needed to install packages and build the SPA. |

## 4. Design Strategy

Eight decisions give the system its shape. Each is stated with its reason and its cost.

**SQLite instead of a SIEM for validation.** pySigma can target Splunk, Elastic and Sentinel, but a rule only has to be matched against field values of simple events. The SQLite backend needs no external service, gives the same answer every time and takes about 4 ms per rule. The cost is that behaviour specific to a real SIEM, such as indexing or field normalisation, is not tested.

**Local models instead of cloud APIs.** Running qwen2.5-coder on the lab GPU costs nothing, gives the same output for the same weights and seed, and keeps threat text on the machine. The cost is generation time: 4 to 6 s per rule for 7b and 6 to 8 s for 14b on average.

**Frozen prompts with SHA-256 hashes.** Prompt work is iterative and an unnoticed edit would invalidate earlier results. Freezing each prompt as a named file with a recorded hash means tools/check_frozen.py detects any change, every result names its prompt version, and Set 3 scores cannot be raised by tuning afterwards.

**Three test sets instead of one.** Set 1 (12 techniques) is for prompt development. Set 2 (12) was run once with prompt v1 as a baseline and locked, because later guidance was written after its failures were seen. Set 3 (20) is pre-registered and run once, so it is the only unbiased accuracy figure. The cost is that only 20 techniques support the final claim.

**One scoring module for everything.** On 10 November a bug was found in which the run pipeline scored Set 1 without the hidden variant. Since then llm/scoring.py is the only place that decides a verdict, and the dashboard, batch runner and coverage builder all call it.

**Model first, stored rule second.** The dashboard pipeline drafts with the frozen model. If Ollama or the model is missing it shows the stored SigmaHQ rule and labels it, so a demo never shows an invented result and never stops.

**Files instead of PostgreSQL.** With 68 technique definitions and 18 runs the data stays under 100 MB. CSV, JSON and YAML can be read by eye, tracked in git and copied to reproduce a result. A relational database is planned for FYP-2.

**React with Vite instead of Flask templates only.** The first prototype used Flask templates, which still work at /. The React front end adds live gate testing, sortable tables, expandable details, a theme toggle and reusable components, and is served at /app/.

| Aspect | Design statement |
|---|---|
| Future extension | FYP-2 adds NLP extraction (spaCy and a BERT model), events generated from ATT&CK procedure examples, several benign events per technique, YARA generation, Elastic EQL export, evasion variants, tuned prompts for registry, file and network events, a relational database, dashboard login, and an LSTM profile of sandbox API calls. The stage modules and the single data-loading module are the extension points. |
| Reuse | Open-source components only: pySigma and its backends, PyYAML, Flask, taxii2-client, stix2, React, Vite, Tailwind CSS, lucide icons and Ollama with the qwen2.5-coder models. Licences are those published by each project. ATT&CK data comes from MITRE through TAXII and a local STIX bundle. 44 SigmaHQ reference rules (12 for Set 1, 12 for Set 2, 20 for Set 3) are reused to check that the synthetic events behave like the real attacks. |
| UI paradigm | A single-page application with six views reached from a fixed sidebar, a top bar with search and a theme toggle, and a REST JSON contract. Detail opens in panels, not new pages. |
| Data management | File-based and append-only: run folders are not rewritten, FROZEN.md and SET3_LOCK.md are not changed after creation, set3_use_log.csv only grows. The in-memory logs table exists for one evaluation. No RDBMS until FYP-2. |
| Concurrency and synchronization | The prototype is single-user. Flask handles each request on its own; each gate evaluation builds its own in-memory database, so evaluations share no state. Two module-level caches are shared between requests (the TAXII result cache in app.py and the re-scored runs cache in data_loader.py); they are plain dictionaries that are only added to, and a stale or repeated fill is harmless. Every batch run writes to a unique timestamped folder, so no locking is needed. |
| Error handling and logging | The API returns the HTTP codes of Section 5.5.2 with a JSON error message. Gate errors give verdict ERROR in the pipeline. TAXII failures fall back to local data. Each scored rule carries its error text in ScoreResult.error. Results are recorded in the run files and, for Set 3, in set3_use_log.csv. There is no separate application log; Flask writes to the console. |

## 5. Detailed System Design

### 5.1 Database Design
FYP-1 uses no relational database. Persistent data is held in files, and the only database is a SQLite table created in memory for each rule evaluation and discarded afterwards. A relational database (PostgreSQL) is planned for FYP-2. This section describes the entities of the file stores and of the in-memory table in entity-relationship form.

#### 5.1.1 ER Diagram
Figure 4 shows the entities. The technique ID joins the ATT&CK lookup, the technique definitions, the results rows and the coverage file. A run folder holds one results file, one settings file and many rule files. The Set 3 log has no key to a run folder: each entry records the date, models and prompt, which identify the run by its start time. The logs table is drawn dashed because it lives for one evaluation only.

```mermaid
%% Figure 4: Entity-relationship diagram of the file stores and the in-memory logs table
erDiagram
  RUN_FOLDER ||--|| SETTINGS_JSON : holds
  RUN_FOLDER ||--|| RESULTS_CSV : holds
  RUN_FOLDER ||--o{ RULE_FILE : holds
  RESULTS_CSV }o--|| TECHNIQUE_DEFINITION : "refers to"
  RULE_FILE }o--|| TECHNIQUE_DEFINITION : "written for"
  TECHNIQUE_DEFINITION }o--o| ATTACK_LOOKUP : "named by"
  COVERAGE_CSV ||--|| TECHNIQUE_DEFINITION : summarises
  TECHNIQUE_DEFINITION ||..o{ LOGS_TABLE : "one event per evaluation"
  SET3_USE_LOG }o..o{ RUN_FOLDER : "matches by time, models, prompt"
  RUN_FOLDER {
    string timestamp_set_prompt PK
  }
  TECHNIQUE_DEFINITION {
    string technique_id PK
    string set_or_logtype
    string shown_variant_benign
    string rule_file
  }
  ATTACK_LOOKUP {
    string technique_id PK
    string name
    string tactics
  }
  COVERAGE_CSV {
    string technique_id PK
    string attack_name
    string per_configuration_columns
  }
  SET3_USE_LOG {
    string date
    string models
    string prompt
    string reason
  }
```

The manifests FROZEN.md and SET3_LOCK.md are not joined by a key; they pin the hashes of the prompt, test-set and scoring files and are read by tools/check_frozen.py.

#### 5.1.2 Data Dictionary
Length, nullability and defaults do not apply to file records. The column names below are the real ones.

| Entity | Location and use | Columns or content |
|---|---|---|
| attack_lookup | data/attack_lookup.json; read by data_loader.py, build_coverage.py, prioritisation.py; rebuilt by build_attack_lookup.py | 706 records: technique ID (key, string), name (string), tactics (list), url (string). |
| Technique definitions | generator/generate.py (Set 1), techniques_set2.py, techniques_set3.py, techniques_registry.py, techniques_file_create.py, techniques_network.py | 68 entries, key = technique ID. Process creation: image, malicious, variant, benign, rule_file (Set 3 also variant_type, rule_id). Registry, file, network: shown, variant, benign events as field dictionaries. |
| Run folder | results/runs/{YYYYMMDD_HHMM}_{set}_{prompt}/ for example 20261111_1500_set3_v3b; 18 valid, 2 marked INVALID_PARTIAL.txt | settings.json, results.csv, summary.md, report.md, and the sub-folders rules_raw, rules_first, rules_final. |
| results.csv | One row per rule in a run | model, technique, repeat, single_pass, strict_pass, single_syntax, single_caught, single_quiet, verdict, error, flags, duplicate_keys, padded_values, seed, first_done_reason, first_eval_count, repair_done_reason, repair_eval_count, seconds, tokens_per_second, repaired. |
| settings.json | Run settings | date, set, prompt, models, temperature, repeats, seed. |
| Rule file | rules_first/{model_folder}/{technique}_repeat{N}.yml (rules_raw holds the raw reply, rules_final the rule after the repair retry) | One Sigma rule in YAML: title, status, logsource, detection, level, tags. |
| coverage.csv | coverage/coverage.csv, written by build_coverage.py; 44 rows | technique_id (key), attack_name, tactic, reference_rule_title, reference_rule_file, reference_rule_status, then one column per configuration named model\|prompt\|set whose value is a repeat count such as 3/3, a verdict word, or NOT_TESTED. The best verdict is computed by the loader. |
| set3_use_log.csv | results/set3_use_log.csv; appended by run_experiment.py when --final and --reason are given | date, models, prompt, reason. |
| FROZEN.md, SET3_LOCK.md | Repository root; written once before the evaluation | FROZEN.md: file path and SHA-256 of 12 frozen files, model, quantisation, settings, pre-registration. SET3_LOCK.md: lock of the Set 3 files. |

The only tables in a real database engine are the in-memory logs tables of the validator, created by rule_matches in runner.py. The columns depend on the log type of the event:

| Log type (Sysmon event) | Columns |
|---|---|
| Process creation (1) | Image, CommandLine, ParentImage, ParentCommandLine, OriginalFileName, User, IntegrityLevel, Description, Product, Company |
| Registry (12, 13) | EventType, TargetObject, Details, Image, User |
| File creation (11) | TargetFilename, Image, User |
| Network connection (3) | Image, DestinationIp, DestinationPort, DestinationHostname, Initiated, Protocol, User |

All columns are TEXT and nullable. One row is inserted per evaluation and the table is discarded.

### 5.2 Class and Component Design
The code base is organised around modules and functions, so Figure 5 uses a component view. The one real data class is ScoreResult in llm/scoring.py. It holds four checks (syntax_ok, fires_shown, fires_variant, fires_benign), two derived flags (single_pass, strict_pass), the verdict and an error message.

```mermaid
%% Figure 5: Class and component diagram of the main modules
classDiagram
  class ScoreResult {
    +bool syntax_ok
    +bool fires_shown
    +bool fires_variant
    +bool fires_benign
    +bool single_pass
    +bool strict_pass
    +str verdict
    +str error
  }
  class scoring {
    +score_rule(set_id, technique_id, rule_yaml) ScoreResult
  }
  class runner {
    +rule_to_sql(rule_yaml) list
    +rule_matches(rule_yaml, event) bool
    -_fields_for_event(event) list
  }
  class generator {
    +make_triple(t)
    +make_triple3(t)
    +make_triple_registry(t)
    +make_triple_file(t)
    +make_triple_network(t)
  }
  class pipeline_service {
    +extract_technique_and_command(text, techs)
    +draft_rule_with_llm(tech, info, cmd)
    +find_reference_rule(tech, info)
    +run_pipeline(text) dict
  }
  class run_experiment {
    +main()
    +build_repair_prompt(prompt, rule, error)
  }
  class app {
    +REST_endpoints
  }
  app --> pipeline_service
  app --> scoring
  pipeline_service --> scoring
  run_experiment --> scoring
  scoring --> runner
  scoring --> generator
  scoring ..> ScoreResult
```

score_rule is the hub of validation. It is called by the Flask routes, by pipeline_service.py, by run_experiment.py and by data_loader.py (to re-score saved runs), and it alone touches the generator modules and runner.py.

| Class / component | Responsibility | Key methods / interfaces |
|---|---|---|
| ScoreResult | Result of scoring one rule. | Fields as above. |
| scoring.py | Runs rule_matches three times and applies the verdict logic of Section 5.4.3. | score_rule(set_id, technique_id, rule_yaml). set_id is 1, 2, 3, "registry", "file" or "network". |
| runner.py | Rule-to-SQL conversion and in-memory evaluation; picks the table columns from the event. | rule_to_sql raises on a syntax error; rule_matches returns True or False. |
| compare_models.py | Talks to Ollama for batch runs and cleans the reply. | ask_ollama returns the text, seconds and tokens per second; extract_yaml returns clean YAML or None. |
| Front-end shell | Routing, sidebar, header and theme toggle. | App.tsx, Header.tsx, Sidebar.tsx, index.css, types/index.ts. |
| Front-end widgets | Reusable display parts. | ui/metric-card.tsx, ui/verdict-badge.tsx, ui/verdict-style.ts. |
| Front-end views | One component per dashboard view. | OverviewView, CoverageMatrixView, RunsView, GateValidatorView, PipelineView, PriorityBacklogView (.tsx). |

### 5.3 Application Design

#### 5.3.1 Data Flow Diagrams
Figure 6 is the Level 0 view: the three user classes and the two external services exchange data with one process, the ATIDEP prototype. The Level 1 diagrams split it into seven processes: extraction (1.0), TAXII ingestion (2.0), rule drafting (3.0), gate validation (4.0), batch experiment (5.0), coverage and priority building (6.0) and dashboard data service (7.0). Data stores keep the same numbers in every diagram: D1 attack_lookup.json, D2 synthetic technique definitions, D3 results/runs/, D4 coverage files, D5 set3_use_log.csv.

```mermaid
%% Figure 6: DFD Level 0 (context)
flowchart LR
  DE[Detection Engineer] -- report text, Sigma rule, export request --> P((ATIDEP prototype))
  P -- rule, verdict, IOCs, SPL or KQL --> DE
  SOC[SOC Manager] -- view requests --> P
  P -- coverage, runs, backlog --> SOC
  RES[Researcher] -- experiment commands --> P
  P -- run folders, summaries --> RES
  P -- prompt --> OL[Ollama]
  OL -- generated text --> P
  P -- TAXII request --> TX[MITRE TAXII server]
  TX -- STIX objects --> P
```

Figure 7 follows the text-report flow. Extraction passes a technique, process image and command line to drafting. Drafting asks Ollama (or reads the stored reference rule) and passes the rule to the gate, which compares it with the three events of the technique and returns a verdict. IOC extraction runs on the same text.

```mermaid
%% Figure 7: DFD Level 1 - text-report flow
flowchart LR
  U[Detection Engineer] -- report text --> P1(1.0 Find technique and command)
  D2[(D2 technique definitions)] --> P1
  P1 -- technique, image, command --> P3(3.0 Draft rule)
  P3 -- prompt --> OL[Ollama]
  OL -- rule text --> P3
  P3 -- rule --> P4(4.0 Gate validation)
  D2 --> P4
  P4 -- verdict, checks --> U
  U -- report text --> PI(IOC extraction)
  PI -- IPs, domains, URLs, hashes --> U
```

Figure 8 shows the TAXII flow. Ingestion asks the server for three object types and maps the group to techniques; the supported set and set numbers come from the technique definitions, and the local lookup is the fallback.

```mermaid
%% Figure 8: DFD Level 1 - TAXII ingestion flow
flowchart LR
  U[Detection Engineer] -- group name --> P2(2.0 TAXII ingestion)
  P2 -- request --> TX[MITRE TAXII server]
  TX -- attack-pattern, intrusion-set, relationship --> P2
  D2[(D2 technique definitions)] -- supported set --> P2
  D1[(D1 attack_lookup.json)] -- fallback --> P2
  P2 -- techniques with support status, source --> U
```

Figure 9 covers the batch experiment and what depends on it. Process 5.0 drives drafting and validation, stores rules and results in D3 and Set 3 entries in D5. The coverage builder (6.0) reads D3 and D1 and writes D4, and the dashboard data service (7.0) reads D3 and D4.

```mermaid
%% Figure 9: DFD Level 1 - batch experiment, coverage and dashboard flows
flowchart LR
  R[Researcher] -- command --> P5(5.0 Batch experiment)
  P5 -- rules, results.csv --> D3[(D3 results/runs)]
  P5 -- Set 3 entry --> D5[(D5 set3_use_log.csv)]
  D3 --> P6(6.0 Coverage and priority building)
  D1[(D1 attack_lookup.json)] --> P6
  P6 --> D4[(D4 coverage files)]
  D3 --> P7(7.0 Dashboard data service)
  D4 --> P7
  P7 -- JSON --> S[SOC Manager]
```

#### 5.3.2 Sequence Diagrams
Each use case of SRS Section 4.3 has a sequence diagram: UC-DE-01 in Figure 10, UC-DE-02 in Figure 11, UC-DE-03 in Figure 12, UC-DE-04 in Figure 13, UC-DE-05 in Figure 14, UC-SOC-01 in Figure 15, UC-SOC-02 in Figure 16, UC-SOC-03 in Figure 17, UC-RES-01 in Figure 18, UC-RES-02 in Figure 19 and UC-RES-03 in Figure 20.

Figure 10 follows a threat report from the Pipeline view to a verdict. If no supported program is named, the service stops with "no technique found". Otherwise it drafts a rule with the frozen model; if Ollama or the model is missing it uses the stored reference rule and labels it. The gate scores the rule and the IOCs are extracted. If the gate itself fails, the verdict is ERROR. The repair retry (FR-012) belongs to the batch runner (Figure 18), not to this flow.

```mermaid
%% Figure 10: Sequence diagram - text report to validated rule (UC-DE-01)
sequenceDiagram
  actor U as Detection Engineer
  participant UI as Pipeline view
  participant API as app.py
  participant PS as pipeline_service.py
  participant OL as Ollama
  participant SC as scoring.py
  U->>UI: paste report, Execute Pipeline
  UI->>API: POST /api/pipeline/run
  API->>PS: run_pipeline(text)
  PS->>PS: extract_technique_and_command
  alt no supported program
    PS-->>API: status no_technique
  else technique found
    PS->>OL: frozen prompt, technique, observed line
    alt model available
      OL-->>PS: reply, extract_yaml gives rule
    else Ollama or model missing
      PS->>PS: find_reference_rule (labelled)
    end
    PS->>SC: score_rule(set, technique, rule)
    SC-->>PS: ScoreResult
    PS->>PS: extract_iocs(text)
    PS-->>API: result with rule_source, verdict, IOCs
  end
  API-->>UI: 200 JSON
  UI-->>U: stepper, rule, verdict, reason
```

Figure 11 is the Gate Validator path. The route checks the input first (400 for a missing rule, a technique not in the set, or an unknown set). A conversion failure ends in SYNTAX_ERROR; otherwise the rule is evaluated on the three events, each in a fresh in-memory table, and the first matching verdict is returned with the check results. A rule that uses a field of another log type returns 422.

```mermaid
%% Figure 11: Sequence diagram - validate a rule in the Gate Validator (UC-DE-02)
sequenceDiagram
  actor U as Detection Engineer
  participant UI as Gate Validator view
  participant API as app.py
  participant SC as scoring.py
  participant RN as runner.py
  U->>UI: paste rule, choose set and technique, Run
  UI->>API: POST /api/gate
  API->>API: check body, set, technique
  API->>SC: score_rule(set, technique, rule)
  SC->>RN: rule_to_sql(rule)
  alt conversion fails
    SC-->>API: SYNTAX_ERROR with message
  else converts
    loop shown, variant, benign
      SC->>RN: rule_matches(rule, event)
      RN-->>SC: True or False
    end
    SC-->>API: ScoreResult, first matching verdict
  end
  API-->>UI: 200 JSON (400 or 422 on bad input)
  UI-->>U: four checks, verdict, reason
```

```mermaid
%% Figure 12: Sequence diagram - export a rule (UC-DE-03)
sequenceDiagram
  actor U as Detection Engineer
  participant UI as Gate Validator view
  participant API as app.py
  participant EX as rule_export.py
  U->>UI: choose format, Convert
  UI->>API: POST /api/export (rule_yaml, format)
  API->>API: check body and format
  API->>EX: convert(rule_yaml, format)
  alt converts
    EX-->>API: query text
    API-->>UI: 200 {format, result}
  else cannot convert
    EX-->>API: error
    API-->>UI: 400 with message
  end
  UI-->>U: query shown, copy button
```

```mermaid
%% Figure 13: Sequence diagram - extract IOCs (UC-DE-04)
sequenceDiagram
  actor U as Detection Engineer
  participant API as app.py
  participant IO as ioc_extract.py
  U->>API: POST /api/ioc/extract (text) or pipeline run
  API->>API: check text is a non-empty string
  API->>IO: extract_iocs(text)
  IO->>IO: refang, then IPv4, URLs, domains, hashes
  IO-->>API: ipv4, domains, urls, hashes
  API-->>U: JSON with has_iocs
```

Figure 14 shows group ingestion. A reachable server returns objects 500 per page and the group map is filtered to the supported techniques. If the server cannot be reached, the result is the 44 supported techniques tagged local_fallback.

```mermaid
%% Figure 14: Sequence diagram - TAXII group ingestion (UC-DE-05)
sequenceDiagram
  actor U as Detection Engineer
  participant UI as Pipeline view
  participant API as app.py
  participant TI as taxii_ingest.py
  participant TX as TAXII server
  U->>UI: Load Threat Groups, then Ingest
  UI->>API: GET /api/taxii/groups, POST /api/taxii/ingest
  API->>TI: ingest_all_groups, ingest_by_group
  TI->>TX: fetch attack-pattern, intrusion-set, relationship
  alt server answers
    TX-->>TI: objects, 500 per page
    TI-->>API: techniques with supported and set
  else server unreachable
    TI-->>API: groups: None (503), ingest: 44 techniques, local_fallback
  end
  API-->>UI: JSON (groups are cached one hour)
```

```mermaid
%% Figure 15: Sequence diagram - view coverage (UC-SOC-01)
sequenceDiagram
  actor U as SOC Manager
  participant UI as Overview and Coverage Matrix
  participant API as app.py
  participant DL as data_loader.py
  U->>UI: open view
  UI->>API: GET /api/overview, /api/tactics, /api/techniques
  API->>DL: load
  DL->>DL: read runs, re-score saved rules, read coverage.csv
  DL-->>API: totals, tactics, techniques with best verdict
  API-->>UI: JSON
  U->>UI: select a technique
  UI->>API: GET /api/technique/{id}
  API-->>UI: events and best saved rule (404 if unknown)
```

```mermaid
%% Figure 16: Sequence diagram - review priority backlog (UC-SOC-02)
sequenceDiagram
  actor U as SOC Manager
  participant UI as Priority Backlog view
  participant API as app.py
  participant PR as prioritisation.py
  participant TX as TAXII server
  U->>UI: open view
  UI->>API: GET /api/priority-backlog
  API->>PR: build_priority_backlog
  PR->>TX: group to technique data
  alt server answers
    TX-->>PR: groups
    PR-->>API: source taxii, ranked list
  else unreachable
    PR-->>API: source local_only, group counts 0
  end
  API-->>UI: JSON (filter and limit applied)
```

```mermaid
%% Figure 17: Sequence diagram - view experiment runs (UC-SOC-03)
sequenceDiagram
  actor U as SOC Manager or Researcher
  participant UI as Evaluation Runs view
  participant API as app.py
  participant DL as data_loader.py
  U->>UI: open view
  UI->>API: GET /api/runs
  API->>DL: load_runs (re-scored)
  DL-->>API: run list
  API-->>UI: JSON
  U->>UI: sort, filter, select a run
  UI->>UI: show run inspector
```

Figure 18 shows a batch run. For every model, technique and repeat the runner builds a prompt, calls Ollama and extracts the YAML. If the syntax check fails it makes one repair request that carries the error message (FR-012). It scores the rule, saves the files and writes the results at the end.

```mermaid
%% Figure 18: Sequence diagram - batch experiment (UC-RES-01)
sequenceDiagram
  actor R as Researcher
  participant RX as run_experiment.py
  participant OL as Ollama
  participant SC as scoring.py
  participant FS as results/runs
  R->>RX: run command
  RX->>FS: create run folder, settings.json
  loop each model, technique, repeat
    RX->>OL: frozen prompt
    OL-->>RX: reply, extract_yaml
    opt syntax check fails
      RX->>OL: repair prompt with error
      OL-->>RX: second rule
    end
    RX->>SC: score_rule
    SC-->>RX: ScoreResult
    RX->>FS: rule files
  end
  RX->>FS: results.csv, summary.md
```

Figure 19 shows the access guard. Without --final and a non-empty --reason, or without FROZEN.md, or if the hash check fails, nothing runs and nothing is logged. With all of them the run executes and one line is appended to the log.

```mermaid
%% Figure 19: Sequence diagram - final Set 3 evaluation (UC-RES-02)
sequenceDiagram
  actor R as Researcher
  participant RX as run_experiment.py
  participant CF as check_frozen.py
  participant FS as results
  R->>RX: --set 3 --final --reason text
  RX->>RX: flags and FROZEN.md present?
  RX->>CF: verify hashes
  alt any check fails
    RX-->>R: refused, no folder, no log line
  else all pass
    RX->>FS: run (as Figure 18)
    RX->>FS: append to set3_use_log.csv
    RX-->>R: done
  end
```

```mermaid
%% Figure 20: Sequence diagram - verify frozen files (UC-RES-03)
sequenceDiagram
  actor R as Researcher
  participant CF as check_frozen.py
  participant FZ as FROZEN.md
  R->>CF: python tools/check_frozen.py
  CF->>FZ: read recorded hashes
  CF->>CF: SHA-256 of each listed file
  alt all match
    CF-->>R: all 12 hashes verified, exit 0
  else a file differs or is missing
    CF-->>R: file named, non-zero exit
  end
```

#### 5.3.3 State Transition Diagrams
Two objects have a lifecycle worth showing. Figure 21 follows a rule from submission to its verdict. The checks are applied in a fixed order and the first failure decides, so a rule ends in one of five final states, and only PASS makes it ready (FR-015, FR-016).

```mermaid
%% Figure 21: State diagram - lifecycle of a rule in the gate
stateDiagram-v2
  [*] --> Submitted
  Submitted --> SYNTAX_ERROR: cannot convert to SQL
  Submitted --> Converted: converts
  Converted --> MISSED_SHOWN: does not fire on shown event
  Converted --> Fires: fires on shown event
  Fires --> NOISY: fires on benign event
  Fires --> Quiet: quiet on benign event
  Quiet --> TOO_NARROW: misses hidden variant
  Quiet --> PASS: fires on variant
  SYNTAX_ERROR --> [*]
  MISSED_SHOWN --> [*]
  NOISY --> [*]
  TOO_NARROW --> [*]
  PASS --> [*]
```

Figure 22 shows access to Set 3. The set is locked from the start. A request without the flags, without FROZEN.md or with a failing hash check is refused; a complete request is authorised, the run executes and one log entry is added (FR-041, NFR-009).

```mermaid
%% Figure 22: State diagram - access to the Set 3 test set
stateDiagram-v2
  [*] --> Locked
  Locked --> Refused: no --final or --reason, no FROZEN.md, or hash check fails
  Refused --> Locked: nothing run, nothing logged
  Locked --> Authorised: all conditions met
  Authorised --> Running: batch run starts
  Running --> Logged: run stored, one line added to set3_use_log.csv
  Logged --> Locked
```

#### 5.3.4 Activity Diagrams
Figure 23 shows how the dashboard finds a technique in report text, the one workflow complicated enough to need an activity diagram.

```mermaid
%% Figure 23: Activity diagram - finding the technique and command line in report text
flowchart TD
  S([Start]) --> R[Receive report text and the 44 supported techniques]
  R --> L[For each technique, build patterns for its program: name.exe, name followed by a flag, or short name plus its own sub-command]
  L --> M{Any pattern matches?}
  M -- no --> N[Return no technique found, no rule]
  M -- yes --> C[Take the command line from the program name: quoted span first, else cut at end of sentence or linking word]
  C --> T{Several techniques share the program?}
  T -- yes --> B[Choose the one whose attack line shares most words with the text]
  T -- no --> O[Use the match]
  B --> D[Return technique ID and command line]
  O --> D
  N --> E([End])
  D --> E
```

### 5.4 Domain-Specific and Algorithmic Design
The non-routine parts of ATIDEP are the extraction method, the prompts and local inference, the verdict logic, the TAXII mapping, the synthetic events, support for four log types, export, IOC extraction, prioritisation and the coverage report. There is no trained model in FYP-1; the language model is used as supplied.

#### 5.4.1 Technique Extraction
`extract_technique_and_command(text, supported_techs)` in dashboard/pipeline_service.py takes the report text and the dictionary of the 44 supported techniques and returns the technique ID and command line, or (None, "") if no supported program is named (Figure 23). For each technique it looks for the program as `name.exe` (whole word), as `name` followed by a flag (for example `whoami /priv`), or, for short names such as `net`, as the name plus the technique's own sub-command. The command line starts at the program name. A quoted span is used first; otherwise the line is cut at the end of the sentence or at a linking word such as "to", "before" or "while". When several techniques share a program (net.exe, netsh.exe), the one whose attack line shares the most words with the text is chosen.

There is no default technique, so text that names no supported program gets no rule. This was tested on all 44 attack lines in three sentence layouts (132 cases, all correct) and on negative texts. The command-line demo uses the frozen model instead and refuses if the technique is unsupported or the line is not in the text. A language-model extractor would be more general, but it would add a second source of variation in front of an experiment meant to be reproducible. NLP extraction is planned for FYP-2.

#### 5.4.2 Prompts and Local Inference
Five frozen process creation prompts exist (v1, v2, v2_1, v3a, v3b) and two are active: v3a with qwen2.5-coder:7b (short, one keyword or flag, output size limit) and v3b with qwen2.5-coder:14b (writes `# keep:` and `# ignore:` comment lines before the YAML, so the model decides what to generalise). Registry, file and network have their own frozen prompts (registry_v1, registry_v2, file_v1, network_v1). Every prompt gives the technique ID, a description, the process or program and one observed event (FR-011).

`ask_ollama` in llm/compare_models.py sends an HTTP POST to http://localhost:11434/api/generate and returns the text, the seconds and the tokens per second. The dashboard pipeline and the demo use `call_ollama` in demo/demo.py with the same options and read the model and prompt from FROZEN.md. The temperature is 0.2, the seed 100 (101 and 102 for later repeats), the context 4096 tokens and the output at most 800 tokens. Measured generation: 4.08 s (7b) and 6.27 s (14b) per rule on Set 3; the dashboard pipeline took about 14 s end to end with the 14b model (NFR-001).

`extract_yaml` removes code fences and text before the first `title:` line and returns clean YAML or None. `run_experiment.py` is the entry point for batch runs, for example `python llm/run_experiment.py --set 3 --prompt v3b --models qwen2.5-coder:14b --repeats 3 --temperature 0.2 --seed 100 --final --reason "text"`. It loops over models, techniques and repeats and writes a timestamped folder. If a rule fails the syntax check, `build_repair_prompt` makes one repair request with the error message (FR-012); both the first-try and final rule are kept and the first-try result is the headline number. `run_registry_experiment.py` does the same for the registry, file and network sets.

#### 5.4.3 Validation Gate and Verdict Logic
`rule_to_sql(rule_yaml)` in validator/runner.py converts a Sigma rule to SQL with the pySigma SQLite backend and raises on a syntax error (FR-013). `rule_matches(rule_yaml, event)` creates the in-memory table `logs` with the columns of the event's log type (Section 5.4.6), inserts the event, runs the query and returns True if any row comes back. `score_rule(set_id, technique_id, rule_yaml)` in llm/scoring.py loads the three events of the technique, calls rule_matches for the shown, variant and benign events and returns a ScoreResult (FR-014). The strict gate needs a match on the shown and variant events and silence on the benign event; the single gate checks only the shown and benign events (FR-017).

The verdict is the first row of the table whose condition holds (FR-015, Figure 21). A rule that fails to convert cannot be tested; a rule that misses the attack is reported before one that is too noisy; a noisy rule is reported before one that is merely too narrow. Only PASS marks a rule ready (FR-016).

| Order | Condition | Verdict |
|---|---|---|
| 1 | syntax_ok is False (conversion failed) | SYNTAX_ERROR |
| 2 | fires_shown is False | MISSED_SHOWN |
| 3 | fires_benign is True | NOISY |
| 4 | fires_variant is False | TOO_NARROW |
| 5 | All checks pass | PASS |

The dashboard pipeline adds one outcome: if scoring raises an error, the verdict is ERROR with the reason, never PASS (NFR-004).

#### 5.4.4 TAXII Group-to-Technique Mapping
`fetch_all_types(root, title, timeout)` in data/taxii_connector.py connects with taxii2-client to the MITRE TAXII 2.1 API root, reads the Enterprise ATT&CK collection and returns attack-pattern, intrusion-set and relationship objects, 500 per page (FR-002). `build_group_techniques(all_objects)` walks relationships of type uses from an intrusion-set to an attack-pattern, skips revoked and deprecated objects and returns a dictionary from group name to technique IDs. The default socket timeout is 60 s; the API calls use 30 s for groups and ingest and 15 s for status and the backlog.

`ingest_by_group(group_name, timeout)` in data/taxii_ingest.py filters the group's techniques to the 44 supported ones and returns each with its support status and set (FR-003). If the server cannot be reached it returns all 44 supported techniques with source local_fallback (FR-004). The 500-technique check is a different path: `update_lookup` in taxii_connector.py rejects a lookup refresh that returns fewer than 500 techniques and keeps the local file (FR-005). The app caches group and backlog results for one hour because the server answered repeated calls with HTTP 429 (NFR-014).

#### 5.4.5 Synthetic Event Triples
Each process creation set defines techniques as Python dictionaries with an image, a malicious command, a variant, a benign command and a reference rule file. Example, Set 3, T1615:

| Key | Value |
|---|---|
| image | C:\Windows\System32\gpresult.exe |
| malicious | C:\Windows\System32\gpresult.exe /z /user admin |
| variant | C:\Windows\System32\gpresult.exe /user admin /z |
| benign | C:\Windows\System32\gpresult.exe /? |
| variant_type | order_or_prefix |
| rule_file | proc_creation_win_gpresult_execution.yml |

`make_triple3(tech_id)` builds three complete Sysmon-style events from such an entry and fills the fields it does not hold (ParentImage, User, IntegrityLevel and so on) with defaults. Variants change values, flag order or prefix, and in Sets 1 and 2 sometimes the program alias (net.exe for net1.exe). A benign event runs the same program with harmless arguments. There is one benign event per technique, a known limitation (Section 2.4). Registry, file and network techniques hold the three events directly as field dictionaries.

#### 5.4.6 Support for Four Log Types
`generator/logsources.py` defines the field list and base values of each log type (Section 5.1.2). The category of a Sigma rule maps to a log type: process_creation, registry_set, file_event, network_connection (FR-018). `_fields_for_event` in runner.py chooses the table columns from the keys of the event, so one gate serves all four types (FR-019). There are 8 technique definitions each for registry, file creation and network connection (FR-020). `score_rule` routes the set ids "registry", "file" and "network" to the matching generator (FR-021). A rule that uses a field the log type does not have fails with a clear message (HTTP 422 from the API). A new log type needs only a field schema and a technique file (NFR-024).

#### 5.4.7 Rule Export
`export/rule_export.py` wraps pySigma backends: `to_splunk` (SPL, FR-022), `to_kql` (Microsoft Defender KQL, FR-023) and `to_sqlite`. `convert(rule, format)` accepts sigma, splunk, kql or sqlite and `convert_all` returns all of them. The API checks the input and returns 400 with the message if a rule cannot be converted (FR-024).

#### 5.4.8 IOC Extraction
`export/ioc_extract.py` `extract_iocs(text)` first refangs defanged values (hxxp to http, [.] and [dot] to a dot, [:] to a colon), then extracts IPv4 addresses (skipping 0., 127. and 255. prefixes), URLs, domains (15 top-level domains, six known benign domains skipped, URL hosts not repeated) and hashes (SHA256, then SHA1, then MD5, so a shorter match inside a longer hash is not counted twice). Each list is deduplicated. The dashboard pipeline calls it on the report text (FR-006 to FR-008).

#### 5.4.9 Threat-Informed Prioritisation
`build_priority_backlog` in export/prioritisation.py gets group-to-technique data through taxii_ingest, counts the groups per technique and walks all 706 ATT&CK techniques. Each entry shows ID, name, tactics, group count, up to five group names, whether the pipeline has events for it and whether it is covered (FR-028, FR-029). "Covered" is read from coverage/coverage.csv: one configuration passed the strict gate in every repeat. The list is sorted in three buckets: pipeline techniques that are not covered, then techniques not in the pipeline, then covered ones; each by group count, then ID. If the server is unreachable the source is local_only and group counts are 0 (NFR-014).

#### 5.4.10 Coverage Report
`coverage/build_coverage.py` re-scores the saved rules of the complete runs with llm/scoring.py, takes for each of the 44 techniques the result of every configuration, adds the ATT&CK name and tactics from the lookup, and writes coverage.csv, coverage.html, COVERAGE.md and README.md (FR-025 to FR-027). A technique is covered if one configuration passed in all its repeats. The report also gives the numbers for the two frozen configurations alone (Set 3: 14b v3b 19 of 20, 7b v3a 18 of 20). 29 of 44 techniques are covered.

### 5.5 Interface Design

#### 5.5.1 User Interface Design
The dashboard has a shell and six views. The shell is a sidebar that stays dark in both themes and a top bar with search, a label for the frozen model and a theme toggle. Dark mode is the default. The design system in dashboard/frontend/src/index.css defines more than 40 CSS tokens and uses the Geist font with a cyan accent. Token groups: surfaces (--panel, --panel-inset, --panel-hover), text (--fg, --fg-secondary, --fg-muted), borders (--edge, --edge-hover, --subtle), brand (--brand and variants), verdicts (--pass, --narrow, --noisy, --critical with -muted and -edge variants) and code blocks (--code-bg, --code-fg, --code-edge, --code-muted). Every verdict is shown with a text label and a colour (NFR-016).

| View | Source file | Content | SRS |
|---|---|---|---|
| Overview | OverviewView.tsx | Metric cards (44 techniques, 29 strict verified, coverage 65.9%, 868 rules), tactic radar chart, Set 3 results bars, recent runs, top tactics. | FR-032 |
| Coverage Matrix | CoverageMatrixView.tsx | Techniques grouped by tactic with verdict badges and progress bars; filters; inspector with the shown, hidden and benign events and the saved rule; Test in Gate. | FR-033 |
| Evaluation Runs | RunsView.tsx | Sortable table of runs; filters by role, set and text; run inspector; Set 3 benchmark; v1 versus frozen prompt. | FR-034 |
| Gate Validator | GateValidatorView.tsx | Rule editor, six sets, technique choice, four checks, verdict and reason, four sample rules, export panel. | FR-035, FR-024 |
| Pipeline Studio | PipelineView.tsx | Report input with three samples, four-stage progress, technique and command, IOC panel, rule with source label, verdict, STIX/TAXII panel. | FR-036 |
| Priority Backlog | PriorityBacklogView.tsx | Ranked techniques with filters, search, sorting and group details; notice when TAXII is not reachable. | FR-037 |

Figure 24 shows how a user moves between the views. Figures 25 to 30 are screenshots of the built views.

```mermaid
%% Figure 24: Navigation flow between screens
flowchart LR
  SB[Sidebar: always visible] --> OV[Overview]
  SB --> CM[Coverage Matrix]
  SB --> ER[Evaluation Runs]
  SB --> GV[Gate Validator]
  SB --> PL[Pipeline Studio]
  SB --> PB[Priority Backlog]
  OV -- run row --> ER
  OV -- buttons --> PL
  OV -- buttons --> CM
  CM -- Test in Gate --> GV
  CM -- Pipeline button --> PL
  ER -- Gate button --> GV
```

![Figure 25: Overview view](shots/overview.png)

![Figure 26: Coverage Matrix view](shots/coverage.png)

![Figure 27: Evaluation Runs view](shots/runs.png)

![Figure 28: Gate Validator view (before a run)](shots/gate.png)

![Figure 29: Pipeline Studio view (before a run)](shots/pipeline.png)

![Figure 30: Priority Backlog view](shots/priority.png)

The sidebar is always visible, so any view is one click from any other. Detail opens in place: a technique opens in the matrix inspector, and the Pipeline view holds the stepper and the TAXII panel together. When the API is not reachable, the Overview, Coverage Matrix and Runs views show a clearly labelled saved snapshot, and the Gate Validator and Pipeline views show the real error.

#### 5.5.2 API / Service Interface Design
The front end uses only the REST endpoints below. All return JSON. The server needs no login and binds only to 127.0.0.1. The app has 20 routes; the three not in the SRS list are /api/comparison, /api/rule/{folder}/{model}/{technique}/{repeat} and a legacy /api/pipeline.

| Method | Endpoint | Request | Response |
|---|---|---|---|
| GET | /api/overview | none | coverage_pct, covered, latest_run, total_rules_tested, total_runs, total_techniques |
| GET | /api/tactics | none | list of tactic_id, tactic_name, total, covered, coverage_pct, techniques |
| GET | /api/techniques | none | 44 entries: id, title, tactics, tactic_ids, sets, best_verdict, ref_status, partial_pass, num_configs, num_pass |
| GET | /api/technique/{id} | ID in path | the entry plus configs, events (shown, variant, benign) and best_rule (source, rule_text, verdict, model, prompt, set); 404 if unknown |
| GET | /api/runs | none | list: folder, date, set, prompt, models, temperature, repeats, seed, total, strict_pass, single_pass, syntax_errors, too_narrow, missed, noisy, label |
| GET | /api/run/{folder} | folder in path | the run entry with per-rule results; 404 if unknown |
| POST | /api/gate | JSON: rule_yaml, set (1, 2, 3, registry, file, network), technique | syntax_ok, fires_shown, fires_variant, fires_benign, single_pass, strict_pass, verdict, error, reason, events |
| POST | /api/pipeline/run | JSON: text | status, technique_id, technique_name, process_image, extracted_command, rule_yaml, rule_source, model, verdict, verdict_explanation, extract_time, gen_time, iocs |
| POST | /api/export | JSON: rule_yaml, format (sigma, splunk, kql, sqlite or all) | format and result, or formats |
| GET | /api/export/formats | none | map of format names |
| POST | /api/ioc/extract | JSON: text | ipv4, domains, urls, hashes (value, type), has_iocs |
| GET | /api/priority-backlog | optional filter (all, uncovered, in_pipeline), limit | source, total_attack_techniques, total_groups, our_techniques, covered, backlog list |
| GET | /api/taxii/status | none | status connected (with techniques) or unavailable (with error) |
| GET | /api/taxii/groups | none | list: group, total, supported; 503 if unreachable |
| POST | /api/taxii/ingest | JSON: group | source, group, total_techniques, supported_techniques, techniques (id, name, supported, set) |
| POST | /api/taxii/refresh | none | status updated with total, added, removed, added_ids; or 503 with error |
| GET | /api/sets | none | map from set key (1, 2, 3, registry, file, network) to technique IDs |

Errors use these HTTP codes, each with a JSON body that holds an error message:

| Code | Meaning | Used when |
|---|---|---|
| 200 | Success | The request was processed. The pipeline returns 200 with status no_technique when no supported program is found, and with a labelled reference rule when Ollama is missing. |
| 400 | Bad request | The body is missing, is not a JSON object, has a value of the wrong type, names an unknown set or format, names a technique that is not in the set, or holds a rule that cannot be converted for export. |
| 404 | Not found | The technique, run or rule does not exist. |
| 422 | Unprocessable | The rule uses a field that the chosen log type does not have. |
| 500 | Internal server error | An unexpected failure inside the server. |
| 503 | Service unavailable | The TAXII server cannot be reached (groups, refresh). |

Two external interfaces complete the picture:

| Interface | Direction | Endpoint / protocol | Data and failure handling |
|---|---|---|---|
| Ollama | Outbound, local | HTTP POST http://localhost:11434/api/generate; GET /api/tags to check the model | Request: model, prompt, temperature, seed, num_ctx, num_predict. Response: generated text. If Ollama or the model is missing, the dashboard pipeline shows the stored reference rule with a note; the CLI demo exits with code 1. |
| MITRE TAXII | Outbound, HTTPS | TAXII 2.1 at https://attack-taxii.mitre.org/api/v21/ [4] | attack-pattern, intrusion-set and relationship objects, 500 per page, no authentication. Failure leads to local data (local_fallback, local_only, or 503 for the group list). |

### 5.6 Security Design
ATIDEP is a local research tool, so its security design limits what the system can do rather than defending a public service.

| Concern | Control | Requirement |
|---|---|---|
| Execution of attacker commands | Test logs are harmless text and the repository holds no real malware. Rules are converted to SQL and matched against rows; no command from a report, event or rule is executed. | NFR-005, NFR-004 |
| Data leaving the machine | All inference goes to Ollama on localhost:11434. The only outbound connection is HTTPS to the public MITRE TAXII server, which needs no token. | NFR-010 |
| Access to the dashboard | No login; the server binds only to 127.0.0.1:5000 and runs with Flask debug mode on, which is acceptable only on loopback. Login is planned for FYP-2. | NFR-011 |
| Local model server | Ollama runs on localhost:11434 without authentication. | NFR-010 |
| Tampering with experiments | SHA-256 hashes of prompts, test sets and scoring logic in FROZEN.md, checked by tools/check_frozen.py; Set 3 locked in SET3_LOCK.md and guarded by --final and --reason with a use log. | NFR-007, NFR-008, NFR-009 |
| Loss of earlier results | Each run writes to a new timestamped folder and does not change older ones. | NFR-006 |
| Bad input | Every POST endpoint accepts only a JSON object of the right types and answers with JSON 400 or 422 otherwise. | NFR-015 |

The system holds no personal data: reports are free text entered by the user and events are synthetic. Encryption at rest and role-based access control are not part of FYP-1.

## 6. Requirements-to-Design Traceability

The table lists every functional and non-functional requirement of SRS Sections 4.4 and 5 with its use case, its design element, the SDS section, its test and its status. Use cases, test cases and status are taken from the SRS traceability matrix (SRS Section 9). Test case IDs are defined in SRS Appendix A. "Planned" means not yet verified; "Measured" means checked by a recorded measurement.

@@TRACE@@

All 41 functional and 25 non-functional requirements of the SRS appear in the table. FR-001 to FR-041 and NFR-001 to NFR-025 are numbered without gaps.

## 7. Test Considerations

The design is meant to be tested in pieces. The core functions take plain inputs and give plain outputs: rule_to_sql, rule_matches, score_rule, extract_yaml, extract_technique_and_command, ingest_by_group, extract_iocs and convert can each be called without the dashboard, and the in-memory SQLite table makes every gate evaluation deterministic. A fixed seed and temperature make generation repeatable, which allowed two runs, 20261104_1503 and 20261106_1338, to be compared for NFR-013. The TAXII modules are tested with the server made unreachable.

The automated suite is run with `python -m pytest tests/ -v` and holds 255 tests in 25 files, covering gate logic, scoring for all log types, prompts, the dashboard API, the coverage builder, the demo scripts, TAXII, export, IOC extraction, prioritisation, frozen-file checks and the Set 3 guard (NFR-020). It needs no GPU or Ollama. Three more checks support it: `python tools/check_frozen.py` verifies the frozen hashes; the four scripts in validator/ (run with PYTHONPATH set to the repository, validator and generator folders) check that the real SigmaHQ reference rules fire on the synthetic attack events; and a frontend contract check calls every API endpoint the screens use.

| Level | Approach | Tools and files |
|---|---|---|
| Unit | Test single functions: rule conversion, verdict logic, YAML extraction, technique extraction, IOC extraction, export. | pytest; test_scoring_pipeline.py, test_strict_gate_sanity.py, test_logsources.py, test_ioc_extract.py, test_rule_export.py, test_gap_fixes.py. |
| Integration | Test the TAXII modules with and without the server, the coverage builder, and the Flask API with the services behind it. | test_taxii_connector.py, test_taxii_ingest.py, test_coverage.py, test_dashboard.py, test_prioritisation.py. |
| System | Run the pipeline from a report to a verdict with Ollama and both models; run batch experiments over the three sets. | run_experiment.py; run folders under results/runs/; a live pipeline run took about 14 s. |
| Protocol checks | Verify frozen hashes and the Set 3 guard. | tools/check_frozen.py, test_check_frozen.py, test_set3_guard.py. |
| Acceptance | Check each Must requirement against its criterion in SRS Section 8. | Test, demonstration, inspection and measurement as stated in the SRS. |

Three test sets support the evaluation: Set 1 (12 techniques) for development, Set 2 (12) run once as the baseline, and Set 3 (20) run once as the final test. On Set 3 the strict-gate pass rates are 95.0% for the 14b model and 96.7% for the 7b model, against 78.3% and 58.3% under prompt v1 (SRS Appendix D). Still to do: time the dashboard load for NFR-003, click through every dashboard button in a real browser (the API behind each button is tested), and add an automated test for FR-039.

## References

[1] ATIDEP Project Team, "Software Requirements Specification: Automated Threat-Informed Detection Engineering Platform (ATIDEP)," FAST School of Computing, NUCES Karachi, Version 2.0, Dec. 2026.

[2] IEEE Std 1016-2009, IEEE Standard for Information Technology - Systems Design - Software Design Descriptions, IEEE, New York, NY, USA, 2009.

[3] Object Management Group, "Unified Modeling Language (UML), Version 2.5.1," OMG document formal/17-12-05, Dec. 2017. Accessed: Dec. 1, 2026. [Online]. Available: https://www.omg.org/spec/UML/2.5.1

[4] OASIS, "TAXII Version 2.1," OASIS Standard, Jun. 10, 2021. [Online]. Available: https://docs.oasis-open.org/cti/taxii/v2.1/taxii-v2.1.html

## Appendices

The appendices list the open items of this document and the commands used to build and run the system.

### Appendix A. Open Issues

| # | Open issue / TBD item | Where it appears | Owner |
|---|---|---|---|
| 1 | Project Code is not assigned; it is highlighted on the cover page. | Cover | Team |
| 2 | Dashboard load time (NFR-003) was timed on 03/12/26: five views under 0.2 s after the start-up warm-up; Priority Backlog depends on MITRE and is slow on a cold cache. | Section 6, 7 | Team |
| 3 | The buttons of the dashboard were not clicked in a real browser; the API calls behind them are tested. | Section 7 | Team |
| 4 | pipeline_service.py loads the Ollama client and the FROZEN.md reader from demo/demo.py. They should move into llm/. | Section 3.2 | Team |
| 5 | Prompts for the registry, file and network log types are first-prompt baselines only. | Section 2.4 | Team |
| 6 | FR-039 (run folder saved for every run) has no automated test. | Section 6 | Team |
| 7 | Licences of the reused components and of the ATIDEP code are those published by each project and are not listed here. | Section 4 | Team |
| 8 | Flask runs in debug mode. Acceptable on loopback; switch it off before any shared deployment. | Section 5.6 | Team |
| 9 | Backup procedure for the results folder (carried over from the SRS). | SRS | Team |
| 10 | Confirm the author list and the dates on the cover with the supervisor. | Cover | Team |

### Appendix B. Build and Run Procedure

| Step | Command |
|---|---|
| Install Python packages | pip install pySigma pysigma-backend-sqlite pysigma-backend-splunk pysigma-backend-microsoft365defender pyyaml flask; for TAXII also pip install taxii2-client stix2 |
| Pull the models | ollama pull qwen2.5-coder:14b; ollama pull qwen2.5-coder:7b |
| Build the lookup file | python data/build_attack_lookup.py |
| Build the front end | cd dashboard/frontend && npm install && npm run build |
| Start the back end | python dashboard/app.py (dashboard at http://127.0.0.1:5000/app/) |
| Front-end development | cd dashboard/frontend && npm run dev (http://localhost:5173) |
| Run the tests | python -m pytest tests/ -v |
| Check frozen files | python tools/check_frozen.py |
| Check reference rules | set PYTHONPATH to the repository, validator and generator folders, then python validator/test_real.py (and the other three scripts in validator/) |
| Command-line demo | python demo/demo.py --file demo/samples/sample1.txt |

### Appendix C. Front-End Source Layout

| File | Role |
|---|---|
| src/App.tsx | Router, sidebar, header and theme toggle. |
| src/index.css | Design system with more than 40 CSS tokens and the dark and light themes. |
| src/types/index.ts | TypeScript interfaces for the API responses. |
| src/components/Header.tsx | Top bar with search, model label and theme toggle. |
| src/components/Sidebar.tsx | Navigation on an always-dark sidebar. |
| src/components/ui/metric-card.tsx | Reusable metric card. |
| src/components/ui/verdict-badge.tsx, verdict-style.ts | Verdict badge and the colour styles for verdicts and run roles. |
| src/views/OverviewView.tsx | Radar chart, metric cards, benchmark bars, recent runs. |
| src/views/CoverageMatrixView.tsx | Tactic-grouped technique grid and inspector. |
| src/views/RunsView.tsx | Sortable run table and inspector. |
| src/views/GateValidatorView.tsx | Rule testing workbench and export panel. |
| src/views/PipelineView.tsx | Pipeline with the TAXII ingestion panel. |
| src/views/PriorityBacklogView.tsx | Ranked technique list. |
| src/data/fallback.ts and JSON files | Saved snapshot shown only when the API is not reachable; rewritten by tools/export_dashboard_snapshot.py. |

### Appendix D. Assumptions and Derived Content

| Item | Basis |
|---|---|
| Co-Supervisor shown as N/A | Assumed; no co-supervisor is named in the project data. |
| Authors, dates and document version | Authors as listed by the team; the dates are the planned submission date. Confirm with the supervisor. |
| Customer N/A, Status Draft | Academic project; draft until the supervisor signs off. |
| Python, Ollama, Node.js and library versions | Read from the installed environment on 2 December 2026. |
| Concurrency statement (Section 4) | Derived from the single-user design and from the two caches in the code. |
| Use-case and test references in Section 6 | Taken from SRS Section 9; design elements and sections are assigned in this document. |
| Data types in Section 5.1.2 | Types for file records are descriptive; only the logs tables have declared schemas. |

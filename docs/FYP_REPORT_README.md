# ATIDEP FYP-I Final Report - Source Data

This file is the single source of project facts for the FYP-I Final Report. Its sections follow the FAST School of Computing "FYP-I Final Report" template (`docs/Final_Report_Template.docx`) in the same order and with the same numbering. Requirement IDs (FR-xxx, NFR-xxx), use case IDs (UC-xxx) and test case IDs (TC-xx) are the ones in `docs/SRS_README.md`. Design references are the sections of `docs/SDS_README.md`.

Values marked **[TO FILL]** are not known from the repository and must come from the team or the supervisor. Items marked **[TO VERIFY]** are claims taken from the proposal that were not re-checked against the original source.

Facts in this file were checked against the code, the results files and the tests on 2 December 2026 (258 tests passing, all 12 frozen file hashes matching). Where an older document in the repo disagrees, this file is right and the older document is listed in Section Z.

---

## How to use this file (rules for whoever writes the .docx)

1. Follow the template exactly: cover page, front matter (roman numerals), Chapters 1 to 8, References, Appendices. Do not delete a chapter. If something does not apply, write "Not applicable" with a one-line reason (the ER diagram in 5.2 is the only case here).
2. Use only the facts in this file. Do not add numbers, references, names or dates that are not here. Say only what was measured.
3. Plain English. No em dashes. No buzzwords. Say "we" for the team.
4. Formatting from the template's guideline box (defaults, confirm with the FYP Committee): A4, 1 inch margins, body 12 pt, 1.5 line spacing, justified, chapter headings 14 pt bold, section headings 12 pt bold, front matter in roman numerals, main body starts at page 1 with Chapter 1, every figure and table numbered, captioned and referred to in the text, IEEE citations, every reference cited and every citation listed.
5. Remove the two instruction boxes on page 1 of the template before submission.
6. The report must pass the similarity check before submission.
7. All content must be approved by the supervisor, Dr. Shahbaz Siddiqui.

### Figure and table plan (numbers follow order of appearance)

The template prints Figure 1 to Figure 6. This report needs more, so the numbers below replace the template's. Let Word regenerate the lists.

| Figure | Caption | Section | Source in this file |
|---|---|---|---|
| Figure 1 | High-level overview of the proposed solution | 3.1 | Mermaid block F1 |
| Figure 2 | Use case diagram of the system | 4.3 | Mermaid block F2 |
| Figure 3 | System architecture | 5.1 | Mermaid block F3 |
| Figure 4 | Data model (files and in-memory test table) | 5.2 | Mermaid block F4 |
| Figure 5 | Sequence from threat report text to gate verdict | 5.3 | Mermaid block F5 |
| Figure 6 | Validation gate decision flow | 5.3 | Mermaid block F6 |
| Figure 7 | Experiment run and Set 3 guard | 5.3 | Mermaid block F7 |
| Figure 8 | Dashboard Overview view (screenshot) | 5.4 | Screenshot S1 |
| Figure 9 | Dashboard Gate Validator view (screenshot) | 5.4 | Screenshot S2 |
| Figure 10 | Dashboard Pipeline Studio view (screenshot) | 5.4 | Screenshot S3 |
| Figure 11 | Set 3 strict pass count per configuration | 6.2 | Table 14 data, bar chart |
| Figure 12 | Rules approved by a one-log test that failed the strict test | 6.2 | Table 16 data, bar chart |
| Figure 13 | Project timeline (Gantt chart) | 7.1 | Mermaid block F13 |

| Table | Caption | Section |
|---|---|---|
| Table 1 | Comparison of existing systems and approaches | 2.2 |
| Table 2 | Technology stack | 3.3 |
| Table 3 | Differences between the proposal and what was built | 3.3 |
| Table 4 | Test sets | 3.2 |
| Table 5 | Models used | 3.2 |
| Table 6 | Prompt versions | 3.2 |
| Table 7 | Feasibility summary | 3.4 |
| Table 8 | Functional requirements (summary) | 4.1 |
| Table 9 | Non-functional requirements (summary) | 4.2 |
| Table 10 | Software layers | 5.1 |
| Table 11 | Data entities | 5.2 |
| Table 12 | Dashboard views | 5.4 |
| Table 13 | Work completed in FYP-I | 6.1 |
| Table 14 | Set 3 final test results | 6.2 |
| Table 15 | Frozen prompt compared with prompt v1 | 6.2 |
| Table 16 | One-log test compared with the strict test | 6.2 |
| Table 17 | Set 2 baseline | 6.2 |
| Table 18 | Prompt tuning on Set 1 | 6.2 |
| Table 19 | Why rules were too narrow on Set 3 | 6.2 |
| Table 20 | Registry, file and network baselines | 6.2 |
| Table 21 | ATT&CK coverage | 6.2 |
| Table 22 | Automated tests that exist now | 6.3 |
| Table 23 | Tests planned for FYP-II | 6.3 |
| Table 24 | FYP-I timeline | 7.1 |
| Table 25 | Team roles | 7.2 |
| Table 26 | Risks | 7.3 |
| Table 27 | FYP-II plan | 7.4 |

### Screenshots (S1 to S3 and appendix)

Take them from the running prototype. Start the backend with `python dashboard/app.py`, open `http://127.0.0.1:5000/app/`, set the browser window to about 1500 px wide, use the dark theme, and capture: S1 `#/overview`, S2 `#/gate` after pressing "Run Validation Gate" on the Passing sample, S3 `#/pipeline` after pressing "Execute Pipeline" on the first sample (needs Ollama running with qwen2.5-coder:14b so the rule is labelled "Drafted by local model"). Also capture `#/coverage`, `#/runs` and `#/priority` for Appendix H. These are screenshots of the built prototype, not design wireframes. Say so in the caption text.

---

## Cover Page

| Field | Value |
|---|---|
| Title | Automated Threat-Informed Detection Engineering Platform (ATIDEP) |
| Report | FYP-I FINAL REPORT |
| Project supervisor | Dr. Shahbaz Siddiqui |
| Project co-supervisor | N/A |
| Project team | Abdul Ahad - 23P-0625; Abdul Rafy - 23P-0560; Muhammad Owais - 23K-5544 |
| Degree line | Submitted in partial fulfillment of the requirements for the degree of Bachelor of Science in Computer Science. |
| School | FAST SCHOOL OF COMPUTING |
| University | NATIONAL UNIVERSITY OF COMPUTER AND EMERGING SCIENCES |
| Campus | KARACHI CAMPUS |
| Month Year | [TO FILL: month and year of submission, expected December 2026] |

Project code: the proposal's "Project ID (for office use)" is blank. [TO FILL: code from the FYP office, if the report needs it.]

## Approval Page

Use the template text. The title in the sentence and table is "Automated Threat-Informed Detection Engineering Platform (ATIDEP)". Supervisor: Dr. Shahbaz Siddiqui. Co-supervisor: N/A. Team as on the cover page. Submission date: [TO FILL: DD Month YYYY]. Leave the signature block (name, signature, date for supervisor and for co-supervisor if any) empty for signing.

## Declaration

Use the template text unchanged. List the three students with IDs as on the cover page and leave signature and date empty.

Decision needed from the team: the repository shows AI coding assistants were used during development (GitHub Copilot early on, then Antigravity and Claude Code; some commits from 1 and 2 December 2026 carry a "Co-Authored-By: Claude" line). The Declaration says the work is the team's own. Check FAST's rule on disclosing AI assistance and state the use in the Acknowledgements or in 3.2, in the way the rule requires. [TO FILL]

## Acknowledgements

Thank Dr. Shahbaz Siddiqui for supervision. Anyone else (domain contacts, lab staff, the FYP committee) is not recorded in the repository. [TO FILL] Keep to half a page. State the use of the lab workstation (Dell Precision 3680 with an NVIDIA RTX 4000 Ada GPU) if it belongs to the university lab. [TO FILL: whose machine it is]

## Abstract

(Draft, about 240 words. The template asks for 150 to 250 words, one paragraph, no citations, no undefined abbreviations. Supervisor must approve.)

Security teams turn threat reports into detection rules by hand, and the rules are often deployed without being tested. Industry reports find many attacker techniques with no detection and many deployed rules that never fire. This project builds ATIDEP, the Automated Threat-Informed Detection Engineering Platform. It reads a threat report, finds the attacker behaviour, and asks a large language model running on a local computer to write a Sigma detection rule. Every rule is then tested on synthetic logs before it is marked ready. The test has four checks: the rule must be valid, must fire on the attack line shown to the model, must fire on a hidden variant of the same attack, and must stay quiet on a harmless near-miss. In the first phase (FYP-I) we built a prototype with a web dashboard, a coverage report for 44 techniques, and an experiment pipeline with frozen prompts and a locked final test set. On that final test of 20 new techniques, the model qwen2.5-coder:14b with our final prompt produced a passing rule in 57 of 60 attempts, against 47 of 60 with the baseline prompt. A test of the attack line alone would have approved 56 rules from the smaller 7B model under the baseline prompt; 21 of them failed the full test. The logs are hand-written process creation events, so the results do not show that the rules detect real malware. FYP-II will add richer logs, evasion tests, better reading of reports, and YARA rules.

Keywords: threat-informed defense, detection engineering, Sigma rules, local large language models, rule validation, MITRE ATT&CK

(Word count check: run `python -c "print(len(open('docs/FYP_REPORT_README.md',encoding='utf-8').read().split('(Draft, about 220 words')[1].split('Keywords:')[0].split()))"` if the text changes.)

## List of Abbreviations

| Abbreviation | Full form |
|---|---|
| API | Application Programming Interface |
| ATIDEP | Automated Threat-Informed Detection Engineering Platform |
| ATT&CK | Adversarial Tactics, Techniques and Common Knowledge (MITRE framework) |
| CI | Continuous Integration |
| CLI | Command-Line Interface |
| CSV | Comma-Separated Values |
| CTI | Cyber Threat Intelligence |
| FR | Functional Requirement |
| FYP | Final Year Project |
| GPU | Graphics Processing Unit |
| IOC | Indicator of Compromise |
| JSON | JavaScript Object Notation |
| KQL | Kusto Query Language |
| LLM | Large Language Model |
| LSTM | Long Short-Term Memory (neural network) |
| NER | Named Entity Recognition |
| NFR | Non-Functional Requirement |
| NLP | Natural Language Processing |
| REST | Representational State Transfer |
| SDS | Software Design Specification |
| SIEM | Security Information and Event Management |
| SOC | Security Operations Centre |
| SPL | Search Processing Language (Splunk) |
| SQL | Structured Query Language |
| SRS | Software Requirements Specification |
| STIX | Structured Threat Information Expression |
| TAXII | Trusted Automated Exchange of Intelligence Information |
| TTP | Tactics, Techniques and Procedures |
| UC | Use Case |
| VRAM | Video Random Access Memory |
| YAML | YAML Ain't Markup Language |
| YARA | A pattern-matching rule format for files (a name, not an acronym to expand) |

Add or remove rows so the list matches the terms the report actually uses.

---

## Chapter 1. Introduction

### Opening paragraph

Detection engineering is the work of turning knowledge about attackers into rules that monitoring tools can run. This chapter explains why the work is slow and hard to trust today, states the problem, lists the objectives of the whole project, defines what is and is not in scope, and describes how the rest of the report is organised.

### 1.1 Background and Motivation

(Draft. Citations use the final reference numbers in the References section of this file.)

Detection engineering is central to how a Security Operations Centre (SOC) works. Analysts and engineers read threat intelligence, decide which attacker behaviours matter, and write rules for tools such as a Security Information and Event Management (SIEM) system. The MITRE ATT&CK framework [1] gives a shared list of attacker techniques, and it keeps growing. Sigma [2] is an open, vendor-neutral format for writing a detection rule once and converting it to the query language of many tools.

The way rules are written and deployed has stayed mostly manual. Industry reports describe the cost. The CardinalOps 2025 report [3] is the source the proposal uses for the figure that about 13% of deployed rules are broken and never fire. The proposal also states that on average 79% of ATT&CK techniques have no detection coverage in enterprise SIEMs and that writing, testing and deploying one new rule can take more than a week, citing industry reports [3], [4]. [TO VERIFY: which of [3] and [4] gives the 79% figure and which gives the one-week figure, and quote the page.]

New work applies natural language processing and large language models (LLMs) to parts of this job. Chapter 2 reviews it. What these tools do not do, according to the gap analysis in the proposal, is test a generated rule on logs before it is used. An LLM can write a rule that looks right and still fails in ways that are hard to see by reading it: it may not convert to a query, it may match only the one example it was given, or it may fire on harmless activity. That is why ATIDEP places an automatic test (the gate) between the model and deployment.

Why local models: all model work in ATIDEP runs on one lab workstation through Ollama. No threat report text leaves the machine, there is no per-call cost, and runs can be repeated exactly (same model file, same seed, same output). We measured whether models of this size are good enough (Chapter 6).

### 1.2 Problem Statement

The process of turning a threat report into a tested detection rule is manual, slow, and rarely checked for correctness before deployment. Specific problems:

- P1. Turning a threat report into a deployable detection rule is manual and slow.
- P2. Generated or hand-written rules are deployed without a functional test, so broken rules reach production (about 13% industry-wide [3]).
- P3. A rule that matches only the exact example it was written from looks correct but misses the same attack with small changes. Syntax checks and one-example checks do not catch this.
- P4. Teams have no single, open, low-cost view of which ATT&CK techniques have a working rule.
- P5. Teams lack a simple way to decide which uncovered techniques to work on first.

### 1.3 Objectives

These are the objectives of the whole project (FYP-I and FYP-II). The proposal's six aims are the source, written as measurable statements. The last column says what is verified at the end of FYP-I. Each must be verifiable at the end of FYP-II.

| ID | Objective | How it is measured | Status at end of FYP-I |
|---|---|---|---|
| O1 | Extract the attacker technique and command line from a threat report. | Share of test reports where the right technique and line are found; clean refusal when none applies. | Partly done. Works for 44 techniques by program name matching (tested on 132 sentences, all correct). The NLP version (spaCy and a BERT model) is FYP-II. |
| O2 | Generate Sigma rules with a local LLM at zero licence cost. | Valid-rule rate and seconds per rule on the lab workstation. | Done. 0 or 1 invalid rule in 60 on the final test; 4.08 s (7B) and 6.27 s (14B) per rule. |
| O3 | Test every generated rule with an automatic gate and measure how many bad rules it stops (RQ2). | Rules approved by a one-log test that fail the strict test. | Done on process creation. 37.5% for 7B under the baseline prompt. |
| O4 | Measure how often local LLMs write correct rules on a locked, run-once test set (RQ1). | Strict pass count out of 60 on Set 3. | Done. 57/60 (14B) and 58/60 (7B) with the final prompts. |
| O5 | Produce an ATT&CK coverage report: technique, rule, validation status. | Rows in the report and how "covered" is defined. | Done for 44 process creation techniques (29 covered). |
| O6 | Rank techniques so uncovered, widely used ones come first. | Ranked list from threat group data. | Done as a prototype using the MITRE TAXII feed (174 groups seen on 2 December 2026). |
| O7 | Build behavioural malware profiling (sandbox and LSTM) and measure detection of unseen variants (RQ3 in the proposal). | Detection rate on held-out samples. | Not started in FYP-I. Planned for FYP-II. |
| O8 | Generate YARA rules and export to more formats. | Validity and export tests. | YARA not started. Export to Splunk SPL and Microsoft Defender KQL done. Elastic EQL planned. |

Research questions (from the proposal, narrowed to what FYP-I can answer):

- RQ1: Can a local LLM write syntactically valid and effective Sigma rules from a single attack example?
- RQ2: Does automated validation on synthetic logs reduce the number of broken and overly narrow rules marked ready for deployment?

The proposal also lists RQ3 (behavioural profiling of malware) and RQ4 (threat-informed prioritisation compared with other orderings). FYP-I does not answer them.

### 1.4 Scope

**In scope (FYP-I, delivered):**

- Text-based threat report input and STIX/TAXII threat group ingestion.
- Local LLM Sigma rule generation with frozen prompts (two models, qwen2.5-coder 14B and 7B).
- A validation gate that tests each rule on a shown attack event, a hidden variant event and a benign event. This is the main research contribution (Module 3 in the proposal).
- 68 technique definitions with hand-written synthetic events: 44 process creation techniques in three test sets, and 8 registry, 8 file creation and 8 network connection techniques.
- An ATT&CK coverage report for the 44 process creation techniques.
- Prioritisation by threat group usage, rule export to Splunk SPL, Microsoft Defender KQL and SQLite, and IOC extraction from report text.
- A web dashboard with six views and a command-line demo.
- Experiment infrastructure: batch runs, frozen files, a locked final test set, 258 automated tests.

**Out of scope in FYP-I, with the reason:**

- NLP extraction with spaCy NER and a BERT model, and PDF or HTML report parsing: planned for FYP-II; FYP-I uses program name matching.
- YARA rule generation and Elastic EQL export: planned for FYP-II.
- Malware sandbox and LSTM behavioural profiling: planned for FYP-II; no malware is run in FYP-I.
- Automatic generation of test logs from ATT&CK: FYP-I logs are hand-written.
- The proposal's Spring Boot, Kafka, PostgreSQL, Redis and Docker stack: replaced by Flask and local files for the prototype (see Table 3).
- Connecting to a real SIEM: exported queries are copied by hand.
- Prompt tuning for the file creation and network connection log types: only first-prompt baselines were run.
- User accounts and login: the dashboard runs on localhost only.

### 1.5 Report Organization

(Draft.) Chapter 2 reviews related work and states the research gap. Chapter 3 describes the solution, the method used to build and evaluate it, the tools, and the feasibility. Chapter 4 summarises the requirements; the full list is in the SRS. Chapter 5 summarises the design; the full design is in the SDS. Chapter 6 reports the work completed in FYP-I, the results, and the test plan. Chapter 7 gives the project plan, team roles, risks, and the plan for FYP-II. Chapter 8 concludes and lists future work. The appendices hold the test set, the frozen prompts, the interface list, the test catalogue, reproduction steps and extra screenshots.

---

## Chapter 2. Related Work

### Opening paragraph (how the literature was chosen)

The repository does not record a search method (databases, keywords, years). The nine sources in the proposal were collected in September 2026 for the proposal's gap analysis. Do not describe this as a systematic review. Write: "The related work below was collected for the project proposal and extended during FYP-I." State the number of papers the FYP Committee requires and check the count is met. [TO FILL: committee minimum; search method if the team has a record]

Sources the report may cite are in the References section. Sources [5] to [7] are research papers or tools about detection engineering; [3] and [4] are industry reports; [1] is the ATT&CK framework and [2] is the Sigma project.

### 2.1 Review of Literature

Group by theme. Everything below is limited to what the proposal's gap analysis says about each source. Do not add detail from papers that the team has not read. [TO FILL: add one or two sentences of the team's own reading of each paper, with page numbers, if the supervisor wants more depth.]

**Theme 1. Measurements of the detection gap.** CardinalOps [3] reports the share of ATT&CK techniques with no detection, the share of broken rules, and the time to deploy a rule. The Anvilogic and SANS 2025 State of Detection Engineering report [4] is the second industry source in the proposal. Limitation of this theme: both are industry surveys of enterprise SIEMs, not controlled experiments, and CardinalOps is a commercial vendor (see Table 1). [TO VERIFY the exact figures each report gives.]

**Theme 2. Extracting attacker behaviour from reports.** ThreatPilot [5] extracts ATT&CK TTPs from CTI reports. According to the proposal it does not generate detection rules, infer implicit TTPs, or validate its output.

**Theme 3. Generating detection rules with LLMs.** LLMCloudHunter [6] generates Sigma rules, but only from cloud-specific CTI, with no synthetic log testing, no ATT&CK coverage tracking and no malware profiling (proposal gap analysis). DetectionForge, listed in the proposal, generates Sigma and YARA rules from natural language with an LLM but has no CTI ingestion, no validation and no coverage measurement. The proposal gives no citation for it. [TO FILL: add a citation, or leave it out of the cited text.] CTI-REALM [7] is a benchmark for how well agents write detection rules, by its title. The report may cite it as related evaluation work. [TO FILL: one sentence on what it measures, after reading the abstract.]

**Theme 4. Managing rule sets.** RuleGenie [8] finds redundant Sigma rules using embeddings. According to the proposal it does not test whether rules work and does not generate new rules from CTI.

**Theme 5. Platforms.** CardinalOps (commercial) measures ATT&CK coverage and broken rules; the proposal says it is closed source, costs $50,000 or more a year, and has no CTI-to-rule pipeline or malware profiling. [TO VERIFY the price claim.] MISP and OpenCTI share and enrich CTI but do not generate, test or track coverage of rules, according to the proposal. The proposal gives no citation for MISP or OpenCTI. [TO FILL]

### 2.2 Comparison of Existing Systems

Caption: "Table 1: Comparison of existing systems and approaches". Columns: System / Paper, Approach, Strengths, Limitations, Relevance to our project. Strengths and limitations come from the proposal's gap analysis; strengths are what each system does.

| System / Paper | Approach | Strengths | Limitations | Relevance to our project |
|---|---|---|---|---|
| ThreatPilot [5] | Extracts ATT&CK TTPs from CTI reports | Does extraction from reports | No rule generation, no implicit TTP inference, no validation | Shows the extraction step we do in a simpler form |
| LLMCloudHunter [6] | LLM generates Sigma rules from cloud CTI | Generates Sigma from text | Cloud CTI only; no synthetic log testing; no coverage tracking | Closest to our generation step; no test of the output |
| DetectionForge (no citation in proposal) | LLM generates Sigma and YARA from natural language | Generates two rule formats | No CTI ingestion, no validation, no coverage measure | Same generation idea; we add the test |
| RuleGenie [8] | Finds redundant Sigma rules with embeddings | Cleans up rule sets | Does not test rules; does not generate from CTI | Works on rules after they exist; we test before |
| CardinalOps [3] | Commercial coverage and broken-rule measurement | Measures coverage and broken rules in real SIEMs | Closed source; high cost; no CTI-to-rule pipeline | Source of the 13% broken-rule figure we compare with |
| MISP / OpenCTI (no citation in proposal) | CTI sharing and enrichment platforms | Share and enrich intelligence | No rule generation, testing or coverage tracking | A possible CTI source for later work |
| ATIDEP (our system) | Local LLM writes Sigma; gate tests shown, variant and benign events; coverage report; dashboard | Open source, runs offline on one PC; every rule is tested before it is marked ready; measured on a locked test set | Hand-written logs; process creation measured in depth; no real SIEM; limited to 44 techniques | Subject of this report |

### 2.3 Research Gap

(Draft.) According to the proposal's gap analysis, existing work covers parts of the problem: extracting techniques from reports, generating rules, finding redundant rules, and measuring coverage in commercial tools. We did not find an open-source tool in that analysis that also tests each generated rule on attack and benign events before it is marked ready. The gap analysis was done for the proposal in September 2026 and is not a systematic survey.

ATIDEP fills this gap in three ways. First, the gate tests every rule on a shown attack event, a hidden variant and a benign event. Second, it runs entirely on local models, so it can be repeated and costs nothing per call. Third, the project measures the effect: under the baseline prompt a one-log test would have approved 21 rules from the 7B model that the strict test rejected (Section 6.2), which is evidence that the extra checks matter.

---

## Chapter 3. Proposed Solution and Methodology

### 3.1 Solution Overview

ATIDEP takes a threat report as text and produces a Sigma rule with a test verdict, in five stages:

1. **Read the report.** Find the attacker technique, the program and its command line, and any indicators (IP addresses, domains, URLs, file hashes). A second input path asks the MITRE TAXII server which techniques a threat group uses.
2. **Draft a rule.** A local LLM (qwen2.5-coder through Ollama) writes a Sigma rule from the technique, a plain description and one observed event, using a frozen prompt.
3. **Test the rule (the gate).** pySigma converts the rule to SQL. The SQL runs on three synthetic events in an in-memory SQLite table: the shown event, a hidden variant of the same attack, and a harmless near-miss. The result is one of five verdicts: PASS, SYNTAX_ERROR, MISSED_SHOWN, NOISY or TOO_NARROW. Only PASS marks a rule ready.
4. **Track coverage and priority.** A report lists, for each of 44 techniques, the best rule and its status. A ranking puts uncovered techniques used by many threat groups first.
5. **Export and show.** Rules convert to Splunk SPL, Microsoft Defender KQL or SQLite. A web dashboard shows everything.

Insert Figure 1 (Mermaid block F1). Caption: "Figure 1: High-level overview of the proposed solution".

```mermaid
%% F1 - High-level overview
flowchart LR
  A[Threat report text] --> B[1. Find technique,<br/>command line, IOCs]
  T[MITRE TAXII server:<br/>threat group techniques] --> B
  B --> C[2. Draft Sigma rule<br/>local LLM, frozen prompt]
  C --> D{3. Gate: test on<br/>shown, variant, benign}
  D -- PASS --> E[Rule ready]
  D -- other verdict --> F[Rule not ready,<br/>reason shown]
  E --> G[4. Coverage report<br/>and priority ranking]
  E --> H[5. Export: SPL, KQL, SQLite]
  G --> I[Web dashboard]
  H --> I
```

### 3.2 Methodology and Development Process

#### Development process

The team worked iteratively in short tasks. Each task changed a small part of the code, ran the tests, and was recorded in `PROGRESS.md` (30 numbered tasks from 6 November to 2 December 2026) with the files changed and any warnings. The project rules forbid changing a prompt, the gate or test data to improve a score. Every result states its model, quantisation, prompt version, test set, gate, temperature, repeats and date. Version control: 27 commits from 26 September 2026. [TO FILL: how often the team met the supervisor, and the dates, if a meeting log exists.]

Why iterative: the prompt had to be tuned in rounds, each round showed a new failure, and the next round fixed it. A fixed plan could not have known which failures would appear.

#### Research method (how the LLM tests were run)

Question: can small local models write correct Sigma rules, and does the gate catch the bad ones?

**Test sets.** Three sets of hand-written synthetic Windows process creation events (Sysmon Event ID 1 style). Each technique has a shown attack line (given to the model), a hidden variant (never shown) and a benign near-miss line.

Caption: "Table 4: Test sets"

| Set | Techniques | Purpose | Rule for use |
|---|---|---|---|
| Set 1 | 12 | Development and prompt tuning | Used freely until prompt round 3 on 11 November 2026, then closed for tuning |
| Set 2 | 12 | Baseline with prompt v1 only | Run once. Not run again. Prompts written later were shaped by its failures, so it is no longer a clean test |
| Set 3 | 20 | Final clean test | Built after Sets 1 and 2, reviewed for fairness, locked in `SET3_LOCK.md`, pre-registered in `FROZEN.md`, run once |

**Models.**

Caption: "Table 5: Models used"

| Model | Parameters | Quantisation | File size | Role |
|---|---|---|---|---|
| qwen2.5-coder:14b | 14 billion | Q4_K_M | 9.0 GB | Primary (prompt v3b) |
| qwen2.5-coder:7b | 7 billion | Q4_K_M | 4.7 GB | Comparison (prompt v3a) |
| mistral-rules (jcordon5/Mistral-7B-cybersecurity-rules, converted by us to GGUF) | 7 billion | Q8_0 | 7.7 GB | Dropped after the prompt v1 baseline |
| mistral:7b | 7 billion | Q4_K_M | 4.4 GB | Dropped after the prompt v1 baseline (7 of 12 rules had invalid syntax on Set 1) |

**Prompts.** All prompt files are frozen in `llm/prompts/` with SHA-256 hashes in `FROZEN.md`.

Caption: "Table 6: Prompt versions"

| Prompt | What it gives the model | Used for |
|---|---|---|
| v1 | Technique ID, description, process path, one command line, two worked examples. Baseline. | Baseline comparison |
| v2 | Adds rules against copying specific values | Superseded |
| v2_1 | Fixes the instructions for the windash modifier (matches - and / flags) | Superseded |
| v3a | Short prompt: one keyword or flag, with a size limit | qwen2.5-coder:7b (final) |
| v3b | Writes `# keep:` and `# ignore:` comment lines before the YAML, so the model decides what to generalise | qwen2.5-coder:14b (final) |

**Settings.** Temperature 0.2, 3 repeats per technique, seed 100 for repeat 1 (101 and 102 for repeats 2 and 3), context window 4096 tokens, at most 800 tokens out, Ollama 0.40.7. A rule that fails the syntax check gets one repair retry in batch runs; the headline numbers use the first try only.

**Scoring.** The gate (Section 3.1, step 3). The strict test is PASS: valid syntax, fires on the shown line, quiet on the benign line, and fires on the hidden variant. A one-log (single) test skips the variant. The headline measure is the number of strict passes out of 60 (20 techniques x 3 repeats). A technique counts as passed if at least 2 of its 3 repeats pass.

**Pre-registration.** On 11 November 2026 at 14:45 (before any Set 3 run) `FROZEN.md` recorded the models, prompts, settings and the five exact runs to make: prompt v1 for both models, the final prompt for each model (the primary comparison), and the other v3 prompt for each model (exploratory). A rule fixed in advance chose the primary model: the highest first-try strict pass on Set 1 under its chosen prompt (14B with v3b scored 21 of 36; 7B with v3a scored 16 of 36). `tools/check_frozen.py` checks 12 file hashes, and the program refuses to run Set 3 without the `--final` and `--reason` flags and a passing hash check. Set 3 ran once. Each run is logged in `results/set3_use_log.csv`.

**Statistics.** Only counts and an exploratory sign test, labelled as exploratory because ATT&CK techniques are not a random sample and repeats of one technique are not independent. Results are almost all-or-nothing per technique (0 of 3 or 3 of 3), so the real sample size is 20 techniques.

#### Lessons from building the method (honest notes for the report)

- **A gate bug nearly gave a wrong model choice.** On 6 November the run pipeline scored Set 1 with the one-log test, not the strict test, so two prompts looked equal (both 36 of 36). On 10 November this was found, a single scoring module was written (`llm/scoring.py`), all saved runs were re-scored, the choice of model and prompt was redone, and a rule was added: a rule that copies the shown line must come out TOO_NARROW in the pipeline's own run summary. The tests now check this for all three sets.
- **Set 3 was reviewed for fairness before locking.** On 10 November nine techniques were changed after review (two were replaced: T1036 and T1127 became T1563.002 and T1218). The review table is in `SET3_REVIEW.md`; the earlier version is archived in `results/archive/set3_before_review/`.
- **One known flaw remains in Set 3.** For T1529 the description says "immediate reboot" (`/t 0`) but the hidden variant uses `/t 30`, so correct rules are marked too narrow. All 3 failing rules of the 14B primary run came from T1529. We report the pre-registered number as the headline and show the number without T1529 as a labelled after-the-fact check (Section 6.2).
- **An old design flaw was found in the dashboard late.** Until 2 December the dashboard pipeline did not call the model and showed made-up fallback results; this was fixed in the final gap pass (Section 6.1).

#### Data used

No real malware and no personal data. Inputs are synthetic text lines. Reference rules are real SigmaHQ rules [2] (44 in use: 12 for Set 1, 12 for Set 2, 20 for Set 3), used only to check that our synthetic events behave like the real attack: each real rule must fire on its attack line and its variant and stay quiet on its benign line. The ATT&CK technique catalogue (706 techniques) comes from the MITRE STIX bundle.

### 3.3 Tools and Technologies

Caption: "Table 2: Technology stack". Versions are the ones installed on 2 December 2026.

| Layer / Purpose | Tool / Technology | Justification |
|---|---|---|
| Front end | React 19.3, TypeScript 6.0, Vite 8.3, Tailwind CSS 4.3, lucide icons | Component-based interactive views; fast build; works offline |
| Back end | Python 3.13.5, Flask 3.1.3 | One language for the model client, the gate and the API; small and easy to test |
| LLM runtime | Ollama 0.40.7 (recorded runs; 0.40.18 now installed) with qwen2.5-coder 14B and 7B (Q4_K_M) | Runs on one GPU with no cloud calls; same model file and seed repeat exactly |
| Rule tooling | pySigma 2.0.1; backends: SQLite 2.1.0, Splunk 3.0.1, Microsoft 365 Defender 0.3.2 | Standard library for reading and converting Sigma rules |
| Test engine | SQLite (Python standard library), in memory | No server, deterministic, about 4 ms per rule |
| Threat data | MITRE ATT&CK STIX 2.1 bundle and TAXII 2.1 server [9]; taxii2-client 2.3.0, stix2 3.0.2 | Official, free source of techniques and threat groups |
| Data format | PyYAML 6.0.3, CSV, JSON, Markdown | Plain files that can be read, compared and kept in git |
| Testing | pytest 9.2.0 | 258 tests that run without a GPU or Ollama |
| Version control | git (27 commits, GitHub repository Abdul-Rafy2005/ATIDEP) | History and recovery |
| Hardware | Dell Precision 3680: Intel Core i7-14700, 32 GB RAM, NVIDIA RTX 4000 Ada Generation 20 GB VRAM, Windows 11 Pro | The lab workstation. The 14B model (9.0 GB) fits in 20 GB VRAM |

Caption: "Table 3: Differences between the proposal and what was built"

| Proposal (18 September 2026) | Built in FYP-I | Reason |
|---|---|---|
| Spring Boot orchestration API and Kafka event pipeline | Flask REST API, direct function calls | One developer and a prototype; Kafka and Spring Boot add setup cost without helping the research question |
| PostgreSQL and Redis | Files (CSV, JSON, YAML, Markdown) and an in-memory SQLite table | Data volume is small (under 100 MB); files are easy to inspect and reproduce |
| Mistral 7B as the rule model | qwen2.5-coder 14B and 7B | The Mistral models did worse in the baseline test (Section 6.2); the Qwen models were chosen on measured results |
| spaCy NER and a fine-tuned BERT model for extraction | Program name matching (dashboard) and LLM extraction (command-line demo) | NLP is planned for FYP-II; the matching approach was enough for 44 techniques |
| Sigma and YARA generation | Sigma only | YARA is planned for FYP-II |
| D3.js ATT&CK heat map | Interactive React coverage matrix and radar chart | Same purpose; built with the same front-end stack |
| Export to Sigma, YARA, SPL, KQL, EQL | Sigma, SPL, KQL, SQLite | YARA and EQL planned for FYP-II |
| Docker sandbox and LSTM for infostealers | Not started | Planned for FYP-II (Muhammad Owais) |

### 3.4 Feasibility Study

Caption: "Table 7: Feasibility summary"

| Type | Finding and evidence |
|---|---|
| Technical feasibility | Shown by the prototype. The full pipeline runs on one workstation. Both models fit in 20 GB VRAM. A rule takes 4.08 s (7B) or 6.27 s (14B) to generate; the gate takes about 4 ms (re-scoring 868 saved rules took 3.6 s on 2 December 2026). The dashboard pipeline took about 14 s end to end with the 14B model. All of this was built and tested with Python, Flask and React, tools the team already uses. Risk: hand-written logs and 44 techniques are a small base (Section 7.3). |
| Operational feasibility | The intended users are detection engineers and SOC managers (SRS Section 2.8). The prototype has a command-line demo and a six-view dashboard that shows a reason with every verdict, so a user can see why a rule failed. It has not been tried by real analysts. A user trial is planned for FYP-II (Table 23). |
| Economic feasibility | No licence cost. Everything runs on local, open-source components and a workstation the team already has. No cloud API, paid data or hosting. Model licences should be confirmed on each model card before the report says more (qwen2.5-coder is described as Apache 2.0 licensed). [TO VERIFY] SigmaHQ rules are used with their original authors kept (SigmaHQ Detection Rule License). [TO VERIFY] |


---

## Chapter 4. Requirements

(Opening, draft.) This chapter summarises the requirements. The full list is in the SRS submitted with this report. Requirements are single, testable "shall" statements [10]. The SRS has 41 functional requirements (19 Must, 15 Should, 7 Could), 25 non-functional requirements (16 Must, 8 Should, 1 Could), 11 use cases and a traceability matrix. Use only the IDs below.

### 4.1 Functional Requirements (Summary)

Caption: "Table 8: Functional requirements (summary)". 17 of 41, one or more per feature group. Text is as in the SRS.

| ID | Requirement | Priority |
|---|---|---|
| FR-001 | Extract the ATT&CK technique ID, process image and attack command line from free-text threat report input, for the 44 supported process creation techniques. If the text names no supported program, report that no technique was found and do not draft a rule. | Must |
| FR-002 | Fetch attack-pattern, intrusion-set and relationship objects from the MITRE ATT&CK TAXII 2.1 server. | Should |
| FR-004 | If the TAXII server cannot be reached during ingestion, return the 44 supported techniques with source "local_fallback" instead of failing. | Should |
| FR-009 | Generate Sigma rules with a locally hosted LLM through the Ollama HTTP API, with no cloud API. | Must |
| FR-011 | The rule prompt gives the technique ID, a plain description, the process image and one observed event, and comes from a frozen prompt file in llm/prompts/. | Must |
| FR-013 | Convert each Sigma rule to SQL with the pySigma SQLite backend and give verdict SYNTAX_ERROR if conversion fails. | Must |
| FR-014 | Test each rule on three synthetic events per technique: shown, hidden variant, benign. | Must |
| FR-015 | Give the first matching verdict in this order: SYNTAX_ERROR, MISSED_SHOWN, NOISY, TOO_NARROW, PASS. | Must |
| FR-016 | Mark a rule ready only when its verdict is PASS. | Must |
| FR-018 | Define field schemas for four Sysmon log types: process creation (10 fields), registry (5), file creation (3), network connection (7). | Should |
| FR-022 | Convert a Sigma rule to Splunk SPL. | Should |
| FR-025 | Build a coverage report (CSV, HTML, Markdown) for the 44 process creation techniques from saved run results. | Must |
| FR-028 | Rank ATT&CK techniques by the number of threat groups that use them, from TAXII data. | Could |
| FR-031 | Serve a web dashboard at http://127.0.0.1:5000/app/ from a Flask REST backend. | Must |
| FR-035 | Gate Validator view: paste a rule, pick a set (Sets 1 to 3, registry, file creation, network connection) and technique, run the gate, see the four checks and the verdict with its reason; checks show "not run" before a run. | Must |
| FR-038 | Run batch experiments across models, prompts, sets, repeats, temperatures and seeds from one command. | Must |
| FR-041 | Refuse a Set 3 run unless --final and --reason are given, FROZEN.md exists and the hash check passes; log each Set 3 run to results/set3_use_log.csv. | Must |

### 4.2 Non-Functional Requirements (Summary)

Caption: "Table 9: Non-functional requirements (summary)". Status is from the SRS traceability matrix on 2 December 2026.

| ID | Requirement (measurable) | Category | Status |
|---|---|---|---|
| NFR-001 | Rule generation at most 10 s per rule on the reference PC. | Performance | Measured: 4.08 s (7B), 6.27 s (14B) |
| NFR-002 | One gate evaluation within 1 s. | Performance | Measured: about 4 ms |
| NFR-004 | A rule that does not pass every check is never marked ready. | Safety | Tested |
| NFR-007 | Prompt, test set, generator and scoring files match SHA-256 hashes in FROZEN.md. | Security (integrity) | Tested; 12 hashes match |
| NFR-009 | Set 3 is protected from accidental runs. | Security (integrity) | Tested |
| NFR-010 | Report text and rules do not leave the machine during generation. | Security (privacy) | Inspection: model calls go to localhost |
| NFR-012 | Same rule, technique and set always gives the same verdict. | Reliability | Tested |
| NFR-013 | Same model, prompt, seed and temperature give the same rule. | Reliability | Measured: two runs identical |
| NFR-014 | If TAXII is unreachable, work continues with local data. | Reliability | Tested |
| NFR-016 | Every verdict has a text label and a one-line reason. | Usability | Tested (API); view by demo |
| NFR-020 | Automated tests run without a GPU or Ollama. | Maintainability | 258 tests pass |
| NFR-022 | Runs on Windows 11, Python 3.13, no cloud, paid API or Docker. | Portability | Checked on lab PC |
| NFR-023 | Open-source components, zero licence cost. | Cost | Inspection |
| NFR-024 | A new log type needs only a field schema and a technique file. | Maintainability | Shown by adding registry, file, network |

NFR-003 (dashboard loads within 3 s) was timed on 3 December 2026 in headless Edge. First load after a cold start took 13.4 s for the Overview before a start-up warm-up was added. With the warm-up, five views load in under 0.2 s. The Priority Backlog needs the MITRE server (about 5 minutes for the first live download in the later run). After that, a saved copy of the group data (data/groups_cache.json) lets it load in about 2 s when MITRE is down. Say so.

### 4.3 Use Case Diagram

Insert Figure 2 (block F2). Caption: "Figure 2: Use case diagram of the system". Actors: Detection Engineer, SOC Manager, Researcher; external systems Ollama and MITRE TAXII server. The 11 use cases (full text in SRS Section 4.3): UC-DE-01 Generate Rule from Threat Report; UC-DE-02 Validate Sigma Rule; UC-DE-03 Export Rule; UC-DE-04 Extract IOCs; UC-DE-05 Ingest Threat Group Techniques; UC-SOC-01 View ATT&CK Coverage; UC-SOC-02 Review Priority Backlog; UC-SOC-03 View Experiment Runs; UC-RES-01 Run Batch Experiment; UC-RES-02 Run Final Set 3 Test; UC-RES-03 Verify Frozen Files.

```mermaid
%% F2 - Use case diagram
flowchart LR
  DE([Detection Engineer]) --- U1[UC-DE-01 Generate Rule] & U2[UC-DE-02 Validate Rule] & U3[UC-DE-03 Export Rule] & U4[UC-DE-04 Extract IOCs] & U5[UC-DE-05 Ingest Group Techniques]
  SOC([SOC Manager]) --- S1[UC-SOC-01 View Coverage] & S2[UC-SOC-02 Priority Backlog] & S3[UC-SOC-03 View Runs]
  RES([Researcher]) --- R1[UC-RES-01 Batch Experiment] & R2[UC-RES-02 Final Set 3 Test] & R3[UC-RES-03 Verify Frozen Files]
  U1 -. include .-> U2
  U1 -. include .-> U4
  U3 -. extend .-> U2
  R2 -. include .-> R3
  U1 --- OL([Ollama])
  R1 --- OL
  R2 --- OL
  U5 --- TX([MITRE TAXII Server])
  S2 --- TX
```

---

## Chapter 5. Design

(Opening, draft.) This chapter summarises the design; the detail is in the SDS. There are five layers. Each part runs and is tested alone. If the model or a network source is missing, the system uses local data or a stored rule and says so.

### 5.1 System Architecture

Insert Figure 3 (block F3). Caption: "Figure 3: System architecture". Then Table 10.

```mermaid
%% F3 - Architecture
flowchart TB
  UI[Presentation: React 19 app, six views] -- REST JSON --> API[Application: Flask API, 17 endpoints]
  API --> PS[Pipeline service]
  API --> DL[Data loader]
  API --> EX[Export, IOC, prioritisation]
  API --> TI[TAXII connector]
  PS --> CL[LLM layer: frozen prompts, Ollama client]
  XR[Experiment runner] --> CL
  CL --> OL[(Ollama localhost:11434)]
  TI --> TX[(MITRE TAXII server)]
  PS --> SC[Validation: scoring, pySigma, in-memory SQLite]
  XR --> SC
  SC --> GEN[Data: synthetic events, 68 techniques]
  DL --> RS[Data: run folders, coverage report, ATT&CK lookup]
  XR --> RS
```

Caption: "Table 10: Software layers"

| Layer | Folders | What it does |
|---|---|---|
| Presentation | dashboard/frontend/src | Six views, dark and light theme, calls the REST API |
| Application | dashboard/, export/, data/ | REST endpoints, pipeline, run and coverage data, TAXII ingestion, export, IOC extraction, prioritisation |
| LLM | llm/, demo/ | Frozen prompts, Ollama client, YAML extraction, repair retry, batch experiments |
| Validation | validator/, llm/scoring.py | Convert Sigma to SQL, run on events, give the verdict |
| Data | generator/, data/, results/, coverage/ | Synthetic events, ATT&CK lookup (706), saved runs, coverage report |

Design choices (SDS Section 7): local first; SQLite as the test engine (no server, deterministic, about 4 ms per rule); frozen files with SHA-256 hashes; three test sets so tuning never touches the final test; files instead of a database (about 100 MB); React front end with a Flask API (the older Flask template pages are still served at /).

### 5.2 Database Design

**Not applicable as a relational ER design:** FYP-I keeps no data in a relational database. Data is stored as files, and the gate uses one in-memory SQLite table per test. Write that in one line, then show Figure 4 (block F4) and Table 11. Caption: "Figure 4: Data model (files and in-memory test table)".

```mermaid
%% F4 - Data model
erDiagram
  TECHNIQUE ||--|| EVENT_SET : "has shown, variant, benign"
  TECHNIQUE }o--|| ATTACK_ENTRY : "described by"
  EXPERIMENT_RUN ||--|{ RULE_RESULT : contains
  TECHNIQUE ||--o{ RULE_RESULT : "tested as"
  TECHNIQUE ||--o| COVERAGE_ROW : "summarised in"
  THREAT_GROUP }o--o{ ATTACK_ENTRY : uses
  EXPERIMENT_RUN }o--|| FROZEN_RECORD : follows
  SET3_USE_LOG }o--|| EXPERIMENT_RUN : audits
```

Caption: "Table 11: Data entities" (details in SRS Section 6)

| Entity | Stored in | Key attributes |
|---|---|---|
| Technique definition (68) | generator/*.py | ID, program, shown line, variant, benign, set, log type, reference rule |
| Synthetic event | built in memory | Process: Image, CommandLine, ParentImage, ParentCommandLine, OriginalFileName, User, IntegrityLevel, Description, Product, Company. Registry: EventType, TargetObject, Details, Image, User. File: TargetFilename, Image, User. Network: Image, DestinationIp, DestinationPort, DestinationHostname, Initiated, Protocol, User |
| Sigma rule | YAML in run folders; data/sigmahq_rules* | title, logsource, detection, level, tags |
| Gate result | results.csv row | syntax_ok, fires_shown, fires_variant, fires_benign, single_pass, strict_pass, verdict |
| Experiment run | results/runs/ (18 valid, 2 more marked INVALID_PARTIAL) | date, models, prompt, set, temperature, repeats, seed |
| Coverage row | coverage/coverage.csv (44 rows) | technique, ATT&CK name, tactics, one column per configuration |
| ATT&CK lookup | data/attack_lookup.json (706) | ID, name, tactics, URL |
| Threat group mapping | TAXII, kept in memory one hour | group, technique IDs |
| Frozen record | FROZEN.md | file, SHA-256, model, quantisation, prompt, settings |
| Set 3 use log | results/set3_use_log.csv | date, models, prompt, reason |

Retention and privacy: run folders are kept and never overwritten; no personal data; no malware.

### 5.3 Key Design Diagrams

Caption and explain each in two or three lines.

**Figure 5: Sequence from threat report text to gate verdict** (block F5). The pipeline finds a supported program in the text; if none, it stops with "no technique found". Otherwise the frozen model (qwen2.5-coder:14b, prompt v3b, read from FROZEN.md) drafts a rule. If Ollama or the model is missing, the stored SigmaHQ rule is used and labelled. The gate scores the rule. If the gate itself fails the verdict is ERROR, never PASS.

```mermaid
%% F5 - Sequence
sequenceDiagram
  actor U as Detection Engineer
  participant UI as Dashboard
  participant API as Flask API
  participant PS as Pipeline service
  participant OL as Ollama
  participant G as Gate
  U->>UI: paste report, Execute Pipeline
  UI->>API: POST /api/pipeline/run
  API->>PS: run_pipeline(text)
  PS->>PS: find program and command line
  alt none found
    PS-->>API: no_technique, no rule
  else found
    PS->>OL: frozen prompt, technique, observed line
    alt model available
      OL-->>PS: Sigma YAML
    else missing
      PS->>PS: stored SigmaHQ rule, labelled
    end
    PS->>G: score_rule
    G-->>PS: verdict and four checks
    PS->>PS: extract IOCs
    PS-->>API: result
  end
  API-->>UI: JSON
  UI-->>U: rule, verdict, reason
```

**Figure 6: Validation gate decision flow** (block F6). First match wins, so a rule that fires on the benign line is NOISY even if it also misses the variant.

```mermaid
%% F6 - Gate decision flow
flowchart TD
  S[Rule, technique, set] --> C{pySigma converts to SQL?}
  C -- no --> V1[SYNTAX_ERROR]
  C -- yes --> F1{Fires on shown event?}
  F1 -- no --> V2[MISSED_SHOWN]
  F1 -- yes --> F2{Fires on benign event?}
  F2 -- yes --> V3[NOISY]
  F2 -- no --> F3{Fires on hidden variant?}
  F3 -- no --> V4[TOO_NARROW]
  F3 -- yes --> V5[PASS]
```

**Figure 7: Experiment run and Set 3 guard** (block F7). Set 3 cannot run without --final, --reason, FROZEN.md and a passing hash check. Every Set 3 run is logged.

```mermaid
%% F7 - Experiment run
flowchart TD
  A[run_experiment.py] --> B{Set 3?}
  B -- yes --> G{flags, FROZEN.md, hash check ok?}
  G -- no --> X[Refuse, no folder, no log]
  G -- yes --> N[Create run folder]
  B -- no --> N
  N --> L[Each model, technique, repeat]
  L --> P[Frozen prompt] --> O[Call Ollama] --> Y[Extract YAML] --> S{Syntax ok?}
  S -- no --> R[One repair retry] --> Z[Score with gate]
  S -- yes --> Z
  Z --> W[Save rule and row] --> L
  L --> Q[Write results.csv and summary]
  Q --> U{Set 3?}
  U -- yes --> LG[Append to set3_use_log.csv]
```

### 5.4 User Interface Design

FYP-I built the real interface, so use screenshots (Figures 8 to 10, the rest in Appendix H) and say they are screenshots of the prototype. Captions: "Figure 8: Dashboard Overview view", "Figure 9: Dashboard Gate Validator view", "Figure 10: Dashboard Pipeline Studio view". Statements that are true: dark theme by default with a light toggle; fixed left navigation with six views; each verdict is a text label and a colour; each non-PASS verdict shows a reason; when the API is down some views show a labelled saved snapshot, and the Gate Validator and Pipeline views show the real error. Do not claim phone-width layout (not checked).

Caption: "Table 12: Dashboard views"

| View | Purpose and content | API calls |
|---|---|---|
| Overview | Four metric cards (44 techniques, 29 strict verified, 65.9% coverage, 868 rules), tactic radar chart, Set 3 results bars, recent runs, top five tactics | /api/overview, /api/runs, /api/tactics |
| Coverage Matrix | Techniques by tactic with verdict badges; filters; inspector with shown, hidden and benign events and the saved rule; "Test in Gate" | /api/techniques, /api/technique/{id} |
| Evaluation Runs | Sortable table of 18 runs; filters; run inspector; Set 3 benchmark; v1 versus frozen prompt | /api/runs |
| Gate Validator | Rule editor; six sets; four checks, verdict and reason; four sample rules; export to SPL, KQL, SQLite, Sigma | /api/gate, /api/sets, /api/export |
| Pipeline Studio | Three sample reports; four-stage progress; technique and command; IOC panel; rule with source label; verdict; STIX/TAXII panel | /api/pipeline/run, /api/taxii/status, /groups, /ingest, /refresh |
| Priority Backlog | 706 techniques ranked, uncovered pipeline techniques first, then by group count; filters; notice if MITRE is unreachable | /api/priority-backlog |

Command-line demo: `python demo/demo.py --file demo/samples/sample1.txt` (technique, rule, gate, save) and `python demo/gate_demo.py` (gate on four real model rules). The 5-minute plan is `docs/DEMO_SCRIPT.md`.


---

## Chapter 6. Preliminary Implementation and Test Plan

(Opening, draft.) FYP-I delivered a working prototype and a locked, run-once evaluation. This chapter reports what was built, what the experiments showed, and how testing will continue in FYP-II.

### 6.1 Work Completed in FYP-I

Caption: "Table 13: Work completed in FYP-I". Code size on 2 December 2026: about 9,100 lines of Python (without tests), 3,300 lines of tests, 2,900 lines of TypeScript.

| Part | What exists | Evidence |
|---|---|---|
| Synthetic test data | 68 technique definitions: 44 process creation (Sets 1, 2, 3), 8 registry, 8 file creation, 8 network connection; each with shown, variant and benign events | generator/; 44 real SigmaHQ reference rules check the events (4 validator scripts pass) |
| Validation gate | pySigma to SQLite, three events, five verdicts, four log types | validator/runner.py, llm/scoring.py; TC-11, TC-12, TC-13, TC-21 |
| Rule generation | Frozen prompts v1 to v3b plus registry, file, network prompts; Ollama client; one repair retry | llm/; 5 prompt files hashed in FROZEN.md |
| Experiments | Batch runner; 18 valid runs, 868 rules scored; Set 3 guard and audit log | results/runs/, FINAL_set3_report.md |
| Coverage report | 44 techniques, 29 covered, CSV, HTML, Markdown | coverage/; TC-04 |
| Pipeline and demo | Text to technique, rule, verdict, IOCs; command-line demo and gate demo | dashboard/pipeline_service.py, demo/; TC-05, TC-06, TC-07 |
| STIX/TAXII | Techniques, groups and relationships from the MITRE server, with local fallback | data/taxii_*.py; TC-17, TC-18 |
| Export, IOC, priority | SPL, KQL, SQLite export; IPv4, domain, URL, hash extraction; threat-group ranking | export/; TC-09, TC-10, TC-19 |
| Dashboard | Flask API (17 endpoints) and React app with six views | dashboard/; TC-05 |
| Tests | 258 pytest tests in 26 files, plus 4 validator scripts and the frozen hash check | tests/, tools/check_frozen.py |

Final checks on 2 December 2026: every frontend call was checked against the API (15 calls, 31 checks, all passed); frontend type-check, lint and build clean; a live run through qwen2.5-coder:14b took about 14 s and gave PASS. A gap-fixing pass that day corrected: a dashboard pipeline that did not call the model, made-up fallback screens, three different coverage counts, and API errors that returned HTML. Buttons were not clicked in a real browser. Say so.

### 6.2 Proof of Concept / Preliminary Results

All results use Windows process creation events, hand-written logs, temperature 0.2, 3 repeats, seed 100 unless noted. "Strict pass" is the full gate. First try only.

Caption: "Table 14: Set 3 final test results" (20 new techniques, 60 rules each, run once on 11 November 2026). Figure 11 is a bar chart of the strict pass column.

| Configuration | Role | Strict pass (/60) | % | Techniques passed (>=2 of 3) | Syntax errors | Too narrow | Seconds per rule |
|---|---|---|---|---|---|---|---|
| 14B, prompt v3b | Primary | 57 | 95.0 | 19/20 | 0 | 3 | 6.27 |
| 7B, prompt v3a | Comparison | 58 | 96.7 | 20/20 | 1 | 1 | 4.08 |
| 14B, prompt v1 | Baseline | 47 | 78.3 | 16/20 | 0 | 7 | 5.12 |
| 7B, prompt v1 | Baseline | 35 | 58.3 | 11/20 | 1 | 21 | 3.69 |
| 14B, prompt v3a | Exploratory | 55 | 91.7 | 18/20 | 0 | 3 | 5.72 |
| 7B, prompt v3b | Exploratory | 54 | 90.0 | 18/20 | 0 | 5 | 4.37 |

What it shows: both models write correct rules most of the time with the final prompts. The 14B and 7B results (57 and 58) cannot be told apart, and 7B is faster. Excluding T1529 (the known test flaw, labelled as an after-the-fact check), 14B v3b scores 57 of 57.

Caption: "Table 15: Frozen prompt compared with prompt v1"

| Model | Prompt v1 | Frozen prompt | Gain | Techniques improved / same / worse |
|---|---|---|---|---|
| 14B | 47/60 (78.3%) | 57/60 (95.0%) | +10 rules | 4 / 16 / 0 |
| 7B | 35/60 (58.3%) | 58/60 (96.7%) | +23 rules | 9 / 11 / 0 |

Exploratory sign tests: p about 0.125 (14B) and about 0.004 (7B). Label them exploratory.

Caption: "Table 16: One-log test compared with the strict test" (Set 3). Figure 12 charts the last column.

| Configuration | One-log pass (/60) | Strict pass (/60) | Approved by one-log test but failed strict | Share |
|---|---|---|---|---|
| 7B, v1 | 56 | 35 | 21 | 37.5% |
| 14B, v1 | 54 | 47 | 7 | 13.0% |
| 7B, v3a | 59 | 58 | 1 | 1.7% |
| 14B, v3b | 60 | 57 | 3 | 5.0% |

This is the evidence for RQ2: under the baseline prompt, more than one in three rules a one-log test would approve for the 7B model missed a hidden variant. Failure types on Set 3: for the baseline 7B, 15 of 21 too-narrow rules depended on an adjacent flag and 6 on a specific value; the primary runs had 3 and 1 too-narrow rules.

Caption: "Table 17: Set 2 baseline" (prompt v1, temperature 0, 1 repeat, 12 techniques)

| Model | One-log pass | Strict pass | Too narrow |
|---|---|---|---|
| qwen2.5-coder:7b | 10 | 2 | 8 |
| qwen2.5-coder:14b | 9 | 2 | 7 |
| mistral-rules | 6 | 0 | 6 |

Set 2 showed that prompt v1 rules copy the shown line. It led to the prompt work. Set 2 was never re-run.

Caption: "Table 18: Prompt tuning on Set 1" (development set, 36 rules each; practice scores, not accuracy claims)

| Prompt | 7B strict (/36) | 14B strict (/36) |
|---|---|---|
| v1 | 7 | 3 |
| v2 | 9 | 8 (10 syntax errors) |
| v2_1 | 11 | 8 |
| v3a | 16 | 19 |
| v3b | 15 | 21 |

Findings: rules padded with spaces fell from 50% (7B) and 56% (14B) under v1 to 0% under v3; v3b reduced too-narrow rules (9 of 36 for 14B) but added noisy rules (6 for 14B, 8 for 7B), a trade-off between narrow and noisy. Repeats give almost all-or-nothing results per technique, so the effective sample is the number of techniques.

Caption: "Table 19: Why rules were too narrow on Set 3" (from results/FINAL_set3_report.md Section 5; no rule failed because of a program alias)

| Configuration | Too narrow | Depended on a specific value | Depended on an adjacent flag | Other |
|---|---|---|---|---|
| 14B, v3b | 3 | 0 | 3 | 0 |
| 7B, v3a | 1 | 1 | 0 | 0 |
| 14B, v1 | 7 | 3 | 0 | 4 |
| 7B, v1 | 21 | 6 | 15 | 0 |
| 14B, v3a | 3 | 0 | 3 | 0 |
| 7B, v3b | 5 | 3 | 2 | 0 |

Caption: "Table 20: Registry, file and network baselines" (first-prompt baselines, temperature 0, 1 repeat, 8 rules per model, 26 November 2026). These show that the gate works on new log types; they are not tuned results.

| Log type | Prompt | 14B strict | 7B strict | Syntax errors |
|---|---|---|---|---|
| Registry | registry_v1 | 4/8 | 3/8 | 0 |
| Registry | registry_v2 | 4/8 | 4/8 | 0 |
| File creation | file_v1 | 0/8 | 0/8 | 2 (7B) |
| Network connection | network_v1 | 1/8 | 1/8 | 0 |

Caption: "Table 21: ATT&CK coverage" (covered = one configuration passed every repeat; optimistic because up to 10 configurations were tried)

| Measure | Value |
|---|---|
| Techniques covered, all sets | 29 of 44 (65.9%) |
| Set 1 / Set 2 / Set 3 | 8 of 12 / 2 of 12 (prompt v1 only) / 19 of 20 |
| Frozen 14B v3b, Set 3 / Set 1 | 19 of 20 (95.0%) / 7 of 12 (58.3%) |
| Frozen 7B v3a, Set 3 / Set 1 | 18 of 20 (90.0%) / 5 of 12 (41.7%) |

The 15 uncovered techniques: 4 in Set 1 (two need alias knowledge: net1.exe, procdump64.exe), 10 in Set 2 (run once with the v1 prompt), 1 in Set 3 (T1529, test flaw).

**What the results do not show:** that the rules detect real malware or work in a production SIEM; anything about network, memory or multi-stage attacks; fair comparison across sets (Set 3 is easier); noise on real traffic (one benign line per technique); resistance to obfuscation or renamed programs; and models may have seen SigmaHQ rules in training.

### 6.3 Test Plan

**Testing done in FYP-I.** Caption: "Table 22: Automated tests that exist now" (258 tests, no GPU needed). Full list in SRS Appendix A.

| Area | Tests | What they check |
|---|---|---|
| Gate and scoring | 25 | copied, broken, never-firing and always-firing rules get TOO_NARROW, SYNTAX_ERROR, MISSED_SHOWN, NOISY for Sets 1 to 3; a copied line fails the strict gate; failure analysis |
| Log types | 44 | field schemas, field inference, registry, file and network scoring |
| Prompts and runner | 13 | prompt structure, run options reach the model request |
| Integrity | 6 | frozen hash check detects a change; Set 3 guard refuses without flags |
| Coverage and ATT&CK lookup | 28 | coverage rows and numbers, official names and tactics |
| TAXII | 11 | server down, too few techniques, group ingestion, fallback |
| Export, IOC, priority | 66 | SPL, KQL, SQLite; defanged IOCs; backlog order, fields, filters |
| Dashboard API | 19 | every endpoint, gate, pipeline, export |
| Command-line demo | 14 | extraction, refusal of unsupported input, gate demo on four rules |
| Run folder (FR-039, FR-040) | 3 | each run saved in its own folder with rules, CSV, summary and settings |
| Saved MITRE group data (3 December) | 3 | saved copy used when MITRE is down |
| Gap fixes (2 December) | 26 | all 44 attack lines found, no-technique result, model fallback, bad input gets JSON 400 or 422, TAXII cache, one coverage number, demo verdict order |
| Total | 258 | |

**Plan for FYP-II.** Caption: "Table 23: Tests planned for FYP-II" (proposed; supervisor to approve; IDs TC-101 onward avoid clashing with TC-01 to TC-24 in the SRS)

| Test ID | Feature / requirement | Test approach | Planned phase |
|---|---|---|---|
| TC-101 | FR-006 to FR-008, FR-001 (extraction) | Run extraction on real public threat reports with a hand-labelled answer key; measure technique and IOC hit rate | FYP-II, first half |
| TC-102 | FR-014, FR-015 (more benign events) | Add several benign events per technique from realistic admin activity; re-run the final configurations | FYP-II |
| TC-103 | FR-014 (evasion) | Add encoded, renamed and obfuscated variants; measure strict pass | FYP-II |
| TC-104 | FR-009, FR-011 (new log types) | Tune and re-test registry, file and network prompts on locked sets | FYP-II |
| TC-105 | FR-013 (real logs) | Replay Sigma rules on logs from a lab host that ran real attack tools (with the sandbox team member) | FYP-II, second half |
| TC-106 | NFR-003, NFR-016, NFR-018 | User trial with analysts, task completion and a usability questionnaire | FYP-II |
| TC-107 | UC-DE-01 (end to end) | Click-through test of each dashboard button in a real browser; add automated browser tests | FYP-II, early |
| TC-108 | FR-039 (run folders) | Automated test that a batch run writes its folder and files | FYP-II, early |
| TC-109 | RQ1, RQ2 (new final test) | Build a new locked Set 4 with fresh techniques, pre-register, run once | FYP-II, end |

Success is measured by the same strict pass count, plus detection of real attack logs and the user trial results.

---

## Chapter 7. Project Plan

### 7.1 Work Breakdown and Timeline

Work packages: WP1 literature and gap analysis; WP2 test data and gate; WP3 rule generation and prompt work; WP4 final evaluation; WP5 coverage report; WP6 dashboard and demo; WP7 TAXII, export, IOC, prioritisation and extra log types; WP8 documents (SRS, SDS, report).

Caption: "Table 24: FYP-I timeline" (dates from the task log, run folders and commits)

| Date (2026) | Work |
|---|---|
| 18 Sep | Project proposal submitted |
| 26 Sep | First commit |
| 15 to 21 Oct | Set 1 and Set 2 data and rules; prompt v1 baseline runs; first analysis (strict gate idea, Set 2 shows copying) |
| 4 to 6 Nov | Variance runs; prompts v2 and v2_1; Set 3 built; configuration frozen; coverage report v1; end-to-end demo |
| 10 Nov | Set 3 fairness review and fix; strict-gate scoring bug found and fixed; Set 1 failure analysis |
| 11 Nov | Prompt round 3 (v3a, v3b); pre-registration at 14:45; Set 3 final test (5 runs, 14:49 to 15:18); testing report |
| 12 to 13 Nov | Coverage report fixes; gate demo |
| 16 to 24 Nov | Dashboard (Flask, then React); design system; ATT&CK lookup; TAXII connector and ingestion |
| 25 Nov | Rule export; threat-group prioritisation; IOC extraction |
| 26 Nov | Registry, file and network log types |
| 1 to 2 Dec | SRS and SDS; gap-fixing pass; cleanup; this report |

Insert Figure 13 (block F13) for FYP-I. For FYP-II give months (Table 27); exact dates [TO FILL].

```mermaid
%% F13 - Gantt (FYP-I actual)
gantt
  title FYP-I timeline
  dateFormat YYYY-MM-DD
  section Research
  Proposal and gap analysis :2026-09-01, 2026-09-18
  section Gate and models
  Test data and gate :2026-09-26, 2026-10-21
  Prompt rounds and variance :2026-10-21, 2026-11-11
  Set 3 build and final test :2026-11-06, 2026-11-11
  section System
  Coverage report and demo :2026-11-06, 2026-11-13
  Dashboard :2026-11-16, 2026-11-24
  TAXII, export, IOC, priority, log types :2026-11-24, 2026-11-26
  section Documents
  Testing report :2026-11-11, 2026-11-13
  SRS, SDS, final report :2026-11-25, 2026-12-02
```

### 7.2 Team Roles and Responsibilities

Caption: "Table 25: Team roles". Roles are from the proposal. All 27 commits are from one account (Abdul Rafy), so the repository cannot show what Abdul Ahad and Muhammad Owais did in FYP-I. [TO FILL: each member's actual FYP-I contribution, agreed by the team and supervisor.]

| Member | Role (proposal) | Responsibilities (proposal) | FYP-I contribution |
|---|---|---|---|
| Abdul Rafy (23P-0560) | Backend and AI | Gate, LLM pipeline, experiments, dashboard, TAXII, export, tests, documents | Built the code in this repository (all commits) |
| Abdul Ahad (23P-0625, group leader) | Governance and metrics | Prioritisation rubric, coverage metrics, governance mapping, thesis support | [TO FILL] |
| Muhammad Owais (23K-5544) | Malware and red-team analysis | Threat technique ground truth, infostealer sandbox and LSTM data, rule review, red-team validation | [TO FILL] |

### 7.3 Risk Management

Caption: "Table 26: Risks". Risks come from what happened in FYP-I. Likelihood and impact are proposed ratings for the team to confirm.

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Hand-written logs do not match real attacks, so scores overstate quality | High | High | Replay on real attack logs (TC-105); several benign events (TC-102); say so in every result |
| Tuning on a test set gives false results | Medium | High | Locked sets, pre-registration, hash check, Set 3 guard (used in FYP-I) |
| A scoring bug gives wrong numbers (happened on 6 Nov) | Medium | High | One scoring module; tests that a copied line is TOO_NARROW; re-score saved runs |
| MITRE TAXII server unreachable or rate-limited (HTTP 429 seen) | High | Low | Local fallback; one-hour cache |
| Model or runtime changes (Ollama 0.40.7 then 0.40.18) change output | Medium | Medium | Record versions, seeds and file hashes; re-run frozen checks |
| GPU memory too small for a bigger model | Low | Medium | 7B model is nearly as good; 14B fits in 20 GB |
| One person wrote most of the code; absence stops work | Medium | High | Documents, tests and task log; spread FYP-II tasks across members |
| Time: FYP-II scope (NLP, YARA, sandbox, LSTM) is large | High | High | Prioritise with the supervisor; keep the gate and evaluation as the core |
| AI assistants used in development raise a disclosure issue | Medium | Medium | Check FAST rule; disclose as required |

### 7.4 Plan for FYP-II

Caption: "Table 27: FYP-II plan" (from the proposal's modules and the FYP-I limitations; proposed, supervisor to approve; months follow the proposal)

| Deliverable | Owner (proposal) | Months |
|---|---|---|
| Real-report extraction: spaCy NER and a BERT model, PDF and HTML parsing; labelled answer key (TC-101) | Rafy, Owais (ground truth) | 5 to 8 |
| More benign events, evasion variants, tuned prompts for registry, file, network (TC-102 to TC-104) | Rafy | 5 to 8 |
| YARA generation and Elastic EQL export | Rafy | 7 to 9 |
| Behavioural profiling: sandbox, API call data, LSTM, held-out test (RQ3) | Owais | 7 to 10 |
| Prioritisation scoring with effort and active campaigns (RQ4); governance mapping; coverage metrics over time | Ahad | 5 to 10 |
| Dashboard: rule library, version history, login, database | Rafy | 9 to 12 |
| Replay on real attack logs; user trial; click-through tests (TC-105 to TC-107) | All | 9 to 12 |
| New locked final test (TC-109) and results for RQ1 to RQ4 | All | 11 to 12 |
| Final thesis and defence | All | 11 to 12 |

Milestones: [TO FILL: dates for design freeze, mid-term, final test run and defence].

---

## Chapter 8. Conclusion and Future Work

### 8.1 Conclusion

(Draft.) FYP-I met its three deliverables: a working prototype, an ATT&CK coverage report, and a tested measure of how well local models write Sigma rules. The prototype reads threat report text, finds the technique, has a local model draft a rule, tests the rule on shown, variant and benign events, and shows the result in a dashboard, with a coverage report of 44 techniques (29 covered). On the locked final test, qwen2.5-coder:14b with the final prompt passed 57 of 60 and the 7B model passed 58 of 60, against 47 and 35 with the baseline prompt. This answers RQ1 for process creation events: with a good prompt, local models write correct rules most of the time. A one-log test would have approved 21 broken rules from the 7B baseline that the strict gate caught, which answers RQ2. The limits are clear: hand-written logs, one event type measured in depth, one benign line per technique, and no real malware. FYP-I covers objectives O2 to O6 and part of O1 and O8; O7 and the rest of O1 and O8 move to FYP-II.

### 8.2 Future Work

FYP-II: extraction from real reports with NLP; more benign events and evasion variants; tuned prompts for registry, file and network events; YARA and Elastic EQL; behavioural malware profiling; replay on real attack logs; a user trial; a rule library with versions and login; and a new locked final test. Beyond the project: generating test logs from ATT&CK procedure examples, and connecting to a real SIEM.

---

## References

IEEE style, in order of first citation. [TO FILL: accessed dates for the web items.] Entries [3] and [4] come from the proposal. [5] to [8] come from the proposal with the authors and arXiv numbers as written there. Check each against the source before submission.

[1] The MITRE Corporation, "MITRE ATT&CK." Accessed: [TO FILL]. [Online]. Available: https://attack.mitre.org/

[2] SigmaHQ, "Sigma: generic signature format for SIEM systems and rule repository." Accessed: [TO FILL]. [Online]. Available: https://github.com/SigmaHQ/sigma

[3] CardinalOps, "State of SIEM Detection Risk," 5th Annual Report, Jun. 2025. [Online]. Available: https://cardinalops.com/wp-content/uploads/2025/06/25-CardinalOps-2025-State-of-SIEM-Report.pdf

[4] Anvilogic and SANS Institute, "2025 State of Detection Engineering Report," Feb. 2025. [Online]. Available: https://www.anvilogic.com/report/state-of-detection-engineering

[5] M. Xu, H. Wang, J. Liu, X. Li, Z. Yu, W. Han, H. W. Lim, J. S. Dong, and J. Zhang, "ThreatPilot: Attack-Driven Threat Intelligence Extraction," arXiv:2412.10872, Dec. 2024.

[6] Y. Schwartz, L. Ben-Shimol, D. Mimran, Y. Elovici, and A. Shabtai, "LLMCloudHunter: Harnessing LLMs for Automated Extraction of Detection Rules from Cloud-Based CTI," arXiv:2407.05194, 2024.

[7] "CTI-REALM: Benchmark to Evaluate Agent Performance on Security Detection Rule Generation Capabilities," arXiv:2603.13517, Mar. 2026.

[8] A. Shukla, P. A. Gandhi, Y. Elovici, and A. Shabtai, "RuleGenie: SIEM Detection Rule Set Optimization," arXiv:2505.06701, May 2025.

[9] The MITRE Corporation, "ATT&CK TAXII 2.1 server." Accessed: [TO FILL]. [Online]. Available: https://attack-taxii.mitre.org/api/v21/

[10] IEEE Std 830-1998, IEEE Recommended Practice for Software Requirements Specifications.

Not cited here, available if wanted (proposal, about infostealers, FYP-II topic): IBM X-Force Threat Intelligence Index 2025; Recorded Future 2025 Identity Threat Landscape Report; Vectra AI infostealer page. Sources for Ollama, qwen2.5-coder and pySigma are not recorded in the repo; add them from the official pages if the report cites them. [TO FILL]

---

## Appendices

Label them Appendix A, B, and so on.

| Appendix | Content | Source file |
|---|---|---|
| A | The 20 Set 3 techniques: ID, program, what a report would say, shown line, variant, variant type, benign line | SET3_REVIEW.md, generator/techniques_set3.py |
| B | Frozen prompts v3a and v3b (full text) and SHA-256 hashes of all frozen files | llm/prompts/, FROZEN.md |
| C | The 17 REST endpoints (method, purpose) | SRS Section 3.4 |
| D | Test case catalogue TC-01 to TC-24 (file, count, what it checks) | SRS Appendix A |
| E | How to reproduce: tests, frozen check, Set 1 runs, Set 3 final test commands, coverage build | docs/FYP1_LLM_testing_report.md Section 9 |
| F | Per-technique Set 3 strict passes across configurations | results/FINAL_set3_report.md Section 4 |
| G | Set 3 audit log (5 runs on 11 Nov 2026) | results/set3_use_log.csv |
| H | Extra dashboard screenshots: Coverage Matrix, Evaluation Runs, Priority Backlog | prototype |
| I | Open issues | SRS Appendix B |

Quick reproduce: `python -m pytest tests/ -q`, `python tools/check_frozen.py`, `python dashboard/app.py` (open http://127.0.0.1:5000/app/).

---

## Section Z. Checks, gaps and conflicts (do not put in the report)

**Items the team must fill:** cover month and year; submission date; project code (if needed); acknowledgements details; literature search method and the committee's minimum paper count; supervisor meeting log; actual FYP-I contribution of Ahad and Owais; AI-assistance disclosure; FYP-II dates; accessed dates; logo and screenshots; confirmation of Table 26 ratings.

**Claims to verify against sources:** the 79% and the over-one-week figures and which report gives them; the CardinalOps price claim; model licences (Apache 2.0) and the SigmaHQ licence; DetectionForge, MISP and OpenCTI have no citation in the proposal.

**Conflicts between older documents and this file (this file is right):**
- docs/FYP1_FINAL_RESULTS.md says 99 tests and a dashboard with 5 views. Now 258 tests and 6 views.
- AGENTS.md code map lists scripts that were removed on 2 December (download_rules.py, download_rules_set2.py, llm/rescore_saved.py).
- docs/SRS_README.md said 36 reference rules; the correct number is 44 in use (fixed). data/sigmahq_rules_set3 also holds 2 unused files from replaced techniques (aspnet_compiler, chcp).
- SDS and SRS say the layout works from phone to wide desktop. This was not checked, so the report must not claim it.
- The proposal's scope (YARA, LSTM, Spring Boot, Kafka, PostgreSQL) differs from what was built; Table 3 explains it. The proposal's stated FYP-I scope also included prioritisation and export, which were done early.
- Results are for qwen2.5-coder with Ollama 0.40.7; 0.40.18 is installed now. The frozen hashes and the tests were re-checked on 2 December; the model runs were not repeated.


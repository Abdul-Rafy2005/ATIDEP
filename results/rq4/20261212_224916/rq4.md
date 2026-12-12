# RQ4 prioritisation test, 2026-12-12

Plan: data/rq4/PLAN.md (frozen before the run). ATT&CK 20.1, 227 parent techniques. Group data: 174 MITRE groups saved 2026-12-03; 204 techniques used by at least one group. CVSS: 97 techniques with a mapped KEV CVE. Random: 10000 orders, seed 100.

**Decision (rule fixed in the plan): better than CVSS: yes; better than random: yes.**

## red_canary_2026 (9 techniques)

| Ordering | AUC | In top 20 | Mean rank | p vs random |
|---|---|---|---|---|
| threat_informed | 0.8884 | 5 | 29.3 | 0.0 |
| cvss | 0.7821 | 3 | 52.5 | 0.0015 |
| shipped_backlog | 0.6514 | 3 | 81.0 | 0.0634 |
| random (mean of 10000) | 0.5010 (95%: 0.3104 to 0.6876) | 0.79 | 114.0 | - |

| Technique | Name | Threat-informed rank | CVSS rank | Shipped rank |
|---|---|---|---|---|
| T1078 | Valid Accounts | 8.0 | 11.5 | 20 |
| T1059 | Command and Scripting Interpreter | 1.0 | 11.5 | 1 |
| T1530 | Data from Cloud Storage | 124.5 | 67.0 | 104 |
| T1105 | Ingress Tool Transfer | 6.0 | 11.5 | 214 |
| T1114 | Email Collection | 59.5 | 67.0 | 76 |
| T1047 | Windows Management Instrumentation | 24.5 | 41.0 | 216 |
| T1204 | User Execution | 2.0 | 59.5 | 14 |
| T1564 | Hide Artifacts | 34.5 | 162.5 | 55 |
| T1027 | Obfuscated Files or Information | 4.0 | 41.0 | 29 |

## picus_red_report_2026 (10 techniques)

| Ordering | AUC | In top 20 | Mean rank | p vs random |
|---|---|---|---|---|
| threat_informed | 0.8620 | 4 | 35.5 | 0.0 |
| cvss | 0.7975 | 3 | 49.5 | 0.0006 |
| shipped_backlog | 0.8318 | 4 | 42.0 | 0.0001 |
| random (mean of 10000) | 0.5011 (95%: 0.3171 to 0.6839) | 0.88 | 114.0 | - |

| Technique | Name | Threat-informed rank | CVSS rank | Shipped rank |
|---|---|---|---|---|
| T1055 | Process Injection | 47.5 | 79.0 | 67 |
| T1059 | Command and Scripting Interpreter | 1.0 | 11.5 | 1 |
| T1555 | Credentials from Password Stores | 34.5 | 74.0 | 48 |
| T1497 | Virtualization/Sandbox Evasion | 97.5 | 67.0 | 101 |
| T1071 | Application Layer Protocol | 10.0 | 11.5 | 18 |
| T1036 | Masquerading | 5.0 | 41.0 | 17 |
| T1547 | Boot or Logon Autostart Execution | 12.0 | 79.0 | 2 |
| T1685 | Disable or Modify Tools | 23.0 | 41.0 | 34 |
| T1219 | Remote Access Tools | 57.0 | 79.0 | 78 |
| T1486 | Data Encrypted for Impact | 67.0 | 11.5 | 54 |

## union (18 techniques)

| Ordering | AUC | In top 20 | Mean rank | p vs random |
|---|---|---|---|---|
| threat_informed | 0.8813 | 8 | 34.3 | 0.0 |
| cvss | 0.7915 | 5 | 53.1 | 0.0 |
| shipped_backlog | 0.7403 | 6 | 63.8 | 0.0002 |
| random (mean of 10000) | 0.5004 (95%: 0.3634 to 0.6377) | 1.59 | 114.0 | - |

| Technique | Name | Threat-informed rank | CVSS rank | Shipped rank |
|---|---|---|---|---|
| T1027 | Obfuscated Files or Information | 4.0 | 41.0 | 29 |
| T1036 | Masquerading | 5.0 | 41.0 | 17 |
| T1047 | Windows Management Instrumentation | 24.5 | 41.0 | 216 |
| T1055 | Process Injection | 47.5 | 79.0 | 67 |
| T1059 | Command and Scripting Interpreter | 1.0 | 11.5 | 1 |
| T1071 | Application Layer Protocol | 10.0 | 11.5 | 18 |
| T1078 | Valid Accounts | 8.0 | 11.5 | 20 |
| T1105 | Ingress Tool Transfer | 6.0 | 11.5 | 214 |
| T1114 | Email Collection | 59.5 | 67.0 | 76 |
| T1204 | User Execution | 2.0 | 59.5 | 14 |
| T1219 | Remote Access Tools | 57.0 | 79.0 | 78 |
| T1486 | Data Encrypted for Impact | 67.0 | 11.5 | 54 |
| T1497 | Virtualization/Sandbox Evasion | 97.5 | 67.0 | 101 |
| T1530 | Data from Cloud Storage | 124.5 | 67.0 | 104 |
| T1547 | Boot or Logon Autostart Execution | 12.0 | 79.0 | 2 |
| T1555 | Credentials from Password Stores | 34.5 | 74.0 | 48 |
| T1564 | Hide Artifacts | 34.5 | 162.5 | 55 |
| T1685 | Disable or Modify Tools | 23.0 | 41.0 | 34 |

## IDs dropped (deprecated or unknown in this ATT&CK version)

- Group data: none
- KEV mapping: none
- Ground truth: none

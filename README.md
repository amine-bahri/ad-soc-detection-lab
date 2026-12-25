# Detection Engineering and Attack Chain Evaluation in an Active Directory SOC Environment

A security operations project. I build a realistic SOC environment around an Active Directory domain, then use it to measure how well open-source detection tooling catches real adversary techniques: across two SIEMs, through full attack chains, under evasion, and through incident response.

Each detection is treated as a tested hypothesis, with positive and negative tests, resilience studies against controlled evasion, and documented limitations. The goal is an honest measurement of detection coverage and its gaps.

> EURECOM semester project, Fall 2026. Security in Computer Systems and Communications. Supervisor: Aurélien Francillon.

**Completed so far:** three detection studies, each with its tests, evidence and limits.

- [D01, LSASS credential dumping](./analytics/D01-lsass-access/README.md): four dumping methods tested against four signals. No single signal caught them all, but two rules together did. Compared with the public SigmaHQ rules.
- [D02, PowerShell download cradles](./analytics/D02-powershell/README.md): simple obfuscation beats keyword rules. A rule on the network connection caught every variant I tested.
- [D03, lateral movement](./analytics/D03-lateral-movement/README.md): SigmaHQ rules can recognise wmiexec, psexec and WinRM, but can the logs show where the attack came from? Directly for wmiexec, with one extra audit setting for psexec, and not reliably for WinRM.

**Next:** DCSync, then a full attack chain from the workstation to the domain controller, investigated from a single alert.

---

## Objectives

1. Deploy a realistic SOC lab: Active Directory, endpoint telemetry, two SIEMs for comparison, and a case-management stack for incident response.
2. Engineer detections (Sigma) across multiple MITRE ATT&CK tactics, deployed and validated in both SIEMs.
3. Design and execute multi-step attack scenarios and evaluate per-step detection: what fired, what was missed, where the gaps are.
4. Test detection resilience by modifying attacks to evade working rules, then improving the rules.
5. Take selected scenarios through a full incident response workflow, with IOC enrichment and SOC automation.
6. Produce a detection-coverage analysis (ATT&CK Navigator) and a Wazuh vs. Splunk comparative evaluation.

---

## Lab environment

| Component | Role | Status |
|---|---|---|
| Windows Server (Domain Controller) | Active Directory domain `amine.local` (NetBIOS `AMINE`), DNS | built |
| Windows 10 (`Target-PC`) | Domain-joined workstation (monitored endpoint) | built |
| Sysmon | Endpoint telemetry on Windows hosts | done |
| Splunk (Ubuntu) | SIEM 1, log collection and detection | built |
| Kali Linux | Attack machine | built |
| Atomic Red Team | Attack simulation, mapped to ATT&CK | done |
| Wazuh | SIEM 2, for comparative detection analysis | planned |
| TheHive + Cortex | Case management and IOC enrichment (incident response) | planned |
| Suricata (200h extension) | Network-level IDS for host and network correlation | stretch |

Full architecture and network diagram: [`/architecture`](./architecture).

---

## Methodology

Every detection ("analytic") is developed to a fixed definition of done:

1. Detection hypothesis: what behaviour is suspicious and why (a narrow, defensible claim).
2. Data contract: required log channels, event IDs, fields, audit and sensor config, verified before writing the rule.
3. Executable rule: Sigma, converted to both SIEMs.
4. Positive tests: controlled attack variants.
5. Negative tests: benign activity that exercises similar signals.
6. Results: expected vs. actual, with evidence.
7. Limitations: known misses and weak conditions.
8. Triage guidance: what an analyst checks next.

Attack outcomes are classified precisely (prevented, executed and detected, executed and missed, telemetry absent) because they mean very different things.

---

## Project phases

| Phase | Work | Status |
|---|---|---|
| 1. Lab infrastructure | AD, Sysmon, Splunk, Kali, Atomic Red Team | done |
| | Wazuh (second SIEM), TheHive + Cortex | planned |
| 2. Detection engineering | Sigma rules across ATT&CK tactics, deployed to both SIEMs | active |
| 3. Attack chains | Chain A: from credential theft on the workstation to DCSync on the domain controller | next |
| | Chain B: from a standard user to the domain through AD CS | planned, if time allows |
| 4. Resilience / evasion | Bypass own rules, analyse, improve, regression-test | planned |
| 5. Incident response and automation | Full cases in TheHive, IOC enrichment, Python automation, SOAR | planned |
| 6. Analysis and reporting | ATT&CK Navigator coverage heatmap, Wazuh vs. Splunk comparison, report | planned |

Phase 2 is active and Phase 3 comes next. Detection analytics are built Splunk-first, then re-deployed and compared on Wazuh in Phase 6.

---

## Scope, detections

The initial scope is 8 detections and 2 correlations, with 4 resilience studies against the strongest detections. DCSync and AD CS were added along the way.

| ID | Objective | ATT&CK | Tactic | Status |
|---|---|---|---|---|
| D01 | Suspicious LSASS access | T1003.001 | Credential Access | complete (Splunk) |
| D02 | Suspicious PowerShell execution | T1059.001 | Execution | complete (Splunk) |
| D03 | Lateral movement and source attribution (wmiexec, psexec, WinRM) | T1047 / T1021.002 / T1569.002 / T1021.006 | Lateral Movement / Execution | complete (Splunk) |
| D04 | Suspicious service-ticket requests (Kerberoasting) | T1558.003 | Credential Access | planned |
| D05 | Suspicious account privilege assignment | T1098 | Persistence | planned |
| D06 | Suspicious scheduled-task creation/modification | T1053.005 | Persistence / Execution | planned |
| D07 | NTDS.dit extraction via shadow copy | T1003.003 | Credential Access | planned |
| D08 | Security-monitoring / protection tampering | T1562.001 | Defense Evasion | planned |
| New | DCSync | T1003.006 | Credential Access | next |
| New | AD CS certificate abuse (ESC1) | T1649 | Credential Access | planned, if time allows |
| C01 | Account creation then privilege assignment | | correlation | planned |
| C02 | Credential access then remote execution | | correlation | planned |

Resilience studies: D01, D02, D03, D04.
Stretch: remote-thread injection (T1055); Pass-the-Hash or Pass-the-Ticket (T1550).

---

## Deliverables

- Working dual-SIEM SOC lab (AD, Sysmon, Splunk, Wazuh, TheHive, Cortex)
- Sigma detection rules with ATT&CK mapping and test results across both SIEMs
- Multi-step attack scenario analyses with per-step detection evaluation
- Resilience and evasion results with improved rules
- Incident response cases documented in TheHive
- Python automation scripts for SOC workflows
- ATT&CK detection-coverage heatmap (Wazuh vs. Splunk)
- Written project report

---

## Repository layout

```
analytics/           one folder per detection, each a full detection record
correlations/        multi-stage detections
resilience-studies/  evasion-and-improve experiments
attack-chains/        multi-step scenario analyses
incident-response/   TheHive case exports and investigation notes
architecture/        lab setup and diagram
scripts/             SOC automation (Python)
reports/             coverage heatmap, SIEM comparison, final report
```

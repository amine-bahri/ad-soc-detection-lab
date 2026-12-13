# D01: Detecting LSASS credential dumping (T1003.001)

**Author:** Mohamed Amine BAHRI · **Status:** lab-validated in Splunk on the development dataset; independent benign validation and Wazuh port pending · **Updated:** 2026-11-08

LSASS holds credential material for users logged on to a Windows machine, so reading its memory is a standard step once an attacker has admin rights. I tested four ways of dumping it against four detection signals. No single signal caught all four. Two complementary rules together caught every method tested, one on the behaviour (a process opening lsass to read its memory) and one on the artifact (a dump file written to disk).

## Setup

| | |
|---|---|
| Endpoint | Target-PC, Windows 10 22H2 (19045), domain `amine.local` (DC: ADDC01) |
| User | `AMINE\Administrator`, elevated (SeDebugPrivilege) |
| Telemetry | Sysmon 15.22, olafhartong balanced config (release 15.21, schema 4.91), sha256 `64BEC37BA849C5F2934A55D2A29E7DDFAE46A30D56F7F2908D1F8A454898797E`, frozen for all runs |
| SIEM | Splunk, index `endpoint` |

I dumped lsass four ways:

- **A1** comsvcs.dll MiniDump through `rundll32` (a trusted Windows binary, writes a file)
- **A2** Sysinternals ProcDump `-ma` (a signed admin tool, writes a file)
- **A3** Task Manager, "Create dump file" (a GUI click, writes a file)
- **A4** Mimikatz `sekurlsa::logonpasswords` (reads memory in place, writes nothing)

and looked at each through four Sysmon signals: **S1** command line (EID 1), **S2** DLL load (EID 7), **S3** dump file created (EID 11), **S4** process access to lsass (EID 10).

## 1. No signal catches everything

| Method | S1 command line | S2 DLL load | S3 dump file | S4 process access |
|---|---|---|---|---|
| A1 comsvcs | HIT | HIT | HIT | HIT |
| A2 ProcDump | HIT | HIT | HIT | HIT |
| A3 Task Manager | N/A | HIT | HIT | not collected |
| A4 Mimikatz | HIT (tool-specific strings) | MISS | N/A | HIT |

**S1** is per tool. The keywords that catch A1 and A2 don't match Mimikatz; A4 only appeared once I added Mimikatz-specific strings (`sekurlsa`), which only works if you already know the tool. A3 is a GUI click: no command is run for the dump, so there is nothing for S1 to match.

**S2** depends on the tool loading Windows' dump engine (`dbghelp`, `dbgcore`). In the Mimikatz run, no dump-engine DLL loaded: it reads the memory directly.

**S3** caught the dump file from A1, A2 and A3. Mimikatz writes nothing.

**S4** catches the access itself: A1, A2, A4. It misses A3 only because the Sysmon config excludes Task Manager as a source, so no event is ever produced.

A3 and A4 each sit in the other's blind spot. The detection is the union of S4 and S3.

## 2. Why the behaviour rule generalises

Every method with a collected access event (A1, A2, A4) opened lsass asking for the right to read its memory (`PROCESS_VM_READ`, bit `0x10` of the access mask). The full masks differed: `0x1FFFFF` (full access) for comsvcs and ProcDump, a lean `0x1010` for Mimikatz. The read bit was always set. Task Manager's mask was not measured, since its access event is not collected. That is what lets one rule catch tools it has never seen.

The rule could test that bit with a regex on the mask (the bit is set when the second-to-last hex digit is odd). `rule.yml` uses a fixed list instead: `0x1010`, `0x1410`, `0x1438`, `0x143A`, `0x1FFFFF`, `0x1F1FFF`, `0x1F3FFF`. A read-capable mask outside the list would be missed. The regex would catch more, but section 5 shows why SigmaHQ deliberately leaves some of these masks out.

Paths that avoid opening a fresh read handle, such as reusing an existing handle or dumping a clone of the process, may avoid this signal. I did not test them.

## 3. Same mask, opposite intent

Untuned over the attack day (2026-10-15), S4 returned 11 events: the 5 attack accesses plus 6 at boot, where `wininit`, `csrss` and Sysmon open lsass with `0x1FFFFF`, the same mask as ProcDump and comsvcs. The mask alone cannot separate them, so the rule suppresses those three by full path. Tuned, it returned only the 5 attack events (ProcDump opens lsass three times).

![Untuned S4 over the attack day](./evidence/rule-untuned-11hits.png)

## 4. The artifact rule

S3 exists because S4 cannot see Task Manager. It matches a `.dmp` file written by a known dump tool (`taskmgr`, `procdump`, `rundll32`) or named like an lsass dump. A hit is a lead, not proof: these tools also write benign dumps of other processes. It misses a renamed custom tool writing a file not named after lsass, or output that is not a `.dmp`.

Both rules are rated medium. As analyst guidance, not automated here, a hit becomes high when corroborated: a dump file next to an access event, a call stack through `dbghelp`/`dbgcore`/`comsvcs`, or an unusual source process.

## 5. Compared with SigmaHQ

SigmaHQ is the public rule set most SOCs start from. It ships rules in packages: Core is the default (high and critical rules), Core+ adds medium rules, and hunting rules are not meant to raise alerts.

It has 14 rules on the same event as my access rule, a process opening lsass. They all start from that event and add one extra condition: the name of the process, a DLL in its call stack, the folder it runs from, or a different list of masks. Seven of them target tools I did not use (WerFault, HandleKatz, Python and PowerShell tools...), so I ran the other seven on my attack day. Since my access rule cannot see Task Manager and only partly sees Mimikatz, I also ran the Core rules for those two that work on other events: the dump file, and Mimikatz's own strings.

| Method | Core rule that caught it | My rules |
|---|---|---|
| A1 comsvcs | `comsvcs.dll` in the call stack | access, dump file |
| A2 ProcDump | "dump" in the process name | access, dump file |
| A3 Task Manager | `lsass.DMP` written to Temp | dump file |
| A4 Mimikatz | its driver file and command-line strings, 53 s before the dump | access |

Core catches all four, but with a different rule for each tool. My two rules catch the same four without knowing the tool.

Looking only at the process opening lsass, Mimikatz (mask `0x1010`) is caught by a hunting rule only. SigmaHQ's general Core+ rule for this event catches comsvcs and ProcDump but not Mimikatz, and the rule says why: `0x1010` and `0x1410` are commented out with "Too many false positives". Another rule filters `0x1410` because programs like Dropbox updates use it.

Both masks are in my list. I even saw `0x1410` come from a harmless source in my own lab (the sensor probe, section 2). My "no false positives" was measured on one workstation over a few days, with no extra software installed. On a real network, my access rule would be noisy. It is closer to a hunting rule than an alert. The dump-file rule can stay an alert.

Five SigmaHQ rules could not be checked here. Three read Windows Security events that my lab does not record (object access auditing is off). Two look for tools running from folders like Temp or Downloads, and mine ran from `C:\AtomicRedTeam\` and `C:\D01-evidence\`.

## Defender

The attacks ran with Defender off, restored afterwards. In a separate prevention test with Defender on, it blocked comsvcs and ProcDump. When it did, the SIEM showed no matching Sysmon events; the only trace was in Defender's own log. An empty SIEM is not evidence that nothing happened, so prevention telemetry has to be collected separately. Detection was measured with prevention off because a SOC cannot assume it is present: prevention settings differ between environments, and attackers disable AV or add exclusions.

## Limits

- The mask list misses read-capable masks that are not on it.
- Code injected into a suppressed source (`wininit`, `csrss`, Sysmon) is not caught.
- The 0 benign hits come from the same dataset the tuning was built on: one workstation, a few days, no third-party software. SigmaHQ excludes two of my masks for false positives seen on real networks (section 5).
- One domain, one Sysmon config, a known set of tools.

## Files

- `rule.yml`: S4, process access (Sigma). `rule-dumpfile.yml`: S3, dump file (Sigma). `rule.spl`: both in SPL, plus the untuned S4 search.
- `evidence/`: one capture per cell of the matrix, named `A<n>-S<n>-*.png` (for example `A2-S3-dumpfile.png`, `A3-S4-empty.png`), `rule-untuned-11hits.png` and `rule-tuned-5hits.png` (S4 before and after tuning), and `sensor-probe.png`, the check that the sensor logs lsass access.

Mimikatz succeeded against a disposable lab account. No credential output, hashes, transcripts, binaries or dump files are in this repository; `.gitignore` blocks them.

Sysmon config based on olafhartong's [sysmon-modular](https://github.com/olafhartong/sysmon-modular). Technique: [MITRE ATT&CK T1003.001](https://attack.mitre.org/techniques/T1003/001/).

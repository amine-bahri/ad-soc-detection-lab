# D03: Lateral movement on a domain controller, from the alert to the source

Public detection rules can recognise the usual lateral movement tools on a domain controller (DC). But an alert that says "someone ran a command remotely on the DC" leads straight to another question: **who did it, and from which machine?** I ran three common tools against a DC in my lab to see when the logs can answer that, and what extra logging it takes when they can't.

In short: one tool can be traced directly, one needs a single extra audit setting, and one can only be traced with certainty while the attacker is still connected. Every conclusion below comes from runs I recorded in this lab.

## The basics

### Recognising the tool: SigmaHQ

Sigma is a common format for writing detection rules, which can then be converted for whatever log search platform a team uses. SigmaHQ is the public collection of these rules, and many teams start from it instead of writing everything themselves.

The rules come in packages, and each package includes the previous one:

- **Core**: the most reliable rules, for serious threats.
- **Core+**: adds rules of medium severity.
- **Core++**: adds experimental rules, not yet proven.

The package matters because a team that installs only Core will miss anything that is detected only in Core+ or Core++.

### Finding the source: the logon session

SigmaHQ rules mostly say *what* happened. To find out *who* did it, I use the way Windows handles logins.

When someone logs in, locally or over the network, Windows opens a session and gives it a number, the **LogonId**. It also writes **event 4624** in the Security log, with the account, the type of logon (2 for someone at the keyboard, 3 for the network, 5 for a service) and normally the source IP address.

Every program then runs inside a session, and Sysmon records the LogonId of each program that starts. So a suspicious program can be traced back like this:

```
suspicious process  ->  its LogonId  ->  event 4624 with the same LogonId  ->  source IP
```

The match is exact, but it only leads to the attacker if the command runs **in the session the attacker opened** by logging in. That isn't always the case. These tools ask a Windows component to start the command for them, and that component may start it in a different session, such as SYSTEM's. The LogonId then points to SYSTEM's logon, which says nothing about the attacker. So for each tool, the first thing to check is whose session the command ran in.

## The lab

| Machine | Role |
|---|---|
| `ADDC01`, 192.168.10.7 | The target: a Windows Server 2022 domain controller |
| Kali, 192.168.10.250 | The attacker, with Impacket (wmiexec, psexec), netexec and evil-winrm (WinRM) |
| `Target-PC`, 192.168.10.100 | A Windows 10 workstation in the domain, used for one WinRM test |
| Splunk | Collects and searches the logs |

Sysmon runs on both Windows machines. The SigmaHQ rules come from commit `97a340d`, converted to Splunk searches with sigma-cli.

Each test runs `whoami`, preceded by an `echo` of a unique tag such as `D03_WMIEXEC_01`, so that I can find the run in the logs.

## wmiexec: traced directly

**How it works.** WMI is a Windows management interface that can, among other things, start a program on a remote machine. wmiexec logs in to the target and asks WMI to run a command. The WMI process, `WmiPrvSE.exe`, starts it in the session of the person who asked. WMI can start a program but doesn't send its output back, so wmiexec redirects the output to a temporary file on the target, reads that file over the network, then deletes it.

I gave wmiexec the command `echo D03_WMIEXEC_01 & whoami`. This is what ran on the DC:

```
cmd.exe /Q /c echo D03_WMIEXEC_01 & whoami 1> \\127.0.0.1\ADMIN$\__1797257811.1190312 2>&1
```

wmiexec added everything around my command. `1>` sends the output to the temporary file, in the DC's own `ADMIN$` share, which is its `C:\Windows` folder. `2>&1` sends the error messages to the same file.

**What I found.** The command runs in the attacker's session, so the chain works:

```
WmiPrvSE.exe -> cmd.exe -> whoami.exe    LogonId 0x4ec3e7, AMINE\Administrator
event 4624 for 0x4ec3e7                  type 3 (network), from 192.168.10.250 (Kali)
```

The same join in Splunk, with the source in the attribution column. There are three rows because wmiexec ran two `cd` commands of its own before mine:

![wmiexec traced to 192.168.10.250](./evidence/J1-wmiexec.png)

Two SigmaHQ rules recognised the run:

- [WmiPrvSE Spawned A Process](https://github.com/SigmaHQ/sigma/blob/97a340da810a1dc0a0f937caf462c912a9923528/rules/windows/process_creation/proc_creation_win_wmiprvse_spawning_process.yml) (Core+) looks for programs started by `WmiPrvSE.exe`, except those running as SYSTEM. Here, it caught `cmd.exe`.
- [Wmiexec Default Output File](https://github.com/SigmaHQ/sigma/blob/97a340da810a1dc0a0f937caf462c912a9923528/rules/windows/file/file_event/file_event_win_wmiexec_default_filename.yml) (Core) looks for a new file whose name follows wmiexec's pattern: two underscores, a ten-digit number starting with 1, a dot, then up to seven digits. Here, it caught `C:\Windows\__1797257811.1190312`.

A third rule, [HackTool - Potential Impacket Lateral Movement Activity](https://github.com/SigmaHQ/sigma/blob/97a340da810a1dc0a0f937caf462c912a9923528/rules/windows/process_creation/proc_creation_win_hktl_impacket_lateral_movement.yml) (Core), should have fired too, but stayed silent. It looks for a command line that contains `cmd.exe`, `/Q`, `/c`, `\\127.0.0.1\` and `&1`. The command above contains all five, the last one in `2>&1`.

The problem is in my setup. Splunk stores the raw XML of the events, where `&` is written `&amp;` and `>` is written `&gt;`. The end of the command is therefore stored as `2&gt;&amp;1`, and the rule never finds `&1`. When I searched for `&amp;1` instead, it fired. The rule is fine, but nothing warned me that it had stopped working.

*Screenshots: [the attack](./evidence/M1-a-kali.png), [the process](./evidence/M1-b-process.png), [its event 4624](./evidence/M1-c-logon.png), [process rule](./evidence/M1-0-sigmahq-2.png), [output file rule](./evidence/M1-0-sigmahq-4.png).*

## psexec: traced with one extra audit setting

**How it works.** psexec does everything over SMB, the Windows file sharing protocol:

1. It copies an executable to the target through the `ADMIN$` share.
2. It asks Windows to install that file as a service and start it. This request goes through a named pipe called `svcctl`.
3. The service runs the command. It exchanges the command and its output with the attacker through four pipes of its own: `RemCom_communicaton` (the tool spells it that way), `RemCom_stdin`, `RemCom_stdout` and `RemCom_stderr`.
4. psexec then removes the service and the file.

Named pipes are channels between programs. SMB makes them reachable from another machine through a special share, `IPC$`, so Windows can log access to a pipe in the same way as access to a shared file.

The important detail is that Windows starts this service as **SYSTEM**, its own built-in account. The command therefore runs in SYSTEM's session, not in the attacker's.

**What I found.** The chain breaks. The command has LogonId `0x3e7`, which is always SYSTEM's session. The 4624 events of that session are type 5 (service) and have no source IP.

With the DC's default settings, one SigmaHQ rule recognised psexec: [PUA - RemCom Default Named Pipe](https://github.com/SigmaHQ/sigma/blob/97a340da810a1dc0a0f937caf462c912a9923528/rules/windows/pipe_created/pipe_created_pua_remcom_default_pipe.yml) (Core+), which looks for pipe names containing `\RemCom`. It caught the four pipes, for example `\RemCom_stdinoiSR105146`. Event 7045 also showed that a service had been installed. Neither of them gave the source.

The way around it is to look at who *asked* for the service. **Event 4697** records the installation with the LogonId of the requester. It was off by default, so I enabled the audit setting that produces it, **Security System Extension**, and ran psexec again:

```
whoami.exe  <-  cmd.exe  <-  sjzxlPAY.exe              runs as SYSTEM, LogonId 0x3e7
event 4697: sjzxlPAY.exe installed as service HVTN     requested by LogonId 0x41bdb3
event 4624 for 0x41bdb3                                type 3 (network), from 192.168.10.250 (Kali)
```

![psexec service request traced to 192.168.10.250](./evidence/J2-psexec.png)

This trace has two links:

- **From the command to the service request**, the link is the file name. `sjzxlPAY.exe`, the executable psexec copied, started the command, and event 4697 names the same file moments earlier. The same random name in two separate logs, Sysmon and Security, leaves no real doubt here.
- **From the service request to Kali**, the link is the LogonId, an exact match.

I call this trace indirect because the command's own LogonId is SYSTEM's and never leads to Kali: it takes the service request in between. The file name also has one limit: the attacker can choose it. With a common name such as `svchost.exe`, the match would prove much less. I did not test that case.

**The same setting also improves detection.** [Metasploit Or Impacket Service Installation Via SMB PsExec](https://github.com/SigmaHQ/sigma/blob/97a340da810a1dc0a0f937caf462c912a9923528/rules/windows/builtin/security/win_security_metasploit_or_impacket_smb_psexec_service_install.yml) (Core) reads event 4697 and looks for the random names that psexec uses by default: 4, 8 or 16 letters for the service, and 8 letters for the file. `HVTN` and `sjzxlPAY.exe` fit, so it fired.

**A second setting is useful, but not required.** Detailed File Share produces event 5145, which records the source IP each time a shared file or a pipe is accessed over the network. It confirms the result: every pipe psexec used was accessed from Kali's IP.

Two SigmaHQ rules also need this event:

- [Impacket PsExec Execution](https://github.com/SigmaHQ/sigma/blob/97a340da810a1dc0a0f937caf462c912a9923528/rules/windows/builtin/security/win_security_impacket_psexec.yml) (Core) looks for the `RemCom` pipes.
- [Remote Service Activity via SVCCTL Named Pipe](https://github.com/SigmaHQ/sigma/blob/97a340da810a1dc0a0f937caf462c912a9923528/rules/windows/builtin/security/win_security_svcctl_remote_service.yml) (Core+) looks for `svcctl` and the word `WriteData`. My events hold the code `%%4417` instead, so the published rule matches none of the three ([check](./evidence/S0-4417-check.png)). A fix is [proposed on SigmaHQ](https://github.com/SigmaHQ/sigma/pull/6884), and I confirmed it there with one of these events.

The drawback is the volume: 30 events in less than an hour on an almost idle lab. A real DC would log far more.

*Screenshots: [first run](./evidence/M2-a-kali.png), [the process](./evidence/M2-b-process.png), [SYSTEM's 4624 events](./evidence/M2-c-logon.png), [pipe rule](./evidence/M2-0-sigmahq-5.png), [event 7045](./evidence/M2-d-service.png), [audit settings](./evidence/M2-02-auditpol.png), [second run](./evidence/M2-02-kali.png), [event 4697](./evidence/M2-e-4697.png), [its event 4624](./evidence/M2-f-logon.png), [service rule](./evidence/M2-02-sigmahq-8.png), [event 5145](./evidence/M2-02-5145-all.png).*

## WinRM: traced only while the session is open

**How it works.** WinRM is the service built into Windows for remote administration. The client connects to the target over HTTP, on port 5985, logs in and sends its command. On the target, WinRM opens a session for that user, starts a process that runs the command, and sends the output back over HTTP. Unlike the other two tools, it needs neither a temporary file nor a new service.

As with wmiexec, the command runs in the session of the person who logged in, so I expected the chain to work.

There are two ways to send a command through it, and each one uses a different process on the target:

- **Remote shell (WinRS)**: the command runs under `winrshost.exe`. I used it from Kali.
- **PowerShell Remoting**: the command runs under `wsmprovhost.exe`. I used it from Target-PC.

SigmaHQ has a rule for each, but not in the same package:

- [Potential Lateral Movement via Windows Remote Shell](https://github.com/SigmaHQ/sigma/blob/97a340da810a1dc0a0f937caf462c912a9923528/rules/windows/process_creation/proc_creation_win_winrshost_command_execution.yml) (Core++) looks for programs started by `winrshost.exe`. It is still experimental.
- [Suspicious Processes Spawned by WinRM](https://github.com/SigmaHQ/sigma/blob/97a340da810a1dc0a0f937caf462c912a9923528/rules/windows/process_creation/proc_creation_win_winrm_susp_child_process.yml) (Core) looks for programs such as `cmd.exe` started by `wsmprovhost.exe`.

A team with only Core would therefore miss the attack from Kali.

**What I found.** The LogonId does lead to a network logon (event 4624, type 3), but its source IP and port are empty. This was true in every run, from Kali and from Target-PC.

![WinRM runs with no source IP](./evidence/J1-winrm.png)

I then checked whether the login method changed anything. Windows has two: **NTLM**, where the client proves that it knows the password, and **Kerberos**, where the client first gets a ticket from the DC and presents it to the target. My Kali runs used NTLM and my Target-PC runs used Kerberos.

**With NTLM**, no 4624 event recorded around the run contained Kali's address, so I had nothing to link the command to.

**With Kerberos**, there is something to follow. The DC logs each ticket request as **event 4769**, with the client's IP. In both runs, one from Target-PC appears a fraction of a second before the WinRM logon.

That leaves two events to connect:

- event 4769, the ticket request, which has the IP;
- event 4624, the WinRM logon, which has the LogonId of the command, but no IP.

To prove that they belong together, I need a value that is the same in both. The LogonId can't do it, because event 4769 doesn't contain it.

The **LogonGuid** can. It works like a reference number for a Kerberos ticket. The DC writes it in event 4769 when Target-PC requests the ticket, and the target writes it in event 4624 when that ticket is used to log in. If the two values are the same, [it is the same ticket](https://learn.microsoft.com/en-us/archive/blogs/ericfitz/deciphering-account-logon-events), so the IP in event 4769 is the source of the WinRM logon.

In both of my runs, the two values were different, so I couldn't confirm that the ticket requested by Target-PC was the one used for the WinRM logon.

I later realised that I had never checked whether the two values match for a normal connection. So I opened an ordinary file share from Target-PC to the DC, and they were different there too. It wasn't a one-off: since 15 December, the logons that do show Target-PC's IP had 16 different values, the ticket requests had 116, and not one appeared in both. The mismatch therefore says nothing about WinRM. In my lab, this comparison fails even when I know where the connection comes from.

All that is left is the same account at almost the same time, which is a good clue, not proof.

**Why I don't treat that clue as proof.** A few seconds after one of the Kerberos runs, two more 4624 events appeared for the same account, this time with Target-PC's IP. They looked like the missing piece, so I checked them:

- The DC had logged a separate ticket request just before them.
- They came from network ports 49800 and 49825 on Target-PC. Sysmon had recorded Target-PC's WinRM connections, and none of them used these ports.

They were probably another connection from Target-PC, unrelated to my command. I can't prove it, because neither machine recorded what that connection was. But if I had trusted the account and the time alone, I would probably have linked the wrong events.

*Screenshots: [attack from Kali](./evidence/M3-a-kali.png), [the process](./evidence/M3-b-process.png), [its event 4624](./evidence/M3-c-logon.png), [Core rule, no result](./evidence/M3-0-sigmahq-3.png), [Core++ rule](./evidence/M3-0-sigmahq-12.png), [search for Kali's IP](./evidence/M3-no-kali-ip.png), [the Kerberos tickets and logons](./evidence/V2-kerberos.png), [the three runs of the comparison](./evidence/V2-process.png).*

### Asking the DC while the session is open

The logs lost the address, but as long as a session is open, the WinRM service still knows who is connected. It can be asked directly on the DC:

```powershell
Get-WSManInstance -ResourceURI shell -Enumerate | Select ResourceUri, ClientIP, ProcessId, ShellRunTime
```

I kept three sessions open at the same time and ran a tagged command in each one:

- a PowerShell session from Target-PC;
- evil-winrm from Kali. It is an attack tool, but it uses PowerShell Remoting, so its commands run under `wsmprovhost.exe`, where the Core rule looks;
- the netexec remote shell from Kali.

![The open sessions, seen from the DC](./evidence/V3-live-sessions.png)

The three sessions are the ones open for about a minute or less. The two older ones, also from Kali, were left over from earlier runs.

The DC gives the right address for each session. But when several machines are connected, a list of addresses doesn't say which one ran the command in the alert. `ProcessId` does: it is the process that hosts the session, and Sysmon records the same number as the parent of the command.

![The three commands, their parent process and their logon](./evidence/V3-commands.png)

For the two PowerShell sessions, the link from the command to the address is exact, even though their 4624 events have no IP. For the remote shell, the DC gives no `ProcessId`. I can see that Kali is connected, but I can't prove that this command came from it.

The other limit is time. Once the session is closed, there is nothing left to ask. I had to add a 45-second `ping` to the netexec command to keep its session open long enough to see it.

### Once the session is closed

Only the logs remain. The WinRM operational log has an event for each new session (event 91), but on this DC it doesn't contain the client's address.

Sysmon does record the address, in event 3, when a machine connects to port 5985. That event has no LogonId, so it shares nothing with the session except the time. For each session, search J3 lists the machines whose connection was logged in the 5 seconds after it started.

I ran it on the 11 WinRM sessions I had recorded so far. It gave one address for nine of them and nothing for the other two, including one of my own runs from Kali. I also chose the 5 seconds after looking at three of these sessions, so I wouldn't expect the same result everywhere. And if two machines connect within those 5 seconds, J3 can't tell them apart. It shows where to look first, but it is a clue, like the Kerberos one.

*Screenshots: [the LogonGuid check on a file share](./evidence/V3-logonguid-control.png), [the same check on all the logons](./evidence/V3-logonguid-count.png), [event 91](./evidence/V3-event91.png), [result of J3](./evidence/J3-winrm.png).*

## Side by side

| Tool | Whose session the command runs in | SigmaHQ package that detects it | Can the source be found? |
|---|---|---|---|
| wmiexec | The attacker's | Core and Core+ | **Yes**, directly from the LogonId |
| psexec | SYSTEM's | Core+ by default, Core once event 4697 is on | **Yes**, through event 4697, once its audit setting is on |
| WinRM | The attacker's | Core (PowerShell Remoting) or Core++ (remote shell) | **Only while the session is open**, and down to the command only with PowerShell Remoting. Afterwards, only clues are left |

## An alert is not yet an attack

Administrators use WMI too, so I ran a harmless WMI command directly on the DC. *WmiPrvSE Spawned A Process* fired again, because in both cases `WmiPrvSE.exe` starts `cmd.exe` as Administrator.

Event 4624 showed the difference: type 2 (at the keyboard) for the harmless command, type 3 (network) from Kali for wmiexec.

One practical point: a session can be much older than the command. Here, the keyboard session had been opened almost seven hours earlier, so a search limited to the last hour found no logon at all. The search should go back to the last reboot if needed, since no session is older than that.

Knowing the source still doesn't prove bad intent. An administrator working remotely also creates a type 3 logon, and someone has to decide whether that account should be connecting from that machine.

*Screenshots: [the harmless command](./evidence/N4-command.png), [the rule firing](./evidence/N4-sigmahq-2.png), [the search that missed the logon](./evidence/N4-logon-60min.png).*

## What I would enable on a DC

1. **Sysmon**, which records the LogonId of each program. With the default audit settings, that is enough for wmiexec.
2. **Security System Extension**, for event 4697 and psexec.
3. **Detailed File Share**, only if the volume is acceptable, as extra confirmation.

For WinRM, no log gave me an exact link. I would ask the DC for its open sessions as soon as the alert arrives, before closing anything, and make sure Sysmon records incoming connections to port 5985 for the cases where it is too late.

## Limits

- One DC, one administrator account and no real admin activity, so I can't say how many false alerts these rules would produce.
- The DC also issues the Kerberos tickets, so everything is in one log. With an ordinary server as the target, the ticket request and the logon would be on two machines, and harder to connect.
- For WinRM, I did not test the remote shell with Kerberos.
- I checked the LogonGuid only on a DC that was also the target. It may work on other networks.
- The tools ran with their default settings. An attacker can change some of them, such as the psexec service name.

## Files

- `D03_ANALYTICS.spl`: the three Splunk searches. J1 goes from a process to its logon (wmiexec, WinRM), and J2 from a service installation to the logon that requested it (psexec). J3 goes from a WinRM session to the machines that connected just after it started. I checked them against the recorded runs.
- `evidence/`: the screenshots of each run. `M1` is wmiexec, `M2` psexec, `M3`, `V2` and `V3` WinRM, `N4` the harmless WMI command. `J1`, `J2` and `J3` are the three searches.

# D04 predictions

Written on 31 December 2026 and pushed before any run. The *Result* columns are filled in afterwards.

**Question:** can public detection rules tell a real domain controller (DC) from an attacker who uses its account?

The real one will be ADDC02, a second DC that is not built yet. The attacker will be Kali, using the account `ADDC02$`. All events are read on ADDC01.

| | Event | The SigmaHQ rule fires when |
|---|---|---|
| R1 | 4662 | a machine account uses a replication right |
| R2 | 4662 | an ordinary account uses a replication right |
| R3 | 4624 | a DC account logs on from an address that is not a DC's |
| R4 | 4769 | anyone asks for a ticket to a DC from an address that is not a DC's |
| R5 | 4768 | a DC account asks for its first ticket (TGT) from an address that is not a DC's |

The rules are in `rules/published`. The versions I repaired are in `rules/repaired`.

## Already measured, with the logs I had

- R4 fired 25 times since 14 December, never for a DC account: 13 times for the PC's own account, 12 times for Administrator, partly during my D03 tests ([search](./evidence/S2-r4-false-alarms.png)).
- ADDC01 logged on to itself 3,167 times, 1,383 of them from an `fe80:` address ([search](./evidence/S3-dc-own-logons.png)). 13 of these logons did not run as SYSTEM ([search](./evidence/S3b-not-system-1.png), [list](./evidence/S3b-not-system-2.png)), which made me change my first repair of R3.

## Expected

If one of these fails, I first look for a mistake in my setup.

| | Prediction | Based on | Result |
|---|---|---|---|
| E1 | R1 fires on normal replication between two DCs | 15 matches by a real second DC in public logs | |
| E2 | R3 catches the attacker from Kali's IPv4 address, and misses him from an `fe80:` address | the text of the rule, and a public recording of the attack with its address changed by hand | |
| E3 | Without an extra audit entry on the domain object, the attack writes no 4662 | the default audit list of the domain object, and a public test on a single DC | |

## Open questions

| | Question | Bet | Why | Result |
|---|---|---|---|---|
| O1 | Does the real ADDC02 ever reach ADDC01 from an `fe80:` address, or with NTLM? | No, neither | Windows does not put `fe80:` addresses in DNS, so ADDC02 finds ADDC01 by its IPv4 address. Two DCs use Kerberos by default. A restart, when DNS or Kerberos is not ready, could prove me wrong | |
| O2 | Can each replication by the real ADDC02 be linked to a logon that has an address? | Yes if I search back to the last restart, no with a one-hour window | A DC keeps a session open and uses it again. In the only public recording with two DCs, the session was older than the recording | |
| O3 | Does the legitimate promotion of ADDC02 set off R1 or R2? | Both: R2 during the promotion, R1 after the restart | The person who promotes a DC needs the replication right, so I expect the first copy to run under the administrator's account. After that, ADDC02 copies with its own account | |
| O4 | With only plain IPv4 addresses in the list, does the real ADDC02 set off R4 or R5? | Yes, a few times, around restarts | A DC normally asks itself for tickets. I expect it to ask ADDC01 only while its own Kerberos service is not ready | |
| O5 | When the attacker uses the real DC's address, does anything still give him away? | Yes with NTLM. With Kerberos, only a weak clue | If O1 is right, a DC account using NTLM is abnormal by itself. With Kerberos, only the ticket options may differ, and they depend on the attacker's tool | |

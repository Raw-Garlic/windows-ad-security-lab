# Lab 4 — Windows Event Detection: Password Spray, Lockout, and Privilege Changes

**Objective:** Simulate three common attack patterns against my own lab Active Directory domain, hunt each one in the Windows Security log with PowerShell (`Get-WinEvent`), and map the activity to MITRE ATT&CK.

**Environment:** `lab.local` domain in Azure (`rg-ad-lab`, westus2) — `dc01` (10.0.0.4, domain controller + DNS) and `srv01` (10.0.0.5, member server), Windows Server 2022. Audit policy comes from the `SEC-Server-Hardening` GPO built in [Lab 3](../lab03-gpo-hardening/).

> All simulations ran only against my own isolated lab domain. No real credentials were used; every script prompts with `Read-Host` instead of hard-coding passwords.

> **Timestamps in screenshots are UTC** (the VMs' clock). The lab was run the evening of Dec 16, 2026 Pacific time, which shows as early Dec 17 UTC.

---

## What I simulated

| # | Attack | How | From |
|---|---|---|---|
| 1 | Password spray | One password (`Winter2026!`) tried once against all 5 users — **twice**: once by hostname (`\\dc01`, Kerberos) and once by IP (`\\10.0.0.4`, forces NTLM) | `srv01` as local account `localadmin` |
| 2 | Brute force → lockout | 6 wrong passwords against `tom.okafor` | `srv01` as `localadmin` |
| 3 | Persistence + privilege escalation | Created `svc-backup` and added it to **Domain Admins** (deliberately bad — [Lab 5](../lab05-ad-audit-tool/)'s audit tool catches and removes it) | `dc01` as `labadmin` |

Then, as the delegated help desk admin `adm-priya.nair` (not a Domain Admin, not even an elevated session), I unlocked Tom — testing the `lockoutTime` delegation from [Lab 2](../lab02-identity-least-privilege/).

---

## Results

### 1. Password spray — the same attack logs differently depending on protocol

Before hunting, I confirmed the attempts actually landed: every user showed `badPwdCount = 2`, none locked.

![badPwdCount after spray](screenshots/lab04-01-spray-badpwdcount.png)

| Spray run | Protocol | Events on dc01 |
|---|---|---|
| `\\dc01\IPC$` (hostname) | Kerberos | 5× **4771** (pre-auth failed, status `0x18` = bad password) |
| `\\10.0.0.4\IPC$` (IP) | NTLM | 5× **4625** (logon failure) + 5× **4776** (credential validation, `0xC000006A`) |

![Failed logon event counts](screenshots/lab04-02-failed-logon-counts.png)

4776 showed 7 events, not 5. Breaking it down by status showed the extra 2 were `labadmin` **succeeding** (`0x0`) — my own RDP logon. With Success auditing on, legitimate activity lands in the same event ID, so the Status field is what separates attack from noise.

![4776 status breakdown](screenshots/lab04-03-4776-status.png)

**Spray detection logic:** one source IP failing against ≥4 distinct users. It fired on both paths:

![NTLM 4625 parsed](screenshots/lab04-09-ntlm-4625-table.png)
![NTLM spray detected](screenshots/lab04-10-ntlm-spray-detection.png)
![Kerberos 4771 parsed](screenshots/lab04-11-kerberos-4771-table.png)
![Kerberos spray detected](screenshots/lab04-12-kerberos-spray-detection.png)

### 2. Brute force → lockout → delegated unlock

Tom locked out on the **3rd** brute-force attempt, not the 5th — he still had 2 bad attempts from the spray inside the 15-minute observation window. Spray and brute-force attempts against the same account add up.

![Tom locked out, event 4740](screenshots/lab04-04-lockout-4740.png)

The 4771 events show the exact moment the lockout took effect: three `0x18` (bad password), then three `0x12` (account revoked — the DC stopped checking the password). The brute force went over Kerberos, so it produced **no 4625s at all**.

![Event counts after brute force](screenshots/lab04-08-counts-after-bruteforce.png)

`adm-priya.nair` unlocked Tom from a **non-elevated** PowerShell session on srv01 — the OU delegation alone was enough. The DC logged it as **4767** with her name as the actor:

![Unlock by adm-priya.nair](screenshots/lab04-05-unlock-adm-priya.png)
![Event 4767](screenshots/lab04-06-unlock-4767.png)

### 3. Persistence + privilege escalation

![svc-backup in Domain Admins](screenshots/lab04-07-svc-backup-domain-admins.png)

The 4720/4728 hunt returned the domain's **entire build history**, because domain controllers audit account management by default:

![Account creation, 4720](screenshots/lab04-13-account-created-4720.png)
![Group membership changes, 4728](screenshots/lab04-14-group-changes-4728.png)

In a month of history, Domain Admins changed exactly twice: at domain promotion (by `ANONYMOUS LOGON` during dcpromo) and by the attack — `svc-backup` created at 1:44:35 and made a Domain Admin 40 seconds later. That rarity is why privileged-group monitoring is a high-signal alert.

### 4. Attribution on the source host

The DC shows *that* failures came from 10.0.0.5. srv01's process creation events (4688, with command line enabled in Lab 3) show *who* and *exactly what*: all 16 `net.exe` attempts by `localadmin`, timestamps matching the DC to the second, **including every guessed password in plain text**.

![net.exe in 4688 on srv01](screenshots/lab04-15-srv01-4688-netexe.png)

---

## MITRE ATT&CK mapping

| Activity | Evidence | Technique | Tactic |
|---|---|---|---|
| Password spray (Kerberos) | 5× 4771 `0x18` from 10.0.0.5 | T1110.003 Password Spraying | Credential Access (TA0006) |
| Password spray (NTLM) | 5× 4625 + 4776 `0xC000006A` from 10.0.0.5 | T1110.003 Password Spraying | Credential Access (TA0006) |
| Brute force → lockout | 4771 `0x18` → `0x12`; 4740 for tom.okafor, caller SRV01 | T1110.001 Password Guessing | Credential Access (TA0006) |
| svc-backup created | 4720 | T1136.002 Create Account: Domain Account | Persistence (TA0003) |
| svc-backup → Domain Admins | 4728 | T1098 Account Manipulation | Persistence (TA0003) / Privilege Escalation (TA0004) |
| Attacker commands on host | 16× 4688 `net.exe /user:` on srv01 | Supporting evidence for T1110 | — |

---

## Challenges and lessons learned

- **The guide's spray parser only read 4625.** Spraying by hostname uses Kerberos, which logs 4771 instead — a 4625-only detection would have missed half the spray *and* the entire brute force. I sprayed both ways and built detection for both. Real-world takeaway: cover 4625, 4771, and 4776.
- **Ran simulations as a local account.** If a domain session already has a connection to dc01, `net use` with different credentials fails with error 1219 before authenticating — no events, no evidence. Using `srv01\localadmin` avoided that.
- **Validated the attack before hunting it.** Checked `badPwdCount` per user first, so an empty hunt result couldn't be mistaken for "the attack didn't happen."
- **Ran the 4767 query on the wrong server first.** Unlock events are logged on the DC where the change happens, not on the machine where the admin typed the command.
- **Wrong prediction:** I expected 4720/4728 to show only svc-backup since Lab 3's audit GPO came after Lab 2. DCs audit account management by default, so the full history was there.
- **Detection limitation:** the PowerShell 4771 rule lumped Tom's brute force in with the spray (11 attempts, 5 users) because it has no time window. A KQL version with `bin(TimeGenerated, 10m)` would separate them. And a brute force against *one* user never trips a distinct-user rule — it's caught by lockout (4740) or per-user failure counts, which is why both detections matter.
- **Command-line logging cuts both ways.** It gave full attribution, but it also wrote guessed passwords into the Security log. Audit logs hold sensitive data and need access control (NIST AU-9).
- **Field positions verified, not assumed.** Parsed fields by index (4625 `[5]`/`[19]`, 4771 `[0]`/`[4]`/`[6]`, 4728 `[0]`/`[2]`/`[6]`) and checked each against the raw output.

---

## Compliance mapping

| Control | Framework |
|---|---|
| Security monitoring and detection | NIST 800-53 SI-4 · CIS Controls v8 Control 13 |
| Audit log review | NIST AU-6 · CIS Control 8 |
| Incident handling (detect → investigate → attribute) | NIST IR-4 |
| Protection of audit information | NIST AU-9 |
| Account lockout | NIST AC-7 |

---

## Files

- [`hunt-queries.ps1`](hunt-queries.ps1) — every hunt query used in this lab (read-only; makes no changes)

**Optional next step (not yet done):** forward these events to Microsoft Sentinel via the AMA connector and rebuild the detections in KQL as scheduled analytics rules.

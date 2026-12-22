# Lab 5: PowerShell AD Security Audit Tool

A read-only PowerShell script that audits every enabled Active Directory account for common misconfigurations, exports the findings to CSV, and supports a documented before/after remediation cycle.

**Result:** 12 findings reduced to 9. All three misconfigurations selected for remediation were fixed and verified, and the remaining findings are documented below.

## Environment

| Item | Detail |
|---|---|
| Domain | `lab.local` (NetBIOS `LAB`) |
| Domain controller | `dc01`, Windows Server 2022, Azure |
| Tools | Windows PowerShell, ActiveDirectory module, `dsacls` |

Timestamps in the CSVs and screenshots are UTC.

## What the script checks

| Finding | Why it matters |
|---|---|
| `STALE OR NEVER USED` | Forgotten accounts are easy targets, and nobody notices when they are misused |
| `PASSWORD NEVER EXPIRES` | The account is exempt from the domain's maximum password age |
| `PASSWORD NOT REQUIRED` | The account can be given a blank password despite the domain policy |
| `HAS SPN (KERBEROASTABLE)` | Any domain user can request a service ticket and try to crack the password offline (MITRE ATT&CK T1558.003) |
| `PRIVILEGED - NOT A TIERED ADMIN ACCOUNT` | Admin rights outside the `adm-*` model built in [Lab 2](../lab02-identity-least-privilege/) |

Privileged access covers Domain Admins, Enterprise Admins, Schema Admins, and Administrators, including nested membership.

**Design choice:** the script detects and reports. It never changes an account. Remediation is a separate, reviewed, manual step.

## Usage

```powershell
.\Invoke-ADSecurityAudit.ps1 -StaleDays 90 -CsvPath C:\Lab\before.csv
```

## Walkthrough

### 1. Starting state

`svc-backup` was still in Domain Admins, left there on purpose after the privilege escalation simulation in [Lab 4](../lab04-windows-detection/).

![Domain Admins before the audit](screenshots/01-domain-admins-before.png)

### 2. Seed realistic findings

| Account | Misconfiguration |
|---|---|
| `marcus.webb` | Password never expires |
| `lena.brooks` | Password not required |
| `svc-sql` | New service account with an MSSQL SPN |
| `svc-backup` | Domain Admin (from Lab 4) |

![Seeded findings verified](screenshots/02-seeded-findings.png)

`Guest` and `krbtgt` also show flags here. Both are disabled, so the script skips them.

### 3. Check the script before running it

I confirmed the full file had copied to the server and parsed it for syntax errors without running it.

![Line count and syntax check](screenshots/03-script-syntax-check.png)

### 4. "Before" audit

8 of 9 enabled accounts had findings, 12 in total.

![Before audit](screenshots/04-before-audit.png)

### 5. Remediate

I removed `svc-backup` from Domain Admins, turned password expiration back on for `marcus.webb`, and required a password for `lena.brooks`.

![Remediation](screenshots/05-remediation.png)

### 6. Clean up what group removal left behind

Removing `svc-backup` from Domain Admins did not fully restore the account. It still had `adminCount = 1`, and permission inheritance was still turned off. I cleared the attribute, turned inheritance back on, and verified both.

![adminCount cleanup](screenshots/06-admincount-cleanup.png)

### 7. "After" audit

![After audit](screenshots/07-after-audit.png)

![Before and after comparison](screenshots/08-before-after-comparison.png)

## Results

| Finding | Before | After |
|---|---:|---:|
| Privileged, not a tiered admin account | 2 | 1 |
| Password never expires | 1 | 0 |
| Password not required | 1 | 0 |
| Has SPN (Kerberoastable) | 1 | 1 |
| Stale or never used | 7 | 7 |
| **Total findings** | **12** | **9** |
| **Accounts with findings** | **8 of 9** | **8 of 9** |

The account count did not change because the fixed accounts have also never logged on. Counting by finding type shows the improvement that the account count hides.

## Residual risk

| Account | Risk | Decision | Controls and recommendation |
|---|---|---|---|
| `svc-sql` | SPN makes it Kerberoastable | Accepted, since the service needs an SPN | Random password of at least 25 characters and no privileged group membership. In production, replace it with a Group Managed Service Account (gMSA), which rotates its own password. |
| `labadmin` | Built-in Administrator with Domain Admin rights | Accepted for this lab | RDP is limited to one trusted source IP by NSG rules. In production, vault the password and use the account only for emergencies. |
| 7 stale or never-used accounts | Unused accounts widen the attack surface | Accepted for this lab, since they are test identities | In production, confirm the owner and creation date, then disable before deleting. An unexplained account like `svc-backup` should be disabled and investigated right away. |

## Challenges and lessons learned

- **The headline number was misleading.** "8 of 9 accounts have findings" was the same before and after. I added a count per finding type so the report shows real progress.
- **Leaving a privileged group is not a full cleanup.** `adminCount` and disabled inheritance both stayed behind on `svc-backup`. A review of group membership alone would have missed it.
- **`LastLogonDate` can lag.** `adm-priya.nair` showed a December 14 logon even though I used the account later, during Lab 4. By default AD refreshes this value only every 9 to 14 days, so it works for a 90-day stale check but not for exact logon times.
- **"Never used" can mean "brand new."** `svc-sql` was flagged minutes after I created it. A reviewer should check the creation date before acting.
- **Verify the control, not the intention.** My first `svc-sql` password was one character short of the 25-character target. I caught it by checking the length, then reset it before the audit.

## Known limitations and next steps

- Flag leftover `adminCount = 1` on accounts that are no longer in a protected group.
- Add the account creation date to separate new accounts from abandoned ones.
- The tiered-admin check relies on the `adm-*` naming convention, so a badly named or malicious `adm-` account would pass. Checking OU or group membership would be stronger.
- Privileged access is limited to four built-in groups. Delegated rights, such as the help desk delegation from Lab 2, are not reported.

## Compliance mapping

| Framework | Controls |
|---|---|
| NIST SP 800-53 | AC-2 (account management), AC-6 (least privilege), CA-7 (continuous monitoring) |
| CIS Controls v8 | 5 (Account Management), 6 (Access Control Management) |

## Files

| File | Purpose |
|---|---|
| [`Invoke-ADSecurityAudit.ps1`](Invoke-ADSecurityAudit.ps1) | The audit script |
| [`before.csv`](before.csv) | Findings before remediation |
| [`after.csv`](after.csv) | Findings after remediation |

No passwords are stored in this folder. Account passwords were entered through `Read-Host -AsSecureString` prompts.

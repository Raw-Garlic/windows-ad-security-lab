# Lab 3 — Group Policy Hardening + Audit Policy

**Objective:** Enforce domain password and lockout policy, apply a stricter fine-grained policy to tiered admin accounts, push security hardening through Group Policy, and enable the advanced audit logging that Lab 4's detections depend on, then export a GPO report as audit evidence.

**Environment:** `lab.local` domain in Azure (westus2). `dc01` (domain controller + DNS) and `srv01` (member server), Windows Server 2022.
**Tools:** ActiveDirectory and GroupPolicy PowerShell modules, Group Policy Management Console (GPMC), `gpresult`, `auditpol`

---

## What I built

| Control | Setting | Scope |
|---|---|---|
| Domain password and lockout policy | 14-char minimum, 24 remembered, complexity on, lockout after 5 attempts for 15 min, 365-day max age | All domain accounts |
| Fine-grained password policy `PSO-Admins` | 16-char minimum, lockout after 3 attempts for 30 min, 180-day max age, precedence 10 | `GG-Tier-Admins` (tiered admin accounts) |
| GPO `SEC-Server-Hardening` | LLMNR disabled, PowerShell Script Block Logging (4104), command line in process creation events (4688), advanced audit policy override | Linked at domain root, so it covers dc01 and srv01 |
| Advanced Audit Policy | 8 subcategories (table below) | Same GPO |

### Advanced audit subcategories

| Category | Subcategory | Setting | Key events |
|---|---|---|---|
| Account Logon | Credential Validation | Success, Failure | 4776 |
| Account Logon | Kerberos Authentication Service | Success, Failure | 4768, 4771 |
| Account Management | User Account Management | Success, Failure | 4720, 4722, 4738, 4740 |
| Account Management | Security Group Management | Success | 4728, 4732, 4756 |
| Logon/Logoff | Logon | Success, Failure | 4624, 4625 |
| Logon/Logoff | Account Lockout | Failure | 4625 |
| Detailed Tracking | Process Creation | Success | 4688 |
| Policy Change | Audit Policy Change | Success | 4719 |

---

## Step 1: Domain password and lockout policy

```powershell
Set-ADDefaultDomainPasswordPolicy -Identity lab.local `
 -MinPasswordLength 14 -PasswordHistoryCount 24 -ComplexityEnabled $true `
 -LockoutThreshold 5 -LockoutDuration "00:15:00" -LockoutObservationWindow "00:15:00" `
 -MaxPasswordAge "365.00:00:00"
Get-ADDefaultDomainPasswordPolicy
```

![Domain password policy](01-domain-password-policy.png)

**GRC note:** CIS benchmarks call for a maximum password age of 365 days or less. NIST SP 800-63B advises against forced periodic rotation unless there is evidence of compromise. Which one an organization follows depends on the framework it is audited against.

## Step 2: Fine-grained password policy for admins only

```powershell
New-ADFineGrainedPasswordPolicy -Name "PSO-Admins" -Precedence 10 `
 -MinPasswordLength 16 -ComplexityEnabled $true -PasswordHistoryCount 24 `
 -LockoutThreshold 3 -LockoutDuration "00:30:00" -LockoutObservationWindow "00:30:00" `
 -MaxPasswordAge "180.00:00:00" -MinPasswordAge "1.00:00:00" -ReversibleEncryptionEnabled $false
Add-ADFineGrainedPasswordPolicySubject -Identity "PSO-Admins" -Subjects "GG-Tier-Admins"
Get-ADUserResultantPasswordPolicy -Identity adm-priya.nair
Get-ADUserResultantPasswordPolicy -Identity priya.nair
```

Validated in both directions: the admin account `adm-priya.nair` resolves to `PSO-Admins`, and the same person's everyday account `priya.nair` returns nothing, so the domain default applies to it.

![PSO-Admins resultant policy](02-pso-admins-resultant.png)

## Step 3: Hardening GPO via PowerShell

```powershell
$gpo = "SEC-Server-Hardening"
New-GPO -Name $gpo | New-GPLink -Target "DC=lab,DC=local"
Set-GPRegistryValue -Name $gpo -Key "HKLM\Software\Policies\Microsoft\Windows NT\DNSClient" `
 -ValueName "EnableMulticast" -Type DWord -Value 0
Set-GPRegistryValue -Name $gpo -Key "HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" `
 -ValueName "EnableScriptBlockLogging" -Type DWord -Value 1
Set-GPRegistryValue -Name $gpo -Key "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" `
 -ValueName "ProcessCreationIncludeCmdLine_Enabled" -Type DWord -Value 1
Set-GPRegistryValue -Name $gpo -Key "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" `
 -ValueName "SCENoApplyLegacyAuditPolicy" -Type DWord -Value 1
```

I verified the link and all four values with `Get-GPInheritance` and `Get-GPRegistryValue`. That check isn't in the lab guide.

![GPO link and registry values](03-gpo-linked-registry-values.png)

## Step 4: Advanced Audit Policy (GPMC)

Configured under *Computer Configuration → Policies → Windows Settings → Security Settings → Advanced Audit Policy Configuration → Audit Policies*.

| Before | After |
|---|---|
| ![Audit policy before](04-audit-policy-before.png) | ![Audit policy after](05-audit-policy-after.png) |

## Step 5: Apply and verify on both machines

```powershell
gpupdate /force
gpresult /r /scope computer
auditpol /get /subcategory:"Credential Validation,Kerberos Authentication Service,User Account Management,Security Group Management,Logon,Account Lockout,Process Creation,Audit Policy Change"
Get-ItemProperty "HKLM:\Software\Policies\Microsoft\Windows NT\DNSClient" | Select-Object EnableMulticast
Get-ItemProperty "HKLM:\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" | Select-Object EnableScriptBlockLogging
```

**dc01:** the GPO is applied with Default Domain Controllers Policy and Default Domain Policy. All 8 subcategories are active, LLMNR is off, script block logging is on, and the domain password policy still reads 14 / 24 / 5 / 365 after `gpupdate /force`.

![dc01 gpresult](06-dc01-gpresult.png)
![dc01 auditpol and registry](07-dc01-auditpol-registry.png)

**srv01:** the GPO is applied with Default Domain Policy, and the results match dc01.

![srv01 gpresult](08-srv01-gpresult.png)
![srv01 auditpol and registry](09-srv01-auditpol-registry.png)

## Step 6: Export audit evidence

```powershell
Get-GPOReport -Name "SEC-Server-Hardening" -ReportType Html -Path "C:\Lab\gpo-report.html"
```

The full report is [`gpo-report.html`](gpo-report.html). Download it to view; GitHub shows HTML files as source code.

![GPO report export](10-gpo-report-export.png)
![GPO report part 1](11-gpo-report-1.png)
![GPO report part 2](12-gpo-report-2.png)

---

## Challenges and how I resolved them

1. **I checked whether the password policy would persist instead of assuming it.** `Set-ADDefaultDomainPasswordPolicy` writes to the domain object directly, and the Default Domain Policy GPO also defines account policies. I re-checked after `gpupdate /force`, and the values held.
2. **Failed RDP login after enabling lockout.** My first attempts to RDP into srv01 failed. Before retrying, I checked `Search-ADAccount -LockedOut` (no accounts were locked) and the account's `badPwdCount` (1). The root cause was a username field containing only `LAB\`. I logged in as the member server's local admin, so the new 5-attempt lockout threshold was never reached.
3. **Tiering held.** The help desk admin account `adm-priya.nair` could RDP to srv01 but lacked local admin rights to run `auditpol` or `gpresult`, which is the least-privilege design from Lab 2 working as intended.
4. **GPMC warned that "Audit: Force audit policy subcategory settings" must be enabled.** It was already set through `SCENoApplyLegacyAuditPolicy`, and `auditpol` confirmed the advanced policy was in effect. Because it was set as a raw registry value, the editor didn't recognize it, and the GPO report lists it under *Extra Registry Settings*. The other three values appear under their Administrative Templates names. **Improvement:** set it through *Security Options* instead.
5. **Multi-line paste over RDP sometimes dropped the last line,** and one re-paste got appended to a waiting command, which caused a `Select-Object` positional-parameter error. Fix: paste smaller blocks ending with a blank line, and confirm the last command ran.

## Observations

- `SEC-Server-Hardening` is linked at the **domain root**, so despite its name it applies to the domain controller and every member server.
- `PSO-Admins` covers `GG-Tier-Admins` only, so the built-in domain admin account `labadmin` is **not** covered. That gap is carried into Lab 5 as a documented risk acceptance with compensating controls.

## Compliance mapping

| Control implemented | Framework references |
|---|---|
| Password length, history, complexity; lockout | NIST 800-53 IA-5, AC-7 · CIS Windows Server 2022 Benchmark Section 1 |
| Stricter admin password policy | NIST IA-5, AC-6 · CIS Controls v8 Control 5 |
| Advanced audit policy | NIST AU-2, AU-12 · CIS Benchmark Section 17 · CIS Controls v8 Control 8 |
| LLMNR disabled, script block logging | NIST CM-6, CM-7 · CIS Benchmark Section 18 |

## Summary

Hardened an Active Directory domain through Group Policy: enforced domain password and lockout policy, applied a stricter fine-grained policy to tiered admin accounts, disabled LLMNR, enabled PowerShell script block logging and command-line process auditing, and configured advanced audit policy. Each control is mapped to the CIS Windows Server Benchmark and NIST 800-53, verified on both the domain controller and the member server, and documented with an exported GPO report as audit evidence.

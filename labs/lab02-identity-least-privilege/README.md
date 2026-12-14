# Lab 2 — OUs, Users, and Groups with PowerShell (Least Privilege + Admin Tiering)

**Objective:** Build an Active Directory OU structure, bulk-provision users from a CSV with a reusable script, assign role-based groups, create a separate tiered admin account, and delegate help desk password-reset rights without Domain Admin — then prove the restriction works.

**Environment:** Azure (`westus2`) · Windows Server 2022 · domain `lab.local` (`LAB`) · `dc01` (domain controller + DNS) and `srv01` (member server) · ActiveDirectory PowerShell module, PowerShell ISE, `dsacls`

---

## Summary

> Built an Active Directory identity model using PowerShell automation: a CSV-driven, idempotent bulk user provisioning script, role-based security groups, separate tiered admin accounts, and delegated help desk password-reset rights scoped to a single OU — validated with a positive and negative access test rather than assumed.

---

## What I built

| Component | Details |
|---|---|
| OU structure | `LabCorp` → `Users`, `Groups`, `Admins`, `Servers`, `ServiceAccounts` |
| User provisioning | `C:\Lab\users.csv` + `New-LabUsers.ps1` — 5 users created; re-run skips existing accounts (idempotent) |
| Role-based groups | `GG-SOC-Analysts`, `GG-HelpDesk`, `GG-Finance`, `GG-HelpDesk-Admins`, `GG-Tier-Admins` (global security groups) |
| Admin tiering | `adm-priya.nair` in `OU=Admins`, member of `GG-HelpDesk-Admins` + `GG-Tier-Admins`; everyday account `priya.nair` stays in `OU=Users` with only `GG-HelpDesk` |
| Delegation | `dsacls` on `OU=Users,OU=LabCorp`: Reset Password, write `pwdLastSet`, write `lockoutTime` — granted to `GG-HelpDesk-Admins`, inherited by user objects only |
| Server placement | Moved `srv01` from the default `CN=Computers` container into `OU=Servers` so GPOs can target it (beyond the guide) |

---

## Steps

### 1. OU structure
```powershell
$base = "DC=lab,DC=local"
New-ADOrganizationalUnit -Name "LabCorp" -Path $base
"Users","Groups","Admins","Servers","ServiceAccounts" | ForEach-Object {
    New-ADOrganizationalUnit -Name $_ -Path "OU=LabCorp,$base"
}
```
`OU=Users,OU=LabCorp` is deliberately separate from the built-in `CN=Users` container. Containers can't have GPOs linked to them; OUs can, and OUs are the unit for scoped delegation.

![OU structure](screenshots/01-ou-structure.png)

### 2–3. CSV-driven, idempotent bulk user provisioning
The CSV was created with a PowerShell here-string rather than Notepad to avoid a hidden `.txt` extension.

```powershell
param([string]$CsvPath = "C:\Lab\users.csv")

$ou = "OU=Users,OU=LabCorp,DC=lab,DC=local"
$pw = Read-Host -AsSecureString "Initial password for all users"

Import-Csv $CsvPath | ForEach-Object {
    if (Get-ADUser -Filter "SamAccountName -eq '$($_.Sam)'") {
        Write-Host "Skipping $($_.Sam) - already exists"
        return
    }
    New-ADUser -Name "$($_.FirstName) $($_.LastName)" `
        -GivenName $_.FirstName -Surname $_.LastName `
        -SamAccountName $_.Sam -UserPrincipalName "$($_.Sam)@lab.local" `
        -Department $_.Department -Title $_.Title -Path $ou `
        -AccountPassword $pw -Enabled $true -ChangePasswordAtLogon $true
    Write-Host "Created $($_.Sam)"
}
```
First run created all five users; a second run skipped all five — the script is safe to re-run.

![Bulk user script, run twice, plus verification](screenshots/02-bulk-users-idempotent.png)

### 4. Role-based groups
```powershell
$g = "OU=Groups,OU=LabCorp,DC=lab,DC=local"
"GG-SOC-Analysts","GG-HelpDesk","GG-Finance","GG-HelpDesk-Admins","GG-Tier-Admins" | ForEach-Object {
    New-ADGroup -Name $_ -GroupScope Global -GroupCategory Security -Path $g
}
Add-ADGroupMember -Identity "GG-SOC-Analysts" -Members dana.alvarez, marcus.webb
Add-ADGroupMember -Identity "GG-HelpDesk"     -Members priya.nair
Add-ADGroupMember -Identity "GG-Finance"      -Members tom.okafor
```

![Group membership](screenshots/03-groups.png)

### 5. Admin tiering — separate admin account
```powershell
New-ADUser -Name "ADM Priya Nair" -SamAccountName adm-priya.nair `
    -UserPrincipalName adm-priya.nair@lab.local `
    -Path "OU=Admins,OU=LabCorp,DC=lab,DC=local" `
    -AccountPassword (Read-Host -AsSecureString "adm-priya password") -Enabled $true
Add-ADGroupMember -Identity "GG-HelpDesk-Admins" -Members adm-priya.nair
Add-ADGroupMember -Identity "GG-Tier-Admins"      -Members adm-priya.nair
```
Priya uses `priya.nair` for everyday work and `adm-priya.nair` only for admin tasks. If her everyday account is phished, the attacker gets no admin rights — the core idea behind privileged access management (PAM).

![Everyday vs. admin account](screenshots/04-admin-tiering.png)

### 6. Delegate password reset + unlock (not Domain Admin)
```powershell
$ouUsers = "OU=Users,OU=LabCorp,DC=lab,DC=local"
dsacls $ouUsers /I:S /G "LAB\GG-HelpDesk-Admins:CA;Reset Password;user"
dsacls $ouUsers /I:S /G "LAB\GG-HelpDesk-Admins:WP;pwdLastSet;user"
dsacls $ouUsers /I:S /G "LAB\GG-HelpDesk-Admins:WP;lockoutTime;user"
```
`/I:S` applies the permissions to objects inside the OU only (not the OU itself), and `;user` limits them to user objects.

![Delegated permissions](screenshots/05-delegation.png)

### 7. Validate the control (don't assume it)
On `srv01` (as `LAB\labadmin`): allowed `adm-priya.nair` to RDP in and installed the AD PowerShell module.

![srv01 setup](screenshots/06-srv01-setup.png)

Then, signed in to `srv01` as `LAB\adm-priya.nair` in a **non-elevated** PowerShell session:

- **Reset `tom.okafor`** (inside the delegated OU) → **succeeded**
- **Reset `labadmin`** (outside the delegation) → **`Access is denied`** (`UnauthorizedAccessException`)

![Positive and negative access test](screenshots/07-access-test.png)

Finally, confirmed `Domain Admins` still contains only `labadmin` — the help desk admin does her job without Domain Admin.

![Delegation and clean Domain Admins](screenshots/08-domain-admins-clean.png)

![srv01 in OU=Servers](screenshots/09-srv01-servers-ou.png)

---

## Challenges and fixes

**1. Azure capacity and quota failures on startup**
- `az vm start` failed with `AllocationFailed` for both VMs (no capacity for `Standard_D2as_v4` in `westus2`); a retry ~15 minutes later also failed. A deallocated VM releases its hardware, so every start has to get capacity again — the trade-off for not paying while it's stopped.
- Resizing to `Standard_D2ads_v5` was blocked: the subscription's vCPU quota for that family was **0**.
- `Standard_B2ms` and `Standard_B2s` had quota but failed with `SkuNotAvailable` (capacity restrictions).
- **Fix:** listed every VM family with available quota (`az vm list-usage`), then filtered for sizes that (a) have a local temp disk — required when resizing from a size that has one, (b) use the SCSI disk controller rather than NVMe-only, and (c) support the existing disk type. Resized both VMs to **`Standard_D2ds_v4`**, which started successfully and kept its IPs.
- **Lesson:** a size appearing in `az vm list-vm-resize-options` doesn't mean you can use it. Region capacity and subscription quota are separate checks.

**2. JMESPath type error in the quota query**
`az vm list-usage` returns `limit` as a string, so `[?limit>\`0\`]` crashed. Fixed with `[?limit!='0']`.

**3. A "deallocated" VM came back running**
After resizing, `srv01` reported a blank power state, then `VM running` — though it hadn't been started. Confirmed with `az vm get-instance-view` and deallocated it. **Lesson:** verify VM state after configuration changes instead of assuming it.

**4. `dcdiag` SystemLog failure on every start**
`dcdiag /q` failed only the `SystemLog` test, on volmgr Event 46 ("Crash dump initialization failed"), at every boot after deallocation. Confirmed the page file is at `D:\pagefile.sys` — the Azure temp disk, which is recreated on each deallocate/start, so crash-dump setup runs before the page file exists. All AD tests passed. Documented and accepted as benign for the lab.

**5. Operator errors caught by verification**
- Ran the health check in PowerShell on my laptop instead of inside the RDP session. **Lesson:** run `hostname` first in any new window.
- A pasted block landed on the same line as `dcdiag`, so `$base` was never set and every `New-ADOrganizationalUnit` failed with "bad syntax." Nothing was created; re-ran in separate pastes.
- Twice, the last line of a multi-line paste didn't run (a group membership and the `lockoutTime` ACE). Both were caught by the verify step that follows each change.
- A double paste (right-click and Ctrl+V both paste in the console) entered the wrong password length for the admin account. Caught by counting the masked characters; reset with `Set-ADAccountPassword -Reset` and confirmed with an RDP login.

---

## Interview talking points
- **OU vs. container:** you can link GPOs and scope delegation to OUs, not to built-in containers like `CN=Users` and `CN=Computers`.
- **Admin tiering:** separate everyday and admin accounts limit the blast radius of a phished account — the concept behind PAM tools like CyberArk.
- **Delegation over Domain Admin:** help desk gets exactly the rights it needs (reset, force change, unlock) on exactly the users it supports.
- **Validate controls:** a positive *and* negative test proves the boundary; checking `Domain Admins` proves no privilege creep.
- **Cloud cost vs. availability:** deallocating saves money but gives up guaranteed capacity; diagnosing capacity vs. quota is a real operations skill.

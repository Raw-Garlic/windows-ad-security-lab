# Lab 1: Build the Domain

**Goal:** Deploy a Windows Server 2022 domain controller and a member server in Azure, lock down remote access, promote the DC, and join the member server to the domain. Every later lab builds on this environment.

**Completed:** November 25, 2026 · **Time:** ~3.5 hours across three sessions (guide estimate: 3–4 hours)
**Tools:** Azure CLI, Remote Desktop, Windows PowerShell, ActiveDirectory module, dcdiag

---

## Architecture

```
                    Internet
                       │
        RDP (TCP 3389) allowed from ONE trusted IP only (/32)
                       │
   ┌───────────────────┴───────────────────┐
   │  Azure VNet  dc01VNET  10.0.0.0/16    │
   │  Subnet      dc01Subnet 10.0.0.0/24   │
   │  VNet DNS  → 10.0.0.4 (dc01)          │
   │                                       │
   │   ┌──────────────┐  ┌──────────────┐  │
   │   │ dc01         │  │ srv01        │  │
   │   │ 10.0.0.4     │  │ 10.0.0.5     │  │
   │   │ DC + DNS     │◄─┤ member server│  │
   │   │ lab.local    │  │ DNS → dc01   │  │
   │   └──────────────┘  └──────────────┘  │
   │   NSG: dc01NSG       NSG: srv01NSG    │
   └───────────────────────────────────────┘
```

| Component | Configuration |
|---|---|
| Domain / NetBIOS | `lab.local` / `LAB` |
| Domain functional level | Windows2016Domain (the highest level available; there are no separate 2019/2022 levels) |
| VM size | Standard_D2as_v4 (2 vCPU, 8 GB), Standard SSD |
| Image | `MicrosoftWindowsServer:windowsserver2022:2022-datacenter-azure-edition` |
| Region | West US 2 |

---

## What I Built

| Step | Action | Result |
|---|---|---|
| 1 | Created resource group and `dc01` with the Azure CLI | VM running, private IP 10.0.0.4 |
| 2 | Restricted the `rdp` NSG rule from `*` (entire internet) to a single trusted IP `/32` | RDP exposure reduced to one source address |
| 3 | Set dc01's private IP allocation to **Static** on the Azure NIC | DC keeps a fixed address; every domain member depends on it for DNS |
| 4 | Installed AD DS and promoted dc01 with `Install-ADDSForest` (with integrated DNS) | New forest `lab.local`; dc01 is the PDC emulator |
| 5 | Pointed the VNet's DNS servers at 10.0.0.4 | All VMs in the network resolve the domain through dc01 |
| 6 | Created `srv01` in the same subnet with a separate local admin account, then locked its NSG the same way | Member server at 10.0.0.5, RDP restricted |
| 7 | Verified name resolution (`Resolve-DnsName lab.local` → 10.0.0.4), then joined srv01 with `Add-Computer` using domain admin credentials | srv01 joined `lab.local` |
| 8 | Verified with `Get-ADDomain`, `Get-ADComputer`, and `dcdiag` | Both computers in AD; DC health tests pass (see challenge #9) |

### Key commands

```powershell
# Promote the domain controller (run on dc01)
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
Install-ADDSForest -DomainName "lab.local" -DomainNetbiosName "LAB" -InstallDns -Force

# Join the member server (run on srv01)
Resolve-DnsName lab.local
Add-Computer -DomainName "lab.local" -Credential LAB\labadmin -Restart

# Verify (run on dc01)
Get-ADDomain | Select-Object DNSRoot, DomainMode, PDCEmulator
Get-ADComputer -Filter * | Select-Object Name, DNSHostName
dcdiag /q
```

```bash
# Restrict RDP to a single trusted source (Azure CLI)
az network nsg rule update --resource-group rg-ad-lab --nsg-name dc01NSG \
  --name rdp --source-address-prefixes <TRUSTED-IP>/32
```

---

## Evidence

| Screenshot | Shows |
|---|---|
| `screenshots/lab01-step2-nsg-before.png` | dc01 RDP rule open to `*` (any source) |
| `screenshots/lab01-step2-nsg-after.png` | dc01 RDP rule restricted to a single `/32` (IP redacted) |
| `screenshots/lab01-step4-adds-install.png` | AD DS role installed: Success True |
| `screenshots/lab01-step4-get-addomain.png` | Forest `lab.local` created, dc01 is PDC emulator |
| `screenshots/lab01-step6-srv01-nsg-before.png` | srv01 RDP rule open to `*` |
| `screenshots/lab01-step6-srv01-nsg-after.png` | srv01 RDP rule restricted (IP redacted) |
| `screenshots/lab01-step7-resolve-dns.png` | srv01 resolves `lab.local` to 10.0.0.4 through dc01 |
| `screenshots/lab01-step8-verification.png` | Domain info, both computers in AD, dcdiag result and clean re-run |

---

## Challenges and How I Solved Them

Most of this lab's value came from problems the guide didn't anticipate.

**1. Stale CLI session hid a disabled subscription.** `az account show` reported the subscription as *Enabled*, but the first real API call failed with an expired refresh token (AADSTS700082). After a fresh sign-in, the live state was **Disabled**: the free trial had lapsed. The "Enabled" status was cached locally. *Fix:* re-authenticated and reactivated the subscription as pay-as-you-go, then verified with `az account list --refresh`. *Lesson:* a cached status isn't proof of live state; confirm with a call that actually hits the service.

**2. MFA blocked CLI sign-in (AADSTS50076).** A plain `az login` authenticated but couldn't reach the tenant, because Azure management access requires MFA. *Fix:* `az login --tenant <tenant-id>` to trigger the MFA prompt.

**3. Shell syntax mismatch.** The guide's multi-line commands use Bash `\` continuation. My local terminal was Command Prompt, where neither `\` nor PowerShell's backtick continues a line, so each line ran as a separate broken command. *Fix:* ran commands as single lines, which work in any shell.

**4. VM size out of capacity (`SkuNotAvailable`).** Standard_B2s, and later B2ms, were capacity-restricted in West US 2. In West US 3, every B-series v1 size showed `NotAvailableForSubscription`. This is consistent with Microsoft's announced retirement of B-series v1 and the capacity restrictions placed on it.

**5. Zero quota on the replacement family (`QuotaExceeded`).** The B-series v2 families (Bsv2 Intel, Basv2 AMD) had a 0-vCPU quota in both regions, and a quota increase request wasn't auto-approved. *Fix:* queried every VM family with nonzero quota:
```bash
az vm list-usage --location westus2 --query "[?limit!='0'].{Family:localName, Used:currentValue, Limit:limit}" -o table
```
(The `limit` field is returned as a string, so a numeric `>` filter errors out.) DASv4 had 10 vCPUs available, so I deployed **Standard_D2as_v4**. I chose it over newer v6/v7 sizes to avoid their NVMe disk-controller requirements.

**6. Deprecated Marketplace image.** The CLI warned that the `Win2022Datacenter` image would be blocked after February 1, 2027. Research showed the deprecation targets the *legacy* Windows Server 2022 Marketplace offer, whose images shipped with .NET 6. Existing VMs keep running, but new deploys and reimages from that image get blocked. *Fix:* deployed from the new `windowsserver2022` offer, which cleared the warning.

**7. DSRM password rejected at the promotion pre-check.** The masked `Read-Host -AsSecureString` prompt showed a single asterisk: the paste into the RDP session delivered only one character, so the password failed complexity. The pre-check stops before making any changes. *Fix:* re-ran `Install-ADDSForest` without `-SafeModeAdministratorPassword`, so the cmdlet prompts twice with confirmation. *Lesson:* count the masked characters on a secure prompt.

**8. Promotion warnings reviewed, not ignored.** "No static IP on the adapter" is expected in Azure: the static IP belongs on the Azure NIC (Step 3), and the guest OS adapter should stay on DHCP. The DNS delegation warning is normal for a new forest with no parent zone.

**9. `dcdiag` reported `failed test SystemLog`.** The flagged event was volmgr **Event ID 46, "Crash dump initialization failed!"**, logged at boot when the VM started from deallocation. It relates to crash-dump/paging-file configuration, not Active Directory, and Microsoft's KB 2756313 says it can be ignored when no dump file is configured. The SystemLog test fails on any recent System-log error. *Verification:* `dcdiag /q /skip:SystemLog` returned no output, so all other DC health tests passed. *Lesson:* read the underlying event before treating a failed test as a domain problem.

---

## Security Decisions

| Decision | Why | Control mapping |
|---|---|---|
| RDP restricted to one `/32` source on both NSGs, applied right after each VM was created | Port 3389 open to the internet is one of the most scanned and brute-forced services | NIST SC-7 (Boundary Protection), AC-17 (Remote Access); CIS Control 12 |
| Separate passwords for the domain admin, DSRM, and srv01 local admin, stored in a password manager | Compromising one credential doesn't expose the others | NIST IA-5 (Authenticator Management); CIS Control 5 |
| Domain join authorized with domain credentials, not the server's local account | Joining a machine to the domain is a privileged action | NIST AC-6 (Least Privilege) |
| Network discovery declined on both servers | Don't enable services that aren't needed | NIST CM-7 (Least Functionality); CIS Control 4 |
| Static DC IP set at the Azure NIC, VNet DNS pointed at the DC | Reliable name resolution for every domain member | NIST CM-6 (Configuration Settings) |
| VMs deallocated between sessions | Cost control; also reduces the time servers are reachable | Operational practice |
| No credentials, IPs, or subscription IDs in this repo; screenshots redacted | Public portfolio hygiene | Operational practice |

### What I'd do differently in production
- **Domain name:** `.local` is fine for a lab, but production domains should use a subdomain of a domain the organization owns (for example `ad.company.com`) to avoid DNS conflicts.
- **No public RDP at all:** use Azure Bastion or a VPN, with just-in-time access, instead of a public IP plus NSG allowlist.
- **RDP certificates:** the self-signed certificate warning would be removed by issuing RDP certificates from an internal CA (AD Certificate Services), so users aren't trained to click through certificate warnings.
- **At least two domain controllers** for redundancy.

---

## Next

**[Lab 2: Identity & Least Privilege](../lab02-identity-least-privilege/)**: OU structure, CSV-driven bulk user creation, role-based groups, admin tiering, and delegated help desk rights.

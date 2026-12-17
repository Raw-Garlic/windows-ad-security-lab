<#
.SYNOPSIS
    Lab 4 hunt queries: password spray, brute-force lockout, and privileged account changes.
.DESCRIPTION
    Read-only. Run in an elevated PowerShell session (reading the Security log requires admin).
    Sections 1-5 run on the domain controller (dc01). Section 6 runs on the source host (srv01).
    Field indexes were verified against raw events in this lab; confirm them in your own
    environment with:  (Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625} -MaxEvents 1).Properties
#>

$Hours = 2   # look-back window; widen if the activity is older

# --- 1. Which failure event IDs fired? (dc01) ---------------------------------
# 4771 = Kerberos pre-auth failure, 4625 = logon failure, 4776 = NTLM credential validation
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625,4771,4776; StartTime=(Get-Date).AddHours(-$Hours)} |
    Group-Object Id | Select-Object Name, Count

# 4776 by status: 0xC000006A = bad password, 0x0 = success (separates attack from normal logons)
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4776; StartTime=(Get-Date).AddHours(-$Hours)} |
    Select-Object TimeCreated,
        @{n='User';e={$_.Properties[1].Value}},
        @{n='Workstation';e={$_.Properties[2].Value}},
        @{n='Status';e={'0x{0:X}' -f $_.Properties[3].Value}} |
    Format-Table -AutoSize

# --- 2. NTLM spray detection (4625) -------------------------------------------
$fails = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddHours(-$Hours)} |
    ForEach-Object { [pscustomobject]@{
        Time     = $_.TimeCreated
        User     = $_.Properties[5].Value    # TargetUserName
        SourceIP = $_.Properties[19].Value   # IpAddress
    } }
$fails | Format-Table -AutoSize

# One source failing against 4+ distinct users = spray
$fails | Group-Object SourceIP | Where-Object { ($_.Group.User | Select-Object -Unique).Count -ge 4 } |
    Select-Object @{n='SourceIP';e={$_.Name}}, @{n='Attempts';e={$_.Count}},
                  @{n='DistinctUsers';e={($_.Group.User | Select-Object -Unique).Count}}

# --- 3. Kerberos spray detection (4771) ---------------------------------------
# Status 0x18 = bad password; 0x12 = account locked/revoked (DC no longer checks the password)
$krb = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4771; StartTime=(Get-Date).AddHours(-$Hours)} |
    ForEach-Object { [pscustomobject]@{
        Time     = $_.TimeCreated
        User     = $_.Properties[0].Value    # TargetUserName
        Status   = '0x{0:X}' -f $_.Properties[4].Value
        SourceIP = $_.Properties[6].Value    # IpAddress (shows as ::ffff:x.x.x.x)
    } }
$krb | Format-Table -AutoSize

# Limitation: no time window, so a brute force from the same source merges into the count.
$krb | Group-Object SourceIP | Where-Object { ($_.Group.User | Select-Object -Unique).Count -ge 4 } |
    Select-Object @{n='SourceIP';e={$_.Name}}, @{n='Attempts';e={$_.Count}},
                  @{n='DistinctUsers';e={($_.Group.User | Select-Object -Unique).Count}}

# --- 4. Lockouts (4740) and unlocks (4767) -------------------------------------
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4740} |
    Select-Object TimeCreated, @{n='LockedUser';e={$_.Properties[0].Value}},
                               @{n='CallerComputer';e={$_.Properties[1].Value}}

Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4767} |
    Select-Object TimeCreated, @{n='UnlockedUser';e={$_.Properties[0].Value}},
                               @{n='UnlockedBy';e={$_.Properties[4].Value}}

# --- 5. Account creation (4720) and global group membership adds (4728) -------
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4720} |
    Select-Object TimeCreated, @{n='NewAccount';e={$_.Properties[0].Value}},
                               @{n='CreatedBy';e={$_.Properties[4].Value}}

Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4728} |
    Select-Object TimeCreated, @{n='Group';e={$_.Properties[2].Value}},
                               @{n='MemberAdded';e={$_.Properties[0].Value}},
                               @{n='AddedBy';e={$_.Properties[6].Value}}

# --- 6. Attribution on the source host (run on srv01) -------------------------
# Requires "Include command line in process creation events" (Lab 3 GPO).
# Note: this output can contain plaintext passwords typed on the command line.
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688; StartTime=(Get-Date).AddHours(-3)} |
    Where-Object { $_.Properties[8].Value -like '*/user:*' } |
    Select-Object TimeCreated,
        @{n='User';e={$_.Properties[1].Value}},
        @{n='Process';e={Split-Path $_.Properties[5].Value -Leaf}},
        @{n='CommandLine';e={$_.Properties[8].Value}} |
    Format-Table -AutoSize -Wrap

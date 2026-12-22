<#
.SYNOPSIS
    Audits enabled AD user accounts for common security misconfigurations.
.DESCRIPTION
    Read-only. Reports findings to the console and a CSV; it never changes an account.
    Remediation is a separate, reviewed, manual step.
.PARAMETER StaleDays
    Accounts with no logon in this many days (or no logon ever) are flagged as stale.
.PARAMETER CsvPath
    Where to save the CSV report.
.EXAMPLE
    C:\Lab\Invoke-ADSecurityAudit.ps1 -StaleDays 90 -CsvPath C:\Lab\before.csv
#>
param(
    [int]$StaleDays = 90,
    [string]$CsvPath = "C:\Lab\ad_audit_report.csv"
)

Import-Module ActiveDirectory

# Create the output folder if the path includes one that does not exist yet
$folder = Split-Path $CsvPath
if ($folder) { New-Item -ItemType Directory -Path $folder -Force | Out-Null }

$cutoff = (Get-Date).AddDays(-$StaleDays)

# Everyone who holds privileged rights, including through nested groups
$privGroups = "Domain Admins","Enterprise Admins","Schema Admins","Administrators"
$privMembers = foreach ($g in $privGroups) {
    Get-ADGroupMember -Identity $g -Recursive |
        Where-Object objectClass -eq 'user' |
        Select-Object -ExpandProperty SamAccountName
}
$privMembers = $privMembers | Sort-Object -Unique

$props = 'LastLogonDate','PasswordNeverExpires','PasswordNotRequired',
         'ServicePrincipalName','PasswordLastSet'

$results = Get-ADUser -Filter 'Enabled -eq $true' -Properties $props | ForEach-Object {
    $flags = @()
    if ($null -eq $_.LastLogonDate -or $_.LastLogonDate -lt $cutoff) { $flags += "STALE OR NEVER USED" }
    if ($_.PasswordNeverExpires) { $flags += "PASSWORD NEVER EXPIRES" }
    if ($_.PasswordNotRequired)  { $flags += "PASSWORD NOT REQUIRED" }
    if ($_.ServicePrincipalName) { $flags += "HAS SPN (KERBEROASTABLE)" }

    $isPriv = $privMembers -contains $_.SamAccountName
    if ($isPriv -and $_.SamAccountName -notlike 'adm-*') {
        $flags += "PRIVILEGED - NOT A TIERED ADMIN ACCOUNT"
    }

    [pscustomobject]@{
        User            = $_.SamAccountName
        Privileged      = $isPriv
        LastLogon       = $_.LastLogonDate
        PasswordLastSet = $_.PasswordLastSet
        Findings        = if ($flags) { $flags -join '; ' } else { 'OK' }
    }
}

$results | Sort-Object Privileged -Descending | Format-Table -AutoSize -Wrap
$results | Export-Csv -Path $CsvPath -NoTypeInformation

# Count by finding type, so a before/after comparison shows what changed
$all = @($results | Where-Object Findings -ne 'OK' | ForEach-Object { $_.Findings -split '; ' })
$all | Group-Object | Sort-Object Name | Select-Object Count, Name | Format-Table -AutoSize

$flagged = @($results | Where-Object Findings -ne 'OK').Count
Write-Host "$flagged of $(@($results).Count) enabled accounts have findings ($($all.Count) findings total). Report saved to $CsvPath"

# Microsoft Sentinel KQL Queries

KQL used in the Sentinel section of [Lab 4](README.md). Every query was run against live events from `dc01`, collected with the Windows Security Events via AMA connector (All Security Events).

Widen `ago(1h)` if the activity is older. Check field names and values against your own raw events before relying on them.

## 1. Confirm that logs are arriving

Run this before simulating anything, to get a baseline.

```kusto
SecurityEvent
| where TimeGenerated > ago(1h)
| summarize Events = count(), Latest = max(TimeGenerated) by Computer, EventID
| order by Events desc
```

## 2. Look at the raw failures

Shows which events each protocol produces and which fields are filled in.

```kusto
SecurityEvent
| where TimeGenerated > ago(30m)
| where EventID in (4625, 4771, 4776)
| project TimeGenerated, EventID, TargetUserName, TargetAccount, IpAddress, Status, SubStatus
| order by TimeGenerated asc
```

## 3. Password spray: starting query (4625 only)

Found **5 of 10** attempts. It misses Kerberos failures, which log as 4771.

```kusto
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 4625
| summarize Attempts = count(), DistinctUsers = dcount(TargetUserName) by IpAddress, bin(TimeGenerated, 10m)
| where DistinctUsers >= 4
```

## 4. Password spray: improved query (4771 + 4625)

Found **10 of 10** attempts.

```kusto
SecurityEvent
| where TimeGenerated > ago(1h)
| where (EventID == 4625 and SubStatus =~ "0xc000006a") or (EventID == 4771 and Status =~ "0x18")
| extend SourceIP = replace_string(IpAddress, "::ffff:", "")
| summarize Attempts = count(), DistinctUsers = dcount(TargetUserName), Users = make_set(TargetUserName), EventIDs = make_set(EventID), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by SourceIP
| where DistinctUsers >= 4
```

What changed:

- **Added 4771 `0x18`** (Kerberos, bad password) alongside 4625 `0xc000006a` (NTLM, bad password).
- **Stripped `::ffff:`** so the same source isn't counted as two.
- **Left out 4776**, which had no source IP and duplicated the 4625s.
- **Dropped the 10-minute bins**, so a spray that crosses a bin boundary isn't split.

## 5. Lockout and unlock timeline

`0x18` is a bad password and `0x12` means the account is locked. For 4740, `TargetDomainName` holds the computer the lockout came from.

```kusto
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID in (4771, 4740, 4767) and TargetUserName =~ "tom.okafor"
| project TimeGenerated, EventID, Activity, TargetUserName, SubjectUserName, TargetDomainName, Status
| order by TimeGenerated asc
```

## 6. Member added to a privileged group

```kusto
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID in (4728, 4732, 4756)
| where TargetUserName in ("Domain Admins", "Enterprise Admins", "Administrators")
| project TimeGenerated, EventID, SubjectAccount, MemberName, TargetUserName
```

## 7. Scheduled analytics rule

Query 4 without the `ago()` line, because the rule sets the time window.

```kusto
SecurityEvent
| where (EventID == 4625 and SubStatus =~ "0xc000006a") or (EventID == 4771 and Status =~ "0x18")
| extend SourceIP = replace_string(IpAddress, "::ffff:", "")
| summarize Attempts = count(), DistinctUsers = dcount(TargetUserName), Users = make_set(TargetUserName), EventIDs = make_set(EventID), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by SourceIP
| where DistinctUsers >= 4
```

| Setting | Value |
|---|---|
| Name | Password spray - one source, many accounts (Kerberos + NTLM) |
| Severity | Medium |
| MITRE ATT&CK | Credential Access, T1110.003 Password Spraying |
| Entity mapping | IP > Address > `SourceIP` |
| Run every | 10 minutes |
| Look back | 1 hour |
| Alert threshold | More than 0 results |
| Event grouping | All events into a single alert |
| Suppression | 1 hour after an alert |
| Create incidents | Enabled |

**Known limits:** a slow spray spread over more than an hour can stay under the threshold, a brute force from the same source is added to the attempt count, and a second spray during suppression won't raise a new alert.

## 8. Measure ingestion

```kusto
SecurityEvent
| summarize Events = count(), MB = round(sum(_BilledSize) / 1000000.0, 2)
```

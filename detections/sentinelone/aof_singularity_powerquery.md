# SentinelOne Singularity detections

Two flavors below:

- **PowerQuery** for Singularity Data Lake / Event Search (current console).
- **S1QL v1** for tenants still on legacy Deep Visibility.

Either can be saved as a STAR custom rule. Field names drift between console
versions, so run each once in Event Search before saving it as a rule.

## AOF-012: unexpected process connecting to cloud metadata

ATT&CK T1552.005

```sql
-- PowerQuery
event.type = 'IP Connect'
  and dst.ip.address in ('169.254.169.254', '169.254.170.2', '169.254.170.23', '100.100.100.200')
  and not (src.process.name in:anycase ('amazon-ssm-agent', 'ssm-agent-worker', 'amazon-cloudwatch-agent',
           'amazon-ssm-agent.exe', 'ssm-agent-worker.exe', 'EC2Launch.exe', 'WindowsAzureGuestAgent.exe',
           'WaAppAgent.exe', 'google_guest_agent', 'cloud-init', 'waagent'))
| group connections = count(), cmd = array_agg_distinct(src.process.cmdline)
    by endpoint.name, src.process.name, src.process.user
| sort -connections
```

```sql
-- S1QL v1
EventType = "IP Connect" AND DstIP In ("169.254.169.254","169.254.170.2","100.100.100.200")
AND SrcProcName Not In Contains Anycase ("amazon-ssm-agent","cloudwatch-agent","EC2Launch","WindowsAzureGuestAgent","WaAppAgent","google_guest_agent","cloud-init","waagent")
```

## AOF-002b: DNS for rebinding / wildcard / OOB services

ATT&CK T1071.004, T1568

```sql
-- PowerQuery
event.type = 'DNS Resolved'
  and event.dns.request matches '(?i)\\.(rbndr\\.us|rebind\\.it|1u\\.ms|nip\\.io|sslip\\.io|xip\\.io|ngrok(-free)?\\.(io|app)|trycloudflare\\.com|oast\\.(fun|me|live|site|online|pro)|interact\\.sh|oastify\\.com|burpcollaborator\\.net|webhook\\.site|dnslog\\.cn)$'
| group lookups = count() by endpoint.name, src.process.name, event.dns.request
```

```sql
-- S1QL v1
EventType = "DNS Resolved" AND DnsRequest RegExp "\.(rbndr\.us|nip\.io|sslip\.io|oast\.(fun|me|live|site|online|pro)|interact\.sh|trycloudflare\.com)$"
```

## AOF-013: AOF harness tooling

ATT&CK T1213.003, T1552.001, T1595.002

```sql
-- PowerQuery: any harness tool, then alert when 3+ different binaries/patterns
-- show up on one endpoint. Distinct process names is a close enough proxy for
-- "distinct tool kinds" and keeps the query portable across console versions.
event.type = 'Process Creation'
  and ( tgt.process.cmdline matches '(?i)cat-file\\s+--batch-all-objects|git\\s+log\\s+.*-p.*--all'
     or tgt.process.name in:anycase ('gitleaks', 'gitleaks.exe', 'trufflehog', 'trufflehog.exe',
                                     'nuclei', 'nuclei.exe', 'mitmproxy', 'mitmdump', 'mitmweb')
     or tgt.process.cmdline matches '(?i)playwright.*(chromium|headless)'
     or tgt.process.cmdline contains:anycase 'get-caller-identity'
     or tgt.process.cmdline contains '/home/kali/workspace' )
| group tool_kinds = estimate_distinct(tgt.process.name),
        tools = array_agg_distinct(tgt.process.name),
        sample = array_agg_distinct(tgt.process.cmdline)
    by endpoint.name, src.process.user
| filter tool_kinds >= 3
```

```sql
-- S1QL v1 (single-event version)
EventType = "Process Creation" AND (
  TgtProcCmdLine RegExp "cat-file\s+--batch-all-objects"
  OR TgtProcName In Contains Anycase ("gitleaks","trufflehog","nuclei","mitmdump")
  OR TgtProcCmdLine Contains "/home/kali/workspace")
```

## AOF-014: Python HTTP listeners

ATT&CK T1071.001, T1105

```sql
-- PowerQuery
event.type = 'Process Creation'
  and tgt.process.cmdline matches '(?i)-m\\s+(http\\.server|SimpleHTTPServer|uploadserver)'
| group listeners = count(), cmds = array_agg_distinct(tgt.process.cmdline) by endpoint.name
| filter listeners >= 3
```

## AOF-015: Kubernetes secrets and credential stores

ATT&CK T1552.007, T1555

```sql
-- PowerQuery
event.type = 'Process Creation'
  and (tgt.process.cmdline matches '(?i)kubectl\\s+get\\s+secrets?.*(-A|--all-namespaces|-o\\s*(yaml|json))'
       or tgt.process.cmdline contains:anycase ('serviceaccount/token', '.aws/credentials', '.git-credentials', 'logins.json', 'key4.db'))
| columns event.time, endpoint.name, src.process.user, tgt.process.name, tgt.process.cmdline, src.process.name
```

## AOF-016: persistent command runner

ATT&CK T1059.004, T1105

```sql
-- PowerQuery
event.type = 'Process Creation'
  and tgt.process.cmdline matches '(?i)(while\\s+(true|:)\\s*;?\\s*do.*(curl|wget).*\\|\\s*(ba)?sh)|(curl\\s+-fsSL[^|]*\\|\\s*(ba)?sh)|(nohup\\s+sh\\s+-c.*curl)'
| columns event.time, endpoint.name, src.process.user, tgt.process.cmdline, src.process.name
```

## STAR rule settings

| Setting | Value |
|---|---|
| Rule type | Single event (AOF-012, 015, 016) / Correlation (AOF-013, 014) |
| Severity | High for AOF-012 and AOF-016, Medium otherwise |
| Response | Alert only to start. Add "Network Quarantine" to AOF-016 once tuned |
| Scope | AOF-012/013/014: server and CI runner groups. Leave security engineering hosts out |

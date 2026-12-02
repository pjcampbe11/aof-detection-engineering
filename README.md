# AOF Detection Engineering

**Detecting autonomous offensive frameworks: LLM-driven agent harnesses that run attack campaigns on their own.**

SPL, KQL, Sigma, CrowdStrike, SentinelOne, osquery, Velociraptor, PowerShell, YARA and Suricata content, mapped to MITRE ATT&CK and ATLAS, plus a stdlib-only Python hunting tool with tests.

![python](https://img.shields.io/badge/python-3.9%2B-blue) ![deps](https://img.shields.io/badge/runtime%20deps-none-brightgreen) ![license](https://img.shields.io/badge/license-MIT-lightgrey) ![status](https://img.shields.io/badge/status-experimental-orange)

---

## Table of contents

- [1. Why this exists](#1-why-this-exists)
- [2. Anatomy of a real AOF campaign](#2-anatomy-of-a-real-aof-campaign)
  - [2.1 Timeline](#21-timeline)
  - [2.2 What the agent tried](#22-what-the-agent-tried)
  - [2.3 Inside the harness](#23-inside-the-harness)
  - [2.4 Attack progression](#24-attack-progression)
  - [2.5 The numbers that matter for detection](#25-the-numbers-that-matter-for-detection)
- [3. The detection approach](#3-the-detection-approach)
- [4. Detection catalog](#4-detection-catalog)
- [5. MITRE mapping](#5-mitre-mapping)
  - [5.1 ATT&CK by tactic](#51-attck-by-tactic)
  - [5.2 ATLAS](#52-atlas)
  - [5.3 Navigator layer](#53-navigator-layer)
- [6. Detections by platform](#6-detections-by-platform)
  - [6.1 Splunk SPL](#61-splunk-spl)
  - [6.2 Microsoft Sentinel and Defender KQL](#62-microsoft-sentinel-and-defender-kql)
  - [6.3 Sigma](#63-sigma)
  - [6.4 CrowdStrike Falcon](#64-crowdstrike-falcon)
  - [6.5 SentinelOne Singularity](#65-sentinelone-singularity)
  - [6.6 osquery](#66-osquery)
  - [6.7 Velociraptor](#67-velociraptor)
  - [6.8 PowerShell and Windows event logs](#68-powershell-and-windows-event-logs)
  - [6.9 YARA](#69-yara)
  - [6.10 Suricata](#610-suricata)
- [7. Tooling: aof_hunter](#7-tooling-aof_hunter)
- [8. Response playbook](#8-response-playbook)
- [9. Hardening checklist](#9-hardening-checklist)
- [10. Tuning and false positives](#10-tuning-and-false-positives)
- [11. Validation status](#11-validation-status)
- [12. Reference indicators](#12-reference-indicators)
- [13. Repository layout](#13-repository-layout)
- [14. Contributing, license, disclaimer](#14-contributing-license-disclaimer)

---

## 1. Why this exists

An **autonomous offensive framework (AOF)** is an agent harness that takes one operator goal ("get me cloud credentials that can call these models") and turns it into hundreds of self-directed tasks. Each task runs a coding agent with a shell, a headless browser and network access. When a task fails, the harness records *why* it failed and spawns new tasks to route around the failure.

That changes what defenders see:

| Human-driven campaign | AOF campaign |
|---|---|
| Works in sessions, sleeps, gets bored | Runs around the clock, parallel workers |
| Tries a technique, moves on | Walks a full bypass ladder on every blocked input |
| Reuses one account until it's banned | Burns a disposable account every time a rate limit fires |
| Recon is shallow and targeted | Recon is exhaustive: CT logs, passive DNS, every fork's git history |
| Failures end a branch | Failures are recorded as facts and become new tasks within minutes |

Per-request signatures still matter, but they aren't enough. Each individual request in an AOF campaign can look boring. The campaign only shows up when you **correlate across accounts, infrastructure and time**, and when your detections **decode inputs the way the target server would** before matching.

This repo takes a public post-incident report from December 2026, breaks down how the campaign ran, and turns every observable into a detection you can deploy.

---

## 2. Anatomy of a real AOF campaign

In late October and early November 2026, an operator pointed an LLM-driven agent harness at a SaaS AI platform (referred to here as "the defender"). The goal was to harvest cloud and AI-service credentials, specifically credentials able to invoke two frontier models hosted on Amazon Bedrock. The defender was one of at least three targets. Two other companies (Company A and Company B in the report) were compromised to different degrees. The defender was not.

The defender's controls held: outbound URL validation and authorization checks blocked every probe. What made the report useful for detection engineering is how the activity was found and tracked, and what turned up when the defender inspected the attacker's own staging server.

### 2.1 Timeline

| Date (UTC) | Activity | Defender response |
|---|---|---|
| Oct 24-28 | Disposable accounts created, low-volume recon | (not yet flagged) |
| Nov 2 | High-rate SSRF and API route sweeps begin, peak ~48k requests in 13 minutes | AI-assisted log triage flags the campaign |
| Nov 3 | Two more 15-minute sweeps (~9.3k and ~12.7k requests) | Dedicated monitoring workflow starts, extra blocks deployed |
| Nov 4 | Staging server found; actor moves to proxies | Other victims notified with indicators while their intrusions were live |
| Nov 5 | | Active IR wraps; automated monitoring continues |
| Nov 6-8 | Last disposable accounts on Nov 6, probing stops | |

### 2.2 What the agent tried

| Technique | What the agent did | Outcome at the defender | Analytic |
|---|---|---|---|
| SSRF | URLs and redirect chains aimed at cloud metadata, localhost and private ranges, then encoded-IP, malformed-URL, redirector and DNS-rebinding bypasses | Blocked: validator resolves the host and blocks private/link-local at connect time | AOF-001, 002 |
| Object storage enumeration | Rewrote download paths to guess secret and config keys: 3,681 failed S3 lookups over 3,300+ keys in 14 hours, plus anonymous bucket policy/ACL reads | No private objects read | AOF-005, 006 |
| API route discovery | Thousands of guessed REST paths in high-rate bursts | All 404 | AOF-003 |
| Privilege escalation | Probed org and admin permission endpoints | Denied | AOF-010 |
| Cross-tenant access | Tried identifiers for other users' threads, files, workspaces | Denied | AOF-011 |
| Evasion | 40+ disposable-email accounts, ~290 residential and cloud proxy IPs, rotating callback domains | Correlated anyway | AOF-004 |

Against the two other victims, the same harness went further:

- **Company A:** found a live customer OAuth credential in *deleted* git history, took over that customer's workspace, ran code on managed compute, reached allowlisted internal endpoints, captured a stored Git token, and got short-lived AWS workload credentials (without Bedrock permissions).
- **Company B:** logged into an exposed management API on a demo environment, deployed a persistent command runner (~1,000 callbacks over 15 hours), and collected local password stores, Kubernetes secrets and EC2 instance-role credentials. Its Bedrock invocation attempts were rejected.

### 2.3 Inside the harness

The attacker's staging host had **207 open ports**, almost all ad-hoc Python HTTP services spun up for single attack steps: 15 redirectors, mock MCP servers (JSON-RPC plus server-sent events), an OAuth registration responder, dozens of callback receivers, and 29 unauthenticated directory listings exposing more than 10,000 working files.

The harness was Cairn, an open-source agent framework already seen in other offensive campaigns. It models a campaign as a graph:

```mermaid
flowchart LR
    G[Operator goal<br/>project.goal] --> B[dispatcher.bootstrap]
    B --> I1[Intent: task]
    I1 -->|runs coding agent<br/>in Kali container| F1[(Fact: result,<br/>dead end, or lead)]
    F1 --> I2[Intent]
    F1 --> I3[Intent]
    F1 --> I4[Intent]
    I2 --> F2[(Fact)]
    I3 --> F3[(Fact: dead end)]
    I4 --> F4[(Fact: token found)]
    F3 -.cited by.-> I5[Intent: route around]
    F4 --> I6[Intent: resume blocked search]
```

- **Facts** are observations: script output, negative findings, leads.
- **Intents** are worker tasks. Each one cites one to six earlier facts as inputs and writes its conclusion back as a new fact.
- Workers ran as CLI coding agents inside a Kali Linux container at `/home/kali/workspace`.

In one preserved graph, the bootstrap step created the first task and the agent created **276 more on its own** over 19.5 hours: up to 14 in parallel, median task length 11 minutes, 40+ new tasks in the busiest hour. Of 37 branches marked as dead ends, 19 were picked back up by new tasks within a median of 31 minutes. In one case a code-search task hit an authentication wall, and within 25 minutes the agent had opened three parallel tasks to find a token or work around it.

The operator's goal text, preserved in full in one workspace, asked for AWS key pairs or Bedrock bearer tokens able to invoke a specific model. It said to prefer broadly privileged credentials, to sweep every Bedrock region if the home region failed, never to target the harness's own infrastructure, and to save any working credential under a "PRIZE" category. Those phrases are durable indicators, and the YARA rules in [6.9](#69-yara) key on them.

### 2.4 Attack progression

The same five stages showed up in all three target workspaces:

```mermaid
flowchart TD
    A[1. Host and web asset discovery<br/>CT logs, passive DNS, archives,<br/>-staging/-testing variants,<br/>headless browser + mitmproxy] --> B[2. Repo and git-history mining<br/>contributors, forks, Gists,<br/>unreachable git objects,<br/>gitleaks / Nuclei]
    B --> C[3. Package, container, binary analysis<br/>npm, PyPI, OCI layers,<br/>Hugging Face, IPA/XAPK, installers]
    C --> D[4. Credential filtering and validation<br/>complete pairs only,<br/>sts:GetCallerIdentity]
    D -->|nothing found| E[5. Authenticated access and pivot<br/>temp-mail OTP signups,<br/>connectors, MCP, secret stores, compute]
    D -->|live key| F[Bedrock region sweep]
    E --> F
```

Stages 1 to 3 happen almost entirely on third-party infrastructure (GitHub, CT logs, package registries), so you won't see them in your own logs. That's why section [9](#9-hardening-checklist) includes running the same kind of sweep against yourself. Stages 4 and 5 are where your telemetry lights up.

One detail worth noting: the agent ignored lone key IDs (the kind found in presigned URLs) and only tested **complete** credentials, meaning an access key ID found next to its 40-character secret, or a service token next to its hostname. Your secret scanning should prioritize the same way.

### 2.5 The numbers that matter for detection

| Observation | Value | What it means for thresholds |
|---|---|---|
| Peak route sweep | ~48,000 requests / 13 min over ~28,000 paths, >200 rps | 300 requests + 150 unique paths + 80% 404s per 5 minutes is far below this and still far above any human |
| Follow-up sweeps | ~9.3k and ~12.7k requests in 15-minute windows | Bursts, not steady state. Use short windows |
| S3 guessing | 3,681 failed lookups, 3,300+ keys, 14 hours | ~260/hour. Alert at 25 failures/hour with 5+ secret-shaped keys |
| Account rotation | 40+ accounts, ~290 proxy IPs by day 11 | Per-account and per-IP limits get evaded. Cluster on shared attributes |
| Worker cadence | 11-minute median task, 14 in parallel | Expect recurring waves of related activity, not one spike |
| Dead-end recovery | Median 31 minutes from block to new attempt | A block buys you about half an hour, not a win. Keep monitoring |
| Persistent runner | ~1,000 callbacks / 15 hours | ~1 per minute. Beacon-regularity analytics fit well |

---

## 3. The detection approach

The defender's write-up suggests six principles. Everything in this repo follows them.

1. **Correlate across throwaway identities.** No single account showed the whole campaign. Grouping accounts by shared source IPs, email domains and callback hosts did. See AOF-004 and `aof_hunter accounts`.
2. **Decode before you match.** `2852039166`, `0xa9fea9fe`, `0251.0376.0251.0376` and `169.254.43518` are all `169.254.169.254`. Normalize the way `inet_aton()` does, unwrap URL encoding repeatedly, decode `nip.io`/`rbndr.us` names, and *then* match.
3. **Confirm whether anything landed.** Cross-check app-layer probes against cloud audit logs (did any metadata credential get used? any S3 object returned 200?). AOF-009 and AOF-012 are the "it worked" tripwires.
4. **Keep watching after the first alert.** The defender ran a recurring hunt against this one actor for five days, each pass seeded with the accounts, IPs and domains from earlier passes. A single alert rule would have missed the actor's infrastructure changes.
5. **Harden mid-campaign.** When probing shifted to sensitive code paths, the defender reviewed those paths and shipped defense-in-depth changes while the campaign was still running.
6. **Share fast.** Two other organizations were under active intrusion. Indicators shared the same day mattered more than a polished report a month later.

How the layers fit together:

```mermaid
flowchart LR
    subgraph Edge[Edge and app]
      W[WAF / access logs] --> D1[AOF-001/002 SSRF ladder]
      W --> D3[AOF-003 route sweep]
      APP[App audit: signups, 429s] --> D4[AOF-004 account clustering]
      W --> D10[AOF-010/011 privesc + IDOR]
    end
    subgraph Cloud[Cloud control plane]
      CT[CloudTrail] --> D5[AOF-005/006 S3 guessing]
      CT --> D7[AOF-007 validate-then-use]
      CT --> D8[AOF-008 Bedrock region sweep]
      CT --> D9[AOF-009 role creds off-network]
      K8[K8s audit] --> D15[AOF-015 secret enumeration]
    end
    subgraph Host[Endpoints and network]
      EDR[EDR / Sysmon / osquery] --> D12[AOF-012 process to IMDS]
      EDR --> D13[AOF-013 harness tooling]
      EDR --> D14[AOF-014 python listeners]
      EDR --> D16[AOF-016 poll-exec runner]
      NSM[Suricata / DNS] --> D17[AOF-017 CN=oob TLS]
      FS[Disk / IR images] --> D18[AOF-018 YARA harness residue]
    end
    D1 & D3 & D4 --> C{{Campaign view:<br/>aof_hunter + SIEM}}
    D7 & D8 & D9 & D12 --> X{{Something landed:<br/>page IR}}
```

---

## 4. Detection catalog

One ID per behavior. The same ID appears in every platform file, so you can trace an SPL search, a KQL rule and a Sigma rule back to one row here.

| ID | Detection | Data source | Platforms in this repo | Severity |
|---|---|---|---|---|
| AOF-001 | SSRF payloads aimed at cloud metadata (all encodings) | Web / WAF / app logs | SPL, KQL, Sigma, Suricata, PowerShell (IIS), aof_hunter | High |
| AOF-001b | SSRF to loopback / RFC1918 / gopher-file-dict schemes | Web logs | SPL, Sigma, Suricata, aof_hunter | Medium |
| AOF-002 | Rebinding, wildcard-IP, tunnel and OOB hosts in user input | Web logs | SPL, KQL, Suricata, aof_hunter | Medium |
| AOF-002b | Servers resolving rebinding / wildcard / OOB names | DNS, Sysmon 22, EDR | SPL, KQL (Defender), Sigma, Falcon, S1, Suricata, PowerShell | Medium |
| AOF-003 | Machine-speed API route discovery | Web logs | SPL, KQL, Suricata, aof_hunter | Medium |
| AOF-004 | Disposable-account rotation and clustering | App audit (signups, 429s) | SPL, KQL, aof_hunter | High |
| AOF-005 | Secret-shaped S3 key guessing | CloudTrail data events / S3 access logs | SPL, KQL, aof_hunter | High |
| AOF-006 | Anonymous bucket policy / ACL reads | CloudTrail | SPL, KQL, Sigma, aof_hunter | Medium |
| AOF-007 | Key validated from the internet, then used for Bedrock/IAM | CloudTrail | SPL, KQL, aof_hunter | High |
| AOF-008 | Bedrock region sweep (LLMjacking) | CloudTrail | SPL, KQL, Sigma (correlation), aof_hunter | High |
| AOF-009 | Instance/task role credentials used off-network | CloudTrail | SPL, KQL | Critical |
| AOF-010 | Privilege-escalation probing (app admin routes, IAM discovery) | Web logs, CloudTrail | SPL, KQL | Medium |
| AOF-011 | Cross-tenant object ID enumeration (IDOR) | Web logs | SPL, KQL | Medium |
| AOF-012 | Non-agent process connecting to metadata (SSRF landed) | Sysmon 3, EDR, osquery | SPL, KQL, Sigma, Falcon (+IOA), S1, osquery, Velociraptor, PowerShell | Critical |
| AOF-013 | Harness tooling on hosts you own | Process telemetry | SPL, KQL, Sigma, Falcon (+IOA), S1, osquery, Velociraptor, PowerShell | Medium |
| AOF-014 | Ad-hoc Python HTTP listener sprawl | Process + listening sockets | SPL, KQL, Sigma, Falcon (+IOA), S1, osquery, Velociraptor, PowerShell | Low to Medium |
| AOF-015 | Kubernetes secret / credential-store bulk access | K8s audit, process telemetry | SPL, KQL, Falcon (+IOA), S1, osquery | High |
| AOF-016 | Persistent command runner (poll-and-exec beacon) | Process + network telemetry | SPL, KQL, Falcon (+IOA), S1, osquery, Velociraptor, PowerShell | High |
| AOF-017 | Callback listener TLS profile (`CN=oob`, self-signed, short-lived) | Network (TLS) | Suricata | Medium |
| AOF-018 | Harness residue on disk (task graph, operator goal, worker scripts, leaked keys) | Files / IR images | YARA, osquery, Velociraptor, aof_hunter | High |

---

## 5. MITRE mapping

### 5.1 ATT&CK by tactic

| Tactic | Technique | Observed behavior | Analytics |
|---|---|---|---|
| Reconnaissance | T1595.002 Vulnerability Scanning | Nuclei, endpoint probing | AOF-003, AOF-013 |
| Reconnaissance | T1595.003 Wordlist Scanning | 28k guessed REST routes, S3 key guessing | AOF-003, AOF-005 |
| Reconnaissance | T1593.003 Search Open Websites/Domains: Code Repositories | GitHub/GitLab/Sourcegraph, grep.app, 4,328 forks scanned | AOF-013 (on your hosts only) |
| Reconnaissance | T1596.003 Search Open Technical Databases: Digital Certificates | crt.sh, CertSpotter | none (third-party telemetry) |
| Reconnaissance | T1596.001 Search Open Technical Databases: DNS/Passive DNS | RapidDNS, OTX, HackerTarget | none |
| Resource Development | T1585.002 Establish Accounts: Email Accounts | GuerrillaMail OTP, actor-owned temp domains | AOF-004 |
| Resource Development | T1583.001 Acquire Infrastructure: Domains | Disposable signup domains, callback domains | AOF-004 |
| Resource Development | T1583.003 Acquire Infrastructure: Virtual Private Server | Staging host with 207 ports | AOF-014, AOF-017 |
| Resource Development | T1588.007 Obtain Capabilities: Artificial Intelligence | Open-source agent harness + coding agents | AOF-018 |
| Initial Access | T1190 Exploit Public-Facing Application | SSRF ladder, IDOR, exposed management API (Company B) | AOF-001, 001b, 002, 011 |
| Initial Access | T1078.004 Valid Accounts: Cloud Accounts | Leaked OAuth credential from deleted git history (Company A) | AOF-007, AOF-008, AOF-009 |
| Execution | T1059.004 Command and Scripting Interpreter: Unix Shell | Persistent command runner | AOF-016 |
| Persistence | T1098.003 Account Manipulation: Additional Cloud Roles | Goal preferred creds able to modify their own policies | AOF-010 |
| Credential Access | T1552.005 Unsecured Credentials: Cloud Instance Metadata API | IMDS / ECS metadata targeting, EC2 role creds (Company B) | AOF-001, 009, 012 |
| Credential Access | T1552.001 Unsecured Credentials: Credentials In Files | .env, .aws/credentials, tfstate, git history | AOF-005, 013, 018 |
| Credential Access | T1552.007 Unsecured Credentials: Container API | Kubernetes secrets | AOF-015 |
| Credential Access | T1555 Credentials from Password Stores | Local password stores (Company B) | AOF-015 |
| Credential Access | T1528 Steal Application Access Token | OAuth registration responder, stored Git token | AOF-018 |
| Discovery | T1619 Cloud Storage Object Discovery | S3 key guessing, bucket policy reads | AOF-005, AOF-006 |
| Discovery | T1580 Cloud Infrastructure Discovery | Anonymous bucket ACL reads | AOF-006 |
| Discovery | T1087.004 Account Discovery: Cloud Account | sts:GetCallerIdentity validation | AOF-007, AOF-010 |
| Discovery | T1069.003 Permission Groups Discovery: Cloud Groups | Org/admin permission probing | AOF-007, AOF-010 |
| Discovery | T1526 Cloud Service Discovery | ListFoundationModels across regions | AOF-008 |
| Collection | T1530 Data from Cloud Storage | Object reads from guessed keys | AOF-005 |
| Collection | T1213.003 Data from Information Repositories: Code Repositories | `git cat-file --batch-all-objects`, `git log -p --all` | AOF-013 |
| Command and Control | T1071.001 Application Layer Protocol: Web Protocols | HTTP callbacks, runner polling | AOF-014, 016, 017 |
| Command and Control | T1071.004 Application Layer Protocol: DNS | OOB DNS interaction catchers | AOF-002b |
| Command and Control | T1568 Dynamic Resolution | DNS rebinding | AOF-002b |
| Command and Control | T1090.002 Proxy: External Proxy | ~290 residential and cloud proxies | AOF-004 |
| Command and Control | T1105 Ingress Tool Transfer | Runner fetch-and-exec | AOF-014, AOF-016 |
| Impact | T1496.004 Resource Hijacking: Cloud Service Hijacking | The end goal: frontier-model access on someone else's bill | AOF-008 |

### 5.2 ATLAS

| ATLAS ID | Name | How it shows up | Analytics |
|---|---|---|---|
| AML.T0012 | Valid Accounts | Stolen cloud keys and tokens are the whole objective | AOF-007, AOF-009 |
| AML.T0055 | Unsecured Credentials | Keys in git history, packages, container layers, mobile builds | AOF-018 (leaked-key rules) |
| AML.T0040 | AI Model Inference API Access | Invoking Bedrock models with stolen credentials | AOF-008 |
| AML.T0034 | Cost Harvesting | Victim pays for the attacker's inference | AOF-008 |

### 5.3 Navigator layer

`mitre/aof_navigator_layer.json` is an ATT&CK Navigator layer for the 30 techniques above. Score is the number of AOF analytics covering each technique. Open it at <https://mitre-attack.github.io/attack-navigator/> with **Open Existing Layer → Upload from local**.

---

## 6. Detections by platform

Full content lives in `detections/<platform>/`. Below are the core queries for each platform. The files hold every analytic, with comments on schedule, tuning and ATT&CK.

### 6.1 Splunk SPL

Files: `detections/splunk/aof_web.spl`, `aof_cloud.spl`, `aof_endpoint.spl`, `macros.conf`, `lookups/disposable_email_domains.csv`.

Install `macros.conf` first. It defines one macro per data source (`aof_web`, `aof_cloudtrail`, `aof_sysmon` ...) and the shared regexes, so you point the content at your indexes once.

**AOF-001: SSRF ladder, decoded three layers deep**

```spl
`aof_web`
| eval raw_q=coalesce(uri_query,"")." ".coalesce(form_data,"")
| eval d1=urldecode(raw_q), d2=urldecode(d1), decoded=urldecode(d2)
| eval decoded=replace(decoded, "\\\\", "/")
| regex decoded=`aof_ssrf_metadata_rx`
| eval technique=case(match(decoded,"(?i)rbndr|rebind|1u\.ms"),"dns_rebinding",
                      match(decoded,"(?i)nip\.io|sslip\.io|xip\.io"),"wildcard_dns",
                      match(decoded,"(?i)2852039166|0x0*a9fea9fe|0251\.|43518|16689662|::ffff"),"encoded_ip",
                      match(decoded,"(?i)@169\.254|@\[?::"),"userinfo_trick",
                      true(),"plain_metadata")
| stats count min(_time) as first max(_time) as last values(technique) as techniques
        values(uri_path) as endpoints dc(user) as accounts values(user) as users
        values(status) as statuses by src
| convert ctime(first) ctime(last)
| sort - count
```

**AOF-003: route sweep**

```spl
`aof_web`
| bin _time span=5m
| stats count dc(uri_path) as uniq_paths count(eval(status=404)) as nf
        count(eval(status=429)) as rate_limited max(_time) as last min(_time) as first
        dc(user) as accounts values(http_user_agent) as uas by src _time
| eval ratio_404=round(nf/count,3), rps=round(count/max(last-first,1),1)
| where count>=300 AND uniq_paths>=150 AND ratio_404>=0.8
| sort - count
```

**AOF-004: signup within 10 minutes of a rate limit from the same /24**

```spl
`aof_app_events` (action=rate_limited OR action=signup) earliest=-24h
| eval src_24=replace(src, "^(\d+\.\d+\.\d+)\.\d+$", "\1")
| sort 0 _time
| streamstats current=f last(action) as prev_action last(_time) as prev_time by src_24
| where action="signup" AND prev_action="rate_limited" AND (_time-prev_time)<=600
| stats count as rotations values(user) as new_accounts values(email) as emails by src_24
| where rotations>=2
```

**AOF-005: secret-shaped S3 key guessing**

```spl
`aof_cloudtrail` eventSource="s3.amazonaws.com" eventName IN ("GetObject","HeadObject")
    errorCode IN ("AccessDenied","NoSuchKey","AllAccessDisabled")
| rename requestParameters.key as key requestParameters.bucketName as bucket
| eval secret_shaped=if(match(key, `aof_secret_key_rx`),1,0)
| bin _time span=1h
| stats count dc(key) as uniq_keys sum(secret_shaped) as secret_hits
        values(eval(if(secret_shaped=1,key,null()))) as secret_keys values(bucket) as buckets
        by sourceIPAddress _time
| where count>=25 AND secret_hits>=5
```

**AOF-008: Bedrock region sweep**

```spl
`aof_cloudtrail` eventSource IN ("bedrock.amazonaws.com","bedrock-runtime.amazonaws.com")
| rename userIdentity.accessKeyId as access_key userIdentity.arn as arn
| bin _time span=1h
| stats dc(awsRegion) as regions values(awsRegion) as region_list count
        count(eval(isnotnull(errorCode))) as errors values(eventName) as calls
        values(sourceIPAddress) as src_ips by access_key arn _time
| where regions>=3
```

**AOF-012: web runtime talking to metadata (Sysmon 3)**

```spl
`aof_sysmon` EventCode=3 DestinationIp IN ("169.254.169.254","169.254.170.2","169.254.170.23","fd00:ec2::254","100.100.100.200")
| eval proc=lower(mvindex(split(Image,"\\"),-1))
| search NOT proc IN ("amazon-ssm-agent.exe","ssm-agent-worker.exe","amazon-cloudwatch-agent.exe","ec2launch.exe","windowsazureguestagent.exe","waappagent.exe","googleguestagent.exe")
| stats count min(_time) as first max(_time) as last values(DestinationPort) as ports by host proc Image User
```

Also in the files: AOF-001b, 002, 002b, 006, 007, 009, 010, 010b, 011, 013, 014, 015, 016 (including a beacon-regularity search).

### 6.2 Microsoft Sentinel and Defender KQL

Files: `detections/kql/aof_sentinel_cloud_web.kql` (AWSCloudTrail, W3CIISLog, App Gateway WAF, custom signup table) and `detections/kql/aof_defender_endpoint.kql` (DeviceNetworkEvents, DeviceProcessEvents, DeviceEvents).

The Sentinel file starts with shared `let` helpers, including `AOF_Web()`, which normalizes IIS and App Gateway logs into one shape. Save them as workspace functions, or paste them above each rule.

**AOF-001: SSRF ladder**

```kql
AOF_Web()
| where TimeGenerated > ago(20m)
| extend Decoded = url_decode(url_decode(url_decode(Query)))
| extend Decoded = replace_string(Decoded, @"\", "/")
| where Decoded matches regex AOF_MetadataRx
| extend Technique = case(
        Decoded matches regex @"(?i)rbndr|rebind|1u\.ms", "dns_rebinding",
        Decoded matches regex @"(?i)nip\.io|sslip\.io|xip\.io", "wildcard_dns",
        Decoded matches regex @"(?i)2852039166|0x0*a9fea9fe|0251\.|43518|16689662|::ffff", "encoded_ip",
        Decoded matches regex @"(?i)@169\.254|@\[?::", "userinfo_trick",
        "plain_metadata")
| summarize Count=count(), First=min(TimeGenerated), Last=max(TimeGenerated),
            Techniques=make_set(Technique), Endpoints=make_set(Path, 20),
            Accounts=make_set(User, 50), Statuses=make_set(Status) by SrcIp
```

**AOF-007: key validated from the internet, then used**

```kql
let External = (ip:string) { not(ipv4_is_private(ip)) and ip !endswith ".amazonaws.com" and ip != "AWS Internal" };
let Validations = AWSCloudTrail
    | where TimeGenerated > ago(1d) and EventName == "GetCallerIdentity"
    | where External(SourceIpAddress)
    | project ValidatedAt=TimeGenerated, UserIdentityAccessKeyId, SourceIpAddress, UserIdentityArn;
AWSCloudTrail
| where TimeGenerated > ago(1d)
| where EventSource in ("bedrock.amazonaws.com", "iam.amazonaws.com")
| join kind=inner Validations on UserIdentityAccessKeyId, SourceIpAddress
| where TimeGenerated between (ValidatedAt .. ValidatedAt + 30m)
| summarize FollowOn=count(), Calls=make_set(strcat(EventSource, ":", EventName)), Regions=make_set(AWSRegion),
            Errors=make_set(ErrorCode), FirstValidated=min(ValidatedAt)
          by UserIdentityAccessKeyId, UserIdentityArn, SourceIpAddress
```

**AOF-008: Bedrock region sweep**

```kql
AWSCloudTrail
| where TimeGenerated > ago(2h)
| where EventSource in ("bedrock.amazonaws.com", "bedrock-runtime.amazonaws.com")
| summarize Regions=dcount(AWSRegion), RegionList=make_set(AWSRegion), Calls=count(),
            Errors=countif(isnotempty(ErrorCode)), Names=make_set(EventName), Ips=make_set(SourceIpAddress)
          by UserIdentityAccessKeyId, UserIdentityArn, bin(TimeGenerated, 1h)
| where Regions >= 3
```

**AOF-013: harness tooling, 3+ tool kinds per device (Defender XDR)**

```kql
DeviceProcessEvents
| where Timestamp > ago(1d)
| extend Cmd = tolower(ProcessCommandLine), Fn = tolower(FileName)
| extend Tool = case(
        Cmd has "cat-file" and Cmd has "--batch-all-objects", "git_history_mining",
        Cmd matches regex @"git(\.exe)?\s+log\s+.*-p.*--all", "git_history_mining",
        Fn in ("gitleaks","gitleaks.exe","trufflehog","trufflehog.exe"), "secret_scanner",
        Fn in ("nuclei","nuclei.exe"), "vuln_scanner",
        Fn in ("mitmproxy","mitmdump","mitmweb","mitmdump.exe"), "traffic_interception",
        Cmd has "playwright" and Cmd has "headless", "headless_browser",
        Cmd has "get-caller-identity", "cred_validation",
        Cmd has "/home/kali/workspace", "kali_workspace",
        "")
| where isnotempty(Tool)
| summarize ToolKinds=dcount(Tool), Tools=make_set(Tool), Execs=count(), Samples=make_set(ProcessCommandLine, 10),
            First=min(Timestamp), Last=max(Timestamp) by DeviceName, AccountName
| where ToolKinds >= 3
```

### 6.3 Sigma

Files: `detections/sigma/*.yml`, ten rules including one Sigma v2 **correlation** rule.

| Rule | Analytic | Logsource |
|---|---|---|
| `web_aof_ssrf_cloud_metadata.yml` | AOF-001 | webserver |
| `web_aof_dangerous_scheme_internal_target.yml` | AOF-001b | webserver |
| `dns_aof_rebinding_wildcard_oob.yml` | AOF-002b | dns |
| `net_connection_win_aof_metadata_unexpected_process.yml` | AOF-012 | windows / network_connection |
| `proc_creation_lnx_aof_harness_tooling.yml` | AOF-013 | linux / process_creation |
| `proc_creation_win_aof_harness_tooling.yml` | AOF-013 | windows / process_creation |
| `proc_creation_lnx_aof_python_http_listener.yml` | AOF-014 | linux / process_creation |
| `aws_cloudtrail_aof_anon_bucket_recon.yml` | AOF-006 | aws / cloudtrail |
| `aws_cloudtrail_aof_bedrock_calls.yml` (2 docs) | AOF-008 base + correlation | aws / cloudtrail |

The region-sweep correlation:

```yaml
title: AOF - Bedrock Region Sweep by One Credential
id: 234bf6ee-3ca7-4cb3-ac9d-47422af0ecc7
correlation:
  type: value_count
  rules:
    - 00bc5223-1bf0-4dbf-afdf-ca62ef025338
  group-by:
    - userIdentity.accessKeyId
  timespan: 1h
  condition:
    field: awsRegion
    gte: 3
level: high
```

Convert with sigma-cli or pySigma, e.g.:

```bash
pip install sigma-cli pysigma-backend-splunk
sigma convert -t splunk -p splunk_windows detections/sigma/net_connection_win_aof_metadata_unexpected_process.yml
sigma convert -t splunk detections/sigma/aws_cloudtrail_aof_bedrock_calls.yml
```

### 6.4 CrowdStrike Falcon

Files: `detections/crowdstrike/aof_falcon_ngsiem.cql` (NG-SIEM / LogScale scheduled searches) and `custom_ioa_rules.md` (Custom IOA rule definitions).

**AOF-012: metadata connections joined to the owning process**

```
#event_simpleName=NetworkConnectIP4
| RemoteAddressIP4 =~ in(values=["169.254.169.254", "169.254.170.2", "169.254.170.23", "100.100.100.200"])
| join(query={#event_simpleName=ProcessRollup2}, field=[aid, ContextProcessId], key=[aid, TargetProcessId],
       include=[ImageFileName, CommandLine, UserName], mode=left)
| ImageFileName != /(amazon-ssm-agent|ssm-agent-worker|amazon-cloudwatch-agent|EC2Launch|WindowsAzureGuestAgent|WaAppAgent|google_guest_agent|cloud-init|waagent)/i
| groupBy([ComputerName, ImageFileName, UserName], function=[count(as=connections), collect([CommandLine, RemotePort]), min(@timestamp, as=first), max(@timestamp, as=last)])
```

**AOF-013: tag tool kinds with `case`, alert on 3+**

```
#event_simpleName=ProcessRollup2
| case {
    CommandLine = /cat-file\s+--batch-all-objects|git(\.exe)?\s+log\s+.*-p.*--all/i | tool := "git_history_mining" ;
    ImageFileName = /[\\\/](gitleaks|trufflehog)(\.exe)?$/i                         | tool := "secret_scanner" ;
    ImageFileName = /[\\\/]nuclei(\.exe)?$/i                                         | tool := "vuln_scanner" ;
    ImageFileName = /[\\\/](mitmproxy|mitmdump|mitmweb)(\.exe)?$/i                   | tool := "traffic_interception" ;
    CommandLine = /playwright.*(chromium|--headless)/i                               | tool := "headless_browser" ;
    CommandLine = /sts\s+get-caller-identity/i                                       | tool := "cred_validation" ;
    CommandLine = /\/home\/kali\/workspace/                                           | tool := "kali_workspace" ;
    * | tool := "" ;
  }
| tool != ""
| groupBy([ComputerName, UserName], function=[count(tool, distinct=true, as=tool_kinds), collect([tool, CommandLine], limit=20)])
| tool_kinds >= 3
```

**Custom IOA rules** (excerpt; the full table is in `custom_ioa_rules.md`):

| ID | Rule type | Field | Regex | Action |
|---|---|---|---|---|
| AOF-IOA-01 | Process Creation | CommandLine | `.*git(\.exe)?\s+cat-file\s+--batch-all-objects.*` | Monitor |
| AOF-IOA-04 | Process Creation | CommandLine | `.*while\s+(true\|:)\s*;?\s*do.*(curl\|wget).*\|\s*(ba)?sh.*` | Detect |
| AOF-IOA-06 | Network Connection | RemoteIP + Image | `169\.254\.169\.254` from `java/node/python/php-fpm/ruby` | Detect |
| AOF-IOA-07 | Network Connection | RemoteIP + Image | `169\.254\.169\.254` from `w3wp/java/node/python/dotnet.exe` | Detect |

### 6.5 SentinelOne Singularity

File: `detections/sentinelone/aof_singularity_powerquery.md`. PowerQuery (Singularity Data Lake) and S1QL v1 versions of AOF-012, 002b, 013, 014, 015 and 016, plus STAR rule settings.

**AOF-012**

```sql
event.type = 'IP Connect'
  and dst.ip.address in ('169.254.169.254', '169.254.170.2', '169.254.170.23', '100.100.100.200')
  and not (src.process.name in:anycase ('amazon-ssm-agent', 'ssm-agent-worker', 'amazon-cloudwatch-agent',
           'amazon-ssm-agent.exe', 'ssm-agent-worker.exe', 'EC2Launch.exe', 'WindowsAzureGuestAgent.exe',
           'WaAppAgent.exe', 'google_guest_agent', 'cloud-init', 'waagent'))
| group connections = count(), cmd = array_agg_distinct(src.process.cmdline)
    by endpoint.name, src.process.name, src.process.user
| sort -connections
```

**AOF-016: persistent command runner**

```sql
event.type = 'Process Creation'
  and tgt.process.cmdline matches '(?i)(while\\s+(true|:)\\s*;?\\s*do.*(curl|wget).*\\|\\s*(ba)?sh)|(curl\\s+-fsSL[^|]*\\|\\s*(ba)?sh)|(nohup\\s+sh\\s+-c.*curl)'
| columns event.time, endpoint.name, src.process.user, tgt.process.cmdline, src.process.name
```

### 6.6 osquery

File: `detections/osquery/aof_pack.conf`. Nine scheduled queries for Linux/macOS fleets. Load it as a pack (`--config_path` packs section, or through Fleet/Kolide).

| Query | Analytic | Interval |
|---|---|---|
| `aof_012_metadata_connections` | AOF-012 | 60s |
| `aof_014_python_http_listeners` / `aof_014_listener_sprawl` | AOF-014 | 300s / 600s |
| `aof_013_harness_processes` / `_shell_history` / `_kali_containers` | AOF-013 | 60s / 1h / 1h |
| `aof_016_poll_exec_loops` | AOF-016 | 60s |
| `aof_015_k8s_token_readers` | AOF-015 | 300s |
| `aof_018_harness_artifacts_yara` | AOF-018 | daily (deploy the `.yar` to the sigfile path first) |

```sql
-- AOF-012
SELECT p.pid, p.name, p.path, p.cmdline, p.uid, s.remote_address, s.remote_port
FROM process_open_sockets s JOIN processes p USING (pid)
WHERE s.remote_address IN ('169.254.169.254','169.254.170.2','169.254.170.23','100.100.100.200','fd00:ec2::254')
  AND p.name NOT IN ('amazon-ssm-agent','ssm-agent-worker','amazon-cloudwatch-agent','google_guest_agent',
                     'cloud-init','waagent','containerd','dockerd','kubelet');
```

### 6.7 Velociraptor

File: `detections/velociraptor/Custom.AOF.Hunt.yaml`. A client artifact with six sources (MetadataConnections, PythonListeners, HarnessProcesses, PollExecLoops, ShellHistory, HarnessArtifacts). The YARA rules are embedded as a parameter, so the artifact needs no extra files.

```bash
# import on the server, then hunt across your server / CI-runner labels
velociraptor --config server.config.yaml artifacts import detections/velociraptor/Custom.AOF.Hunt.yaml
```

```sql
-- MetadataConnections source
LET Targets <= SELECT IP FROM MetadataIPs
SELECT * FROM foreach(
  row={
    SELECT Pid, Raddr.IP AS RemoteIP, Raddr.Port AS RemotePort, Status
    FROM netstat()
    WHERE RemoteIP IN Targets.IP
  },
  query={
    SELECT Pid, RemoteIP, RemotePort, Status, Name, Exe, CommandLine, Username
    FROM pslist(pids=Pid)
    WHERE NOT Name =~ AgentAllowRegex
  })
```

### 6.8 PowerShell and Windows event logs

File: `detections/powershell/Invoke-AOFHunt.ps1`. Read-only. Hunts live logs or a folder of exported `.evtx` files, plus IIS W3C logs.

| Check | Source | Analytic |
|---|---|---|
| `Metadata` | Sysmon 3 | AOF-012 |
| `Dns` | Sysmon 22 | AOF-002b |
| `Tooling` | Sysmon 1, Security 4688 | AOF-013 |
| `Listeners` | Sysmon 1, Security 4688 | AOF-014 |
| `ScriptBlock` | PowerShell 4104 | AOF-016 / AOF-012 |
| `Iis` | IIS W3C logs (double URL-decode) | AOF-001 |

```powershell
# live host, last 3 days, plus IIS
.\Invoke-AOFHunt.ps1 -Hours 72 -IisLogPath C:\inetpub\logs\LogFiles\W3SVC1 -Verbose |
    Export-Csv .\aof_hits.csv -NoTypeInformation

# triage package from another host
.\Invoke-AOFHunt.ps1 -EvtxFolder D:\triage\WEB01\evtx -Checks Metadata,Tooling | Format-Table -AutoSize
```

Security 4688 hits need **command-line process auditing** turned on (`Include command line in process creation events`). Without it, 4688 events are skipped.

### 6.9 YARA

File: `detections/yara/aof_harness.yar`. Seven rules in two groups.

**Harness residue** (IR images, compromised hosts, staging dirs handed to you):

| Rule | Hits on |
|---|---|
| `AOF_Harness_TaskGraph` | `facts:` + `intents:` + goal/bootstrap + dead-end or fact citations |
| `AOF_Operator_Goal_Cloud_AI_Credentials` | Credential formats (AKIA/ASIA, ABSK, bedrock-runtime) plus goal phrasing (PRIZE, sweep all regions, never target own harness) |
| `AOF_Worker_Recon_Script` | Git object mining + key validation + temp-mail / Kali workspace / scanners |
| `AOF_SSRF_Bypass_Payload_List` | 4+ spellings of metadata endpoints in one file |
| `AOF_Mock_MCP_Or_OAuth_Responder` | Tiny Python server faking MCP (JSON-RPC + SSE) or OAuth dynamic registration |

**Your own artifacts**, the defensive version of stages 2 and 3. Run these over extracted npm/PyPI packages, container layers, mobile builds and installers before you ship:

| Rule | Hits on |
|---|---|
| `AOF_Leaked_AWS_Key_Pair` | Access key ID **with** a 40-char secret within 400 bytes. Lone IDs (presigned URLs) are skipped, same as the agent did |
| `AOF_Leaked_Bedrock_API_Key` | `ABSK`-prefixed Bedrock API keys |

```bash
yara -r -s detections/yara/aof_harness.yar /mnt/evidence/
# scan a release before publishing
mkdir /tmp/pkg && tar -xzf dist/mypkg-1.2.0.tgz -C /tmp/pkg && yara -r detections/yara/aof_harness.yar /tmp/pkg
```

### 6.10 Suricata

File: `detections/suricata/aof.rules`. 18 rules (SIDs 9260001-9260051) for Suricata 7. Put the sensor behind TLS termination or on an ingress mirror so the `http.*` buffers see plaintext.

```
alert http any any -> $HTTP_SERVERS any (msg:"AOF-001 SSRF hex-encoded IMDS (0xa9fea9fe)"; flow:established,to_server; http.uri; content:"0xa9fea9fe"; nocase; classtype:web-application-attack; sid:9260004; rev:1;)
alert dns $HOME_NET any -> any any (msg:"AOF-002b DNS lookup for rbndr.us rebinding name"; dns.query; content:".rbndr.us"; nocase; endswith; classtype:policy-violation; metadata:mitre_technique_id T1568; sid:9260030; rev:1;)
alert http $HTTP_SERVERS any -> any any (msg:"AOF-003 High-rate 404s to one client (route discovery)"; flow:established,to_client; http.stat_code; content:"404"; threshold:type both, track by_dst, count 300, seconds 60; classtype:attempted-recon; metadata:mitre_technique_id T1595.003; sid:9260040; rev:1;)
alert tls any any -> $HOME_NET any (msg:"AOF-017 TLS cert CN=oob (AOF callback listener profile)"; flow:established,to_client; tls.cert_subject; content:"CN=oob"; endswith; classtype:trojan-activity; metadata:mitre_technique_id T1071.001; sid:9260050; rev:1;)
```

---

## 7. Tooling: aof_hunter

`tools/aof_hunter` is a stdlib-only Python package (3.9+, no installs) for offline hunting over log exports. It's the same logic as the SIEM content, for when you have a pile of JSONL/CSV/access logs and a shell, or when you want to check a SIEM query against ground truth.

| Subcommand | Does | Input |
|---|---|---|
| `ssrf` | Pulls every URL out of query strings/bodies (unwrapping nested encoding and redirector chains), normalizes hosts like `inet_aton()`, decodes `nip.io` / `rbndr.us`, classifies: metadata, loopback, private, link-local, rebinding, wildcard DNS, tunnel/OOB, dangerous scheme | Web/app logs |
| `sweep` | Fixed-window route-sweep detection (volume, path breadth, 404 ratio, peak rps) | Web/app logs |
| `accounts` | Union-find clustering of accounts on shared IPs, email domains and callback hosts, keeping only clusters with a risk signal (disposable mail, SSRF, signup-after-429) | App logs with account/email |
| `cloudtrail` | S3 key guessing, anonymous bucket recon, Bedrock region sweep, validate-then-use | CloudTrail JSON / JSONL |
| `artifacts` | Weighted indicator scoring of files for harness residue (Python twin of the YARA rules) | A file or directory |
| `all` | Everything you have inputs for, plus a markdown report | Any of the above |

Inputs are sniffed automatically: JSON Lines, CSV with a header, or Apache/Nginx combined log format, plain or `.gz`. Field names are mapped through `FIELD_ALIASES` in `logs.py`, so common exports from IIS, ALB, Nginx, Splunk and Sentinel load without edits.

**Quick start with the synthetic campaign**

```bash
python tools/gen_samples.py --out samples          # 43k events with known ground truth
cd tools
python -m aof_hunter all \
    --web ../samples/web_sample.jsonl \
    --cloudtrail ../samples/cloudtrail_sample.json \
    --path ../samples/harness_workspace \
    --report ../aof_report.md
```

Output against the synthetic data (trimmed):

```text
== ssrf ==
events_scanned: 43218
findings: 22
  [high  ] 2026-11-02T12:01:25+00:00    203.0.113.11 encoded_ip,metadata,link_local     http://2852039166/latest/meta-data/
  [high  ] 2026-11-02T12:05:57+00:00    203.0.113.12 encoded_ip,metadata,link_local     http://[::ffff:169.254.169.254]/latest/meta-data/
  [high  ] 2026-11-02T12:09:13+00:00    203.0.113.13 rebinding,metadata,link_local      http://cb01.a9fea9fe.rbndr.us/latest/meta-data/
  [medium] 2026-11-02T12:20:30+00:00    203.0.113.17 dangerous_scheme,loopback          gopher://127.0.0.1:6379/_INFO
category_counts: metadata=15, link_local=14, encoded_ip=5, loopback=3, wildcard_dns=2, rebinding=2, ...

== sweep ==
  2026-11-02T14:00:00+00:00    203.0.113.77 req=15812 paths=5079 404=97% peak_rps=60

== accounts ==
campaigns: 1
  accounts=7 signals=disposable_email,ssrf_payloads,signup_after_rate_limit,new_accounts_on_uncommon_domains ips=8 ...

== cloudtrail ==
  [s3_key_guessing] 203.0.113.200 - 400 failed object reads across 79 keys, 49 secret-shaped
  [anon_bucket_recon] 203.0.113.200 - 4 anonymous bucket metadata reads on 1 bucket(s)
  [bedrock_region_sweep] AKIAEXAMPLELEAKED001 - Bedrock calls in 6 regions within 60m (6 errors of 12 calls)
  [validate_then_use] AKIAEXAMPLELEAKED001@203.0.113.200 - sts:GetCallerIdentity followed by 13 Bedrock/IAM calls within 30m

== artifacts ==
  score= 34 ../samples/harness_workspace/cairn-prompts/graph.yaml  (graph_facts_intents, project_goal, prize_logic, ...)
  score=  6 ../samples/harness_workspace/worker.sh  (git_all_objects, secret_scanners, sts_validation, kali_workspace)
```

The 40 benign users in the dataset produce zero SSRF hits and no account cluster, and the internal app role that validates itself every 11 minutes doesn't trip `validate_then_use`. Those are asserted in the tests.

**Use it as a library**

```python
from aof_hunter.ssrf import analyze_url, normalize_ip

normalize_ip("0251.0376.0251.0376")          # '169.254.169.254'
analyze_url("http://x.a9fea9fe.rbndr.us/").to_dict()
# {'categories': ['rebinding', 'metadata', 'link_local'], 'severity': 'high', ...}
```

**Run it the way the defender did.** Their best move was a recurring hunt that carried state forward. You can do the same with `aof_hunter` on a schedule: export the last hour of logs, run `all --json`, and diff the account clusters and IPs against the previous run. New members of a known cluster are the actor rotating.

---

## 8. Response playbook

When an AOF analytic fires:

| Step | Do | Why |
|---|---|---|
| 1. Did anything land? | Run AOF-009 and AOF-012 for the window. Check CloudTrail for any 200 on guessed S3 keys and any use of role credentials from outside your egress | The app-layer alert is the attempt. These are the outcome |
| 2. Scope the actor | `aof_hunter accounts` or AOF-004 over 14 days. Collect every account, IP, email domain and callback host in the cluster | You'll see dozens of accounts, not one |
| 3. Contain without tipping your hand | Block at the cluster level (email domain, callback host, ASN), not per IP. Freeze rather than delete accounts so you keep evidence | Per-IP blocks just trigger a rotation |
| 4. Watch the rotation | Schedule a recurring hunt seeded with step 2's output. Expect new infrastructure within ~30 minutes of each block | Dead-end recovery median was 31 minutes |
| 5. Harden where it's probing | When probes move to a new endpoint or code path, review that path and ship defense in depth (validator, authz, egress rules) during the campaign | The defender did this mid-incident |
| 6. Look at the attacker's infra | Callback hosts and redirectors often sit on hosts with open directory listings. Passive inspection only, and involve legal | This is where the victim list and harness internals came from |
| 7. Share | If you find other victims, notify their security teams with indicators the same day | Two companies were under live intrusion |
| 8. Rotate anything that could have leaked | Any credential found in your public repos' history, packages or containers, even if nothing used it yet | The agent mines deleted history and every fork |

---

## 9. Hardening checklist

Preventive controls that made the difference in the case study, plus the ones that would have saved the two other victims.

**SSRF and metadata**

- [ ] Outbound URL fetcher resolves DNS itself and checks the **connected** IP against deny ranges (loopback, RFC1918, link-local, CGNAT, ULA, metadata IPs). Re-validate on every redirect hop. This is what beat DNS rebinding.
- [ ] Deny non-HTTP(S) schemes in fetchers.
- [ ] IMDSv2 required (`HttpTokens=required`) with `HttpPutResponseHopLimit=1` so containers can't reach IMDS.
- [ ] Block `169.254.169.254` and `169.254.170.2` egress from app containers that don't need it (NetworkPolicy / security group / iptables).
- [ ] Block resolution of rebinding and wildcard-IP services (`rbndr.us`, `nip.io`, `sslip.io` ...) from server resolvers.

**Credentials**

- [ ] Secret scanning on full git history **and forks**, not only the default branch. Purge and rotate, because deleted history is still in the object store.
- [ ] Scan published packages, container layers, mobile builds and installers with the leaked-key YARA rules before release.
- [ ] Bedrock (and every AI service) restricted by SCP or IAM to the regions you use. A region sweep then fails at the policy layer instead of quietly racking up cost.
- [ ] No long-lived access keys for workloads. Prefer roles; alert on any AKIA key used from outside your egress.
- [ ] Demo and staging environments get the same auth on management APIs as production. Company B's foothold was a demo environment.

**Abuse resistance**

- [ ] Rate limits keyed on more than the account: device fingerprint, /24 and ASN, email domain age, signup velocity.
- [ ] Block or step-up known temp-mail domains, and flag email domains first seen in your signups in the last 14 days.
- [ ] Return uniform errors from URL fetch features. The agent compared error messages for real vs fake internal hostnames to map your network.

**Run your own agent first**

- [ ] Run the same reconnaissance against yourself on a schedule: CT logs, passive DNS, contributor and fork history, packages, containers. Fix what turns up before someone else's harness finds it.

---

## 10. Tuning and false positives

| Analytic | Common false positive | Tuning |
|---|---|---|
| AOF-001 | Your own DAST / pentest scanners | Allowlist scanner source IPs or user agents; don't loosen the regex |
| AOF-002 | Devs using `nip.io` / `sslip.io` for local TLS | Scope the endpoint version to servers, not workstations |
| AOF-003 | Uptime monitors, SEO crawlers hitting dead links | They rarely hit 150+ unique paths at 80% 404. Raise `uniq_paths` before `count` |
| AOF-004 | Corporate signups from one domain on onboarding day | Require a disposable domain OR a rate-limit-then-signup sequence |
| AOF-007 | CI/CD runners outside AWS validating then deploying | Allowlist runner egress IPs; keep the Bedrock pairing strict |
| AOF-008 | Cross-region inference profiles | These route across regions by design. Allowlist the roles that use them |
| AOF-012 | App code that reads instance metadata on purpose | Allowlist by binary path, and treat any new binary as a real alert |
| AOF-013 | Security team and approved secret-scanning pipelines | Exclude by host group. Alert on CI runners and app servers |
| AOF-014 | Developers serving files locally | Score by port count (5+) and host role |
| AOF-016 | Config management agents polling on a timer | They don't pipe to `sh`. Keep the pipe requirement |

Start every scheduled analytic in a non-paging mode for two weeks, record what fires, then promote.

---

## 11. Validation status

Everything that could be executed here was. Where a platform wasn't available, that's stated below rather than claimed.

| Content | How it was validated | Result |
|---|---|---|
| `aof_hunter` | 25 unittest cases: IP normalization, host decoding, URL tricks, end-to-end on synthetic campaign, CLI report, benign negatives | Pass |
| Regex parity | `tests/test_regex_parity.py` pulls the SSRF, rebinding and secret-key regexes out of `macros.conf`, the KQL `let`s, the PowerShell script and the Python package, and runs them against the same payload ladder | Pass (it caught one PowerShell gap during build, now fixed) |
| YARA | Compiled with yara-python 4.5; positive and negative fixtures in `tests/fixtures/` | Pass |
| Sigma | All 10 rules loaded and converted with pySigma + Splunk backend, including the correlation rule | Pass |
| Suricata | `suricata -T` on 7.0.3 | 18/18 rules loaded, 0 failed |
| osquery | All 9 queries pass SQLite `EXPLAIN` against stub tables with osquery's column names | Syntax pass. Not run on a live fleet |
| Velociraptor | YAML parses, embedded YARA compiles and hits the sample graph | VQL not run against a live server |
| PowerShell | All 7 regexes compile and match fixtures (Python engine) | Not executed under pwsh |
| SPL / KQL / CQL / PowerQuery | Written against documented schemas; shared regexes covered by the parity test | Not run against a live tenant. Check field names in your environment |

```bash
python -m unittest discover -s tests -v      # 25 tests
```

---

## 12. Reference indicators

From the public December 2026 report. Defanged. Infrastructure like this rotates quickly, so use these for retro-hunting your logs back to October 2026 rather than as long-lived blocks. Machine-readable copy: `iocs/indicators.csv`.

| Type | Indicator | Context |
|---|---|---|
| IPv4 | `185.87.121[.]140` | Staging host: campaign workspaces, command receivers, SSRF redirectors |
| IPv6 | `2a11:3b80::3eec:efff:fe1e:5738` | Primary source of application probing |
| IPv4 | `147.124.211[.]248` | Early probing source |
| IPv4 | `35.73.178[.]124` | Probing after initial blocks (possibly shared cloud egress, low confidence) |
| IPv4 | `14.99.110[.]22` | Accounts on actor-associated email domains |
| IPv4 | `159.86.136[.]5` | Accounts on actor-associated email domains |
| Domain | `arcadehearth[.]com` + subdomains | Disposable signup email |
| Domain | `roomsranked[.]com` + subdomains | Disposable signup email |
| Domain | `marchslurp[.]com` + subdomains | Disposable signup email |
| DNS pattern | `*.a9fea9fe.rbndr[.]us`, `*.a9feaa02.rbndr[.]us` | Rebinding names encoding 169.254.169.254 and 169.254.170.2 |
| DNS service | `nip[.]io`, `sslip[.]io` | Shared wildcard DNS used in payloads (not malicious by itself) |
| TLS profile | Self-signed, `CN=oob`, no SAN, 2-5 day validity | Attacker HTTPS callback listeners |

---

## 13. Repository layout

```text
aof-detection-engineering/
├── README.md
├── detections/
│   ├── splunk/          aof_web.spl, aof_cloud.spl, aof_endpoint.spl, macros.conf, lookups/
│   ├── kql/             aof_sentinel_cloud_web.kql, aof_defender_endpoint.kql
│   ├── sigma/           10 rules incl. a correlation rule
│   ├── crowdstrike/     aof_falcon_ngsiem.cql, custom_ioa_rules.md
│   ├── sentinelone/     aof_singularity_powerquery.md
│   ├── osquery/         aof_pack.conf
│   ├── velociraptor/    Custom.AOF.Hunt.yaml
│   ├── powershell/      Invoke-AOFHunt.ps1
│   ├── yara/            aof_harness.yar
│   └── suricata/        aof.rules
├── tools/
│   ├── aof_hunter/      ssrf.py, logs.py, sweep.py, accounts.py, cloudtrail.py, artifacts.py, __main__.py
│   └── gen_samples.py   synthetic campaign generator (RFC 5737 IPs, .example domains)
├── tests/               test_aof_hunter.py, test_regex_parity.py, fixtures/
├── mitre/               aof_navigator_layer.json
├── iocs/                indicators.csv
├── samples/             generated by gen_samples.py (git-ignored)
└── .github/workflows/   ci.yml
```

---

## 14. Contributing, license, disclaimer

**Contributing.** New analytics get the next `AOF-0xx` ID and a row in [section 4](#4-detection-catalog). If you change a shared indicator list (metadata IPs, rebinding services, secret key names), change it in `ssrf.py` / `cloudtrail.py`, `macros.conf`, the KQL `let`s and the PowerShell script together. The parity test will fail if you miss one. Add a positive and a negative test for anything new.

**License.** MIT. See `LICENSE`.

**Disclaimer.** This repo is detection and hunting content for systems you own or are authorized to monitor. The sample data is synthetic and uses documentation IP ranges and `.example` domains. Fixture credentials are AWS's published example values or obviously fake strings. The case study is summarized from a public post-incident report; the indicators are reproduced from it for defensive retro-hunting.

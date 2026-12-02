# CrowdStrike Falcon Custom IOA rules

Custom IOA rule groups take regex per field. Create one rule group per platform
(Linux, Windows), add these rules, start each in **Monitor** for two weeks, then
move the quiet ones to **Detect**. Regexes are PCRE-style and match against the
full field value, so most of them start and end with `.*`.

| ID | Platform | Rule type | Field | Regex | Action | ATT&CK |
|---|---|---|---|---|---|---|
| AOF-IOA-01 | Linux / Windows | Process Creation | CommandLine | `.*git(\.exe)?\s+cat-file\s+--batch-all-objects.*` | Monitor | T1213.003 |
| AOF-IOA-02 | Linux | Process Creation | ImageFileName | `.*/(gitleaks\|trufflehog\|nuclei\|mitmdump)` | Monitor | T1552.001 |
| AOF-IOA-03 | Linux | Process Creation | CommandLine | `.*python[\d.]*\s+-m\s+(http\.server\|SimpleHTTPServer\|uploadserver).*` | Monitor | T1071.001 |
| AOF-IOA-04 | Linux | Process Creation | CommandLine | `.*while\s+(true\|:)\s*;?\s*do.*(curl\|wget).*\|\s*(ba)?sh.*` | Detect (High) | T1059.004 |
| AOF-IOA-05 | Linux | Process Creation | CommandLine | `.*kubectl\s+get\s+secrets?.*(-A\|--all-namespaces).*` | Detect (Medium) | T1552.007 |
| AOF-IOA-06 | Linux | Network Connection | RemoteIPAddress + ImageFileName | IP `169\.254\.169\.254`, image `.*/(java\|node\|python[\d.]*\|php-fpm[\d.]*\|ruby)` | Detect (High) | T1552.005 |
| AOF-IOA-07 | Windows | Network Connection | RemoteIPAddress + ImageFileName | IP `169\.254\.169\.254`, image `.*\\(w3wp\|java\|node\|python\|dotnet)\.exe` | Detect (High) | T1552.005 |
| AOF-IOA-08 | Linux / Windows | Domain Name | DomainName | `.*\.(rbndr\.us\|nip\.io\|sslip\.io\|oast\.(fun\|me\|live\|site\|online\|pro)\|interact\.sh)` | Monitor | T1568 |

Notes

- IOA-06/07 are the high-value pair. They fire only when an SSRF actually
  reaches the metadata service from your app runtime, so expect almost no
  noise once your known agents are excluded.
- If you run IMDSv2 with a hop limit of 1, containers can't reach IMDS at all
  and IOA-06 becomes a pure tripwire.
- Exclude your own security engineering hosts from IOA-01/02 by host group,
  not by loosening the regex.

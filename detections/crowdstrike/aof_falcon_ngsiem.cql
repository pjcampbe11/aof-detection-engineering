// ============================================================================
// aof_falcon_ngsiem.cql - CrowdStrike Falcon (NG-SIEM / LogScale) hunts
// Event names and fields are Falcon sensor telemetry (ProcessRollup2,
// DnsRequest, NetworkConnectIP4/6, NetworkListenIP4). Verify field names in
// your tenant's Event Search before scheduling; sensor versions differ.
// Each block between banners is one scheduled search.
// ============================================================================


// =====================================================================
// AOF-012  Unexpected process connecting to cloud metadata
// ATT&CK   T1552.005
// =====================================================================
#event_simpleName=NetworkConnectIP4
| RemoteAddressIP4 =~ in(values=["169.254.169.254", "169.254.170.2", "169.254.170.23", "100.100.100.200"])
| join(query={#event_simpleName=ProcessRollup2}, field=[aid, ContextProcessId], key=[aid, TargetProcessId],
       include=[ImageFileName, CommandLine, UserName], mode=left)
| ImageFileName != /(amazon-ssm-agent|ssm-agent-worker|amazon-cloudwatch-agent|EC2Launch|WindowsAzureGuestAgent|WaAppAgent|google_guest_agent|cloud-init|waagent)/i
| groupBy([ComputerName, ImageFileName, UserName], function=[count(as=connections), collect([CommandLine, RemotePort]), min(@timestamp, as=first), max(@timestamp, as=last)])


// =====================================================================
// AOF-002b  DNS lookups for rebinding / wildcard / OOB services
// ATT&CK   T1071.004, T1568
// =====================================================================
#event_simpleName=DnsRequest
| DomainName = /\.(rbndr\.us|rebind\.it|rebind\.network|1u\.ms|nip\.io|sslip\.io|xip\.io|localtest\.me|ngrok(-free)?\.(io|app)|trycloudflare\.com|loca\.lt|serveo\.net|oast\.(fun|me|live|site|online|pro)|interact\.sh|oastify\.com|burpcollaborator\.net|webhook\.site|pipedream\.net|dnslog\.cn)$/i
| groupBy([ComputerName, DomainName], function=[count(as=lookups), min(@timestamp, as=first)])
| sort(lookups, order=desc)


// =====================================================================
// AOF-013  AOF harness tooling (3+ tool kinds on one host in 24h)
// ATT&CK   T1213.003, T1552.001, T1595.002, T1593.003
// =====================================================================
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


// =====================================================================
// AOF-014  Python HTTP listeners (many ports on one host)
// ATT&CK   T1071.001, T1105, T1583.003
// =====================================================================
#event_simpleName=NetworkListenIP4
| join(query={#event_simpleName=ProcessRollup2 ImageFileName=/python[\d.]*(\.exe)?$/i},
       field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[CommandLine])
| groupBy([ComputerName], function=[count(LocalPort, distinct=true, as=ports), collect([LocalPort, CommandLine], limit=50)])
| ports >= 5


// =====================================================================
// AOF-015  Bulk credential-store / Kubernetes secret access
// ATT&CK   T1552.007, T1555, T1552.001
// =====================================================================
#event_simpleName=ProcessRollup2
| CommandLine = /(kubectl(\.exe)?\s+get\s+secrets?\b.*(-A|--all-namespaces|-o\s*(yaml|json)))|serviceaccount\/token|\.aws\/credentials|\.git-credentials|logins\.json|key4\.db/i
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine, ParentBaseFileName])


// =====================================================================
// AOF-016  Persistent command runner (poll-and-exec loop)
// ATT&CK   T1059.004, T1105, T1071.001
// =====================================================================
#event_simpleName=ProcessRollup2 event_platform=Lin
| CommandLine = /(while\s+(true|:)\s*;?\s*do.*(curl|wget).*\|\s*(ba)?sh)|(curl\s+-fsSL[^|]*\|\s*(ba)?sh)|(nohup\s+sh\s+-c.*curl)|(python3?\s+-c.*urllib.*exec\()/i
| table([@timestamp, ComputerName, UserName, CommandLine, ParentBaseFileName])

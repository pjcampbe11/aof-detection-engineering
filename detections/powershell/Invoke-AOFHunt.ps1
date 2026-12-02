<#
.SYNOPSIS
    Hunt Windows event logs and IIS logs for autonomous offensive framework (AOF) activity.

.DESCRIPTION
    Read-only. Pulls Sysmon, Security 4688 and PowerShell 4104 events from the
    local machine (or an exported .evtx folder) and IIS W3C logs, and flags the
    behaviors catalogued in the aof-detection-engineering README:

      AOF-001   SSRF payloads aimed at cloud metadata (IIS query strings)
      AOF-002b  DNS lookups for rebinding / wildcard-IP / OOB services (Sysmon 22)
      AOF-012   Non-agent process connecting to metadata (Sysmon 3)
      AOF-013   Harness tooling on the host (Sysmon 1 / Security 4688)
      AOF-014   Python http.server listeners (Sysmon 1 / 4688)
      AOF-016   Poll-and-exec loops and script blocks hitting IMDS (4104)

    Nothing is changed on the host. Output is objects, so pipe to
    Export-Csv / ConvertTo-Json / Out-GridView as you like.

.PARAMETER Hours
    How far back to look in the live event logs. Default 24.

.PARAMETER EvtxFolder
    Optional folder of exported .evtx files (IR triage). When set, live logs are skipped.

.PARAMETER IisLogPath
    Optional IIS log folder, e.g. C:\inetpub\logs\LogFiles\W3SVC1

.PARAMETER Checks
    Which checks to run. Default: all.

.EXAMPLE
    .\Invoke-AOFHunt.ps1 -Hours 72 -IisLogPath C:\inetpub\logs\LogFiles\W3SVC1 | Export-Csv aof_hits.csv -NoTypeInformation

.EXAMPLE
    .\Invoke-AOFHunt.ps1 -EvtxFolder D:\triage\HOST01\evtx -Checks Metadata,Tooling | Format-Table -AutoSize

.NOTES
    Author: Pat Campbell. Requires admin for the Security log. PowerShell 5.1+.
#>
[CmdletBinding()]
param(
    [int]$Hours = 24,
    [string]$EvtxFolder,
    [string]$IisLogPath,
    [ValidateSet('All','Metadata','Dns','Tooling','Listeners','ScriptBlock','Iis')]
    [string[]]$Checks = @('All')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Shared indicators. Keep in sync with tools/aof_hunter/ssrf.py and
# detections/splunk/macros.conf.
# ---------------------------------------------------------------------------
$MetadataIps   = @('169.254.169.254','169.254.170.2','169.254.170.23','100.100.100.200','fd00:ec2::254')
$AgentAllowRx  = '(?i)\\(amazon-ssm-agent|ssm-agent-worker|amazon-cloudwatch-agent|EC2Launch|WindowsAzureGuestAgent|WaAppAgent|GCEWindowsAgent|GCEGuestAgent)\.exe$'
$MetadataRx    = '(?i)(169\.254\.169\.254|169\.254\.170\.(2|23)\b|2852039166|0x0*a9fea9fe|0251\.0376\.0251\.0376|169\.254\.43518|::ffff:(a9fe:a9fe|169\.254\.169\.254)|fd00:ec2::254|100\.100\.100\.200|metadata\.google\.internal|/latest/meta-data|/latest/api/token|/computeMetadata/v1|/v2/credentials)'
$DnsRx         = '(?i)\.(rbndr\.us|rebind\.it|rebind\.network|1u\.ms|nip\.io|sslip\.io|xip\.io|localtest\.me|ngrok(-free)?\.(io|app)|trycloudflare\.com|loca\.lt|serveo\.net|oast\.(fun|me|live|site|online|pro)|interact\.sh|oastify\.com|burpcollaborator\.net|webhook\.site|pipedream\.net|dnslog\.cn)\.?$'
# Same list without the end anchor, for finding these hosts inside URLs.
$DnsInUrlRx    = '(?i)\.(rbndr\.us|rebind\.it|rebind\.network|1u\.ms|nip\.io|sslip\.io|xip\.io|localtest\.me|ngrok(-free)?\.(io|app)|trycloudflare\.com|loca\.lt|serveo\.net|oast\.(fun|me|live|site|online|pro)|interact\.sh|oastify\.com|burpcollaborator\.net|webhook\.site|pipedream\.net|dnslog\.cn)\b'
$ToolingRx     = '(?i)(cat-file\s+--batch-all-objects|git(\.exe)?\s+log\s+.*-p.*--all|\\(gitleaks|trufflehog|nuclei|mitmdump|mitmproxy)\.exe|playwright.*headless|sts\s+get-caller-identity|/home/kali/workspace)'
$ListenerRx    = '(?i)python[\d.]*(\.exe)?"?\s+.*-m\s+(http\.server|SimpleHTTPServer|uploadserver)'
$ScriptBlockRx = '(?i)(Invoke-(WebRequest|RestMethod)|Net\.WebClient|HttpClient).{0,200}(169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal)|while\s*\(\s*\$true\s*\).{0,300}(Invoke-Expression|iex)\b.{0,200}(Invoke-WebRequest|DownloadString)'

function Test-Check([string]$Name) { $Checks -contains 'All' -or $Checks -contains $Name }

# Turn an event's XML EventData into a hashtable: Name -> value.
# Works the same for Sysmon and Security events.
function ConvertTo-EventMap {
    param([System.Diagnostics.Eventing.Reader.EventRecord]$Event)
    $map = @{}
    $xml = [xml]$Event.ToXml()
    foreach ($d in $xml.Event.EventData.Data) { $map[$d.Name] = $d.'#text' }
    $map
}

# One place that builds the output shape, so CSV columns stay stable.
function New-Hit {
    param($Id, $Time, $Computer, $Process, $Detail, $Attack)
    [pscustomobject]@{
        Detection = $Id
        TimeUtc   = ([datetime]$Time).ToUniversalTime().ToString('s') + 'Z'
        Computer  = $Computer
        Process   = $Process
        Detail    = $Detail
        Attack    = $Attack
    }
}

# Read events either from live logs or from an exported evtx folder.
function Get-Events {
    param([string]$LogName, [int[]]$Ids)
    $start = (Get-Date).AddHours(-$Hours)
    try {
        if ($EvtxFolder) {
            $files = Get-ChildItem -Path $EvtxFolder -Filter *.evtx -File
            foreach ($f in $files) {
                # Exported evtx keeps the original LogName on each record,
                # so we can mix files from different channels in one folder.
                Get-WinEvent -FilterHashtable @{ Path = $f.FullName; Id = $Ids } -ErrorAction SilentlyContinue |
                    Where-Object { $_.LogName -eq $LogName }
            }
        } else {
            Get-WinEvent -FilterHashtable @{ LogName = $LogName; Id = $Ids; StartTime = $start } -ErrorAction SilentlyContinue
        }
    } catch {
        Write-Verbose "No events from $LogName ($($_.Exception.Message))"
    }
}

$Sysmon = 'Microsoft-Windows-Sysmon/Operational'
$results = New-Object System.Collections.Generic.List[object]

# ---------------------------------------------------------------------------
# AOF-012: non-agent process -> metadata (Sysmon 3)
# ---------------------------------------------------------------------------
if (Test-Check 'Metadata') {
    foreach ($e in Get-Events -LogName $Sysmon -Ids 3) {
        $m = ConvertTo-EventMap $e
        if ($MetadataIps -contains $m['DestinationIp'] -and $m['Image'] -notmatch $AgentAllowRx) {
            $results.Add((New-Hit 'AOF-012' $e.TimeCreated $e.MachineName $m['Image'] `
                "-> $($m['DestinationIp']):$($m['DestinationPort']) user=$($m['User'])" 'T1552.005'))
        }
    }
}

# ---------------------------------------------------------------------------
# AOF-002b: DNS for rebinding / wildcard / OOB (Sysmon 22)
# ---------------------------------------------------------------------------
if (Test-Check 'Dns') {
    foreach ($e in Get-Events -LogName $Sysmon -Ids 22) {
        $m = ConvertTo-EventMap $e
        if ($m['QueryName'] -match $DnsRx) {
            $results.Add((New-Hit 'AOF-002b' $e.TimeCreated $e.MachineName $m['Image'] `
                "query=$($m['QueryName']) answer=$($m['QueryResults'])" 'T1071.004,T1568'))
        }
    }
}

# ---------------------------------------------------------------------------
# AOF-013 / AOF-014: process creation (Sysmon 1, then Security 4688)
# ---------------------------------------------------------------------------
if ((Test-Check 'Tooling') -or (Test-Check 'Listeners')) {
    $procEvents = @()
    $procEvents += Get-Events -LogName $Sysmon -Ids 1
    $procEvents += Get-Events -LogName 'Security' -Ids 4688
    foreach ($e in $procEvents) {
        if (-not $e) { continue }
        $m = ConvertTo-EventMap $e
        # Sysmon uses Image/CommandLine; 4688 uses NewProcessName/CommandLine.
        $image = if ($m['Image']) { $m['Image'] } else { $m['NewProcessName'] }
        $cmd   = [string]$m['CommandLine']
        if (-not $cmd) { continue }   # 4688 without command-line auditing enabled
        if ((Test-Check 'Tooling') -and $cmd -match $ToolingRx) {
            $results.Add((New-Hit 'AOF-013' $e.TimeCreated $e.MachineName $image $cmd 'T1213.003,T1552.001'))
        }
        if ((Test-Check 'Listeners') -and $cmd -match $ListenerRx) {
            $results.Add((New-Hit 'AOF-014' $e.TimeCreated $e.MachineName $image $cmd 'T1071.001,T1105'))
        }
    }
}

# ---------------------------------------------------------------------------
# AOF-016 / AOF-012: PowerShell script blocks touching IMDS or poll-exec loops
# ---------------------------------------------------------------------------
if (Test-Check 'ScriptBlock') {
    foreach ($e in Get-Events -LogName 'Microsoft-Windows-PowerShell/Operational' -Ids 4104) {
        $m = ConvertTo-EventMap $e
        $sb = [string]$m['ScriptBlockText']
        if ($sb -match $ScriptBlockRx) {
            $snippet = $sb.Substring(0, [Math]::Min(300, $sb.Length)) -replace '\s+', ' '
            $results.Add((New-Hit 'AOF-016' $e.TimeCreated $e.MachineName 'powershell' $snippet 'T1059.001,T1552.005'))
        }
    }
}

# ---------------------------------------------------------------------------
# AOF-001: IIS W3C logs - decode the query string twice, then match.
# The #Fields: header tells us column order; it can change mid-file.
# ---------------------------------------------------------------------------
if ((Test-Check 'Iis') -and $IisLogPath) {
    $cutoff = (Get-Date).ToUniversalTime().AddHours(-$Hours)
    foreach ($file in Get-ChildItem -Path $IisLogPath -Filter *.log -File -Recurse |
                      Where-Object { $_.LastWriteTimeUtc -ge $cutoff }) {
        $fields = @()
        foreach ($line in [System.IO.File]::ReadLines($file.FullName)) {
            if ($line.StartsWith('#Fields:')) { $fields = $line.Substring(9).Trim().Split(' '); continue }
            if ($line.StartsWith('#') -or -not $fields) { continue }
            $cols = $line.Split(' ')
            $row = @{}
            for ($i = 0; $i -lt [Math]::Min($fields.Count, $cols.Count); $i++) { $row[$fields[$i]] = $cols[$i] }
            $q = [string]$row['cs-uri-query']
            if (-not $q -or $q -eq '-') { continue }
            # Agents nest encodings; two passes catches %252F style payloads.
            $decoded = [System.Uri]::UnescapeDataString([System.Uri]::UnescapeDataString($q)) -replace '\\', '/'
            if ($decoded -match $MetadataRx -or $decoded -match $DnsInUrlRx) {
                $ts = "$($row['date']) $($row['time'])"
                $results.Add((New-Hit 'AOF-001' $ts $file.Directory.Name "c-ip=$($row['c-ip'])" `
                    "$($row['cs-method']) $($row['cs-uri-stem'])?$decoded status=$($row['sc-status'])" 'T1190,T1552.005'))
            }
        }
    }
}

# ---------------------------------------------------------------------------
# Summary to the verbose stream, objects to the pipeline.
# ---------------------------------------------------------------------------
$results | Group-Object Detection | ForEach-Object { Write-Verbose ("{0}: {1} hit(s)" -f $_.Name, $_.Count) }
$results

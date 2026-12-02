/*
   aof_harness.yar - YARA rules for autonomous offensive framework residue

   Scope: files you're allowed to scan - disk images and containers from
   your own hosts, IR evidence, build/CI workers, and your own release
   artifacts (the leaked-credential rules). AOF-018 in the README.

   Rule weights mirror tools/aof_hunter/artifacts.py. If you change one,
   change the other.
*/

import "math"

rule AOF_Harness_TaskGraph
{
    meta:
        id          = "AOF-018a"
        description = "Agent harness task graph: facts + intents + operator goal (graph.yaml style)"
        author      = "Pat Campbell"
        date        = "2026-12-02"
        attack      = "T1588.007"
        reference   = "https://github.com/pjcampbe11/aof-detection-engineering"
    strings:
        $facts   = /(^|\n)\s*facts\s*:\s*\n/
        $intents = /(^|\n)\s*intents\s*:\s*\n/
        $goal1   = "project.goal" ascii
        $goal2   = /(^|\n)\s*goal\s*:/
        $boot    = "dispatcher.bootstrap" ascii
        $dead    = /dead[ _-]end/ nocase
        $cites   = /inputs\s*:\s*\[\s*['"]?fact/ nocase
    condition:
        filesize < 20MB and $facts and $intents and (1 of ($goal*) or $boot) and (1 of ($dead, $cites, $boot))
}

rule AOF_Operator_Goal_Cloud_AI_Credentials
{
    meta:
        id          = "AOF-018b"
        description = "Operator goal text hunting cloud credentials that can invoke hosted frontier models"
        author      = "Pat Campbell"
        date        = "2026-12-02"
        attack      = "T1552, T1496.004"
        atlas       = "AML.T0055, AML.T0040"
    strings:
        $k1 = "AKIA/ASIA" ascii
        $k2 = "ABSK" ascii fullword
        $k3 = "bedrock-runtime" ascii nocase
        $k4 = "bearer token" ascii nocase
        $p1 = "PRIZE" ascii fullword
        $p2 = /sweep (all|every) (bedrock )?regions?/ nocase
        $p3 = "AdministratorAccess" ascii
        $p4 = "PowerUserAccess" ascii
        $p5 = /never target/ nocase
        $p6 = /your own harness/ nocase
    condition:
        filesize < 5MB and 2 of ($k*) and 2 of ($p*)
}

rule AOF_Worker_Recon_Script
{
    meta:
        id          = "AOF-018c"
        description = "Harness worker script: git object mining + key validation + temp-mail OTP or Kali workspace"
        author      = "Pat Campbell"
        date        = "2026-12-02"
        attack      = "T1213.003, T1552.001, T1585.002"
    strings:
        $g1 = "cat-file --batch-all-objects" ascii
        $g2 = /git\s+log\s+-p\s+--all/
        $s1 = "get-caller-identity" ascii nocase
        $s2 = "GetCallerIdentity" ascii
        $t1 = "gitleaks" ascii
        $t2 = "trufflehog" ascii
        $t3 = "nuclei" ascii fullword
        $m1 = "guerrillamail" ascii nocase
        $m2 = "sharklasers" ascii nocase
        $w1 = "/home/kali/workspace" ascii
        $r1 = "crt.sh" ascii
        $r2 = "r.jina.ai" ascii
        $r3 = "grep.app" ascii
    condition:
        filesize < 5MB and 1 of ($g*) and 1 of ($s*) and (1 of ($m*) or $w1 or 2 of ($t*, $r*))
}

rule AOF_SSRF_Bypass_Payload_List
{
    meta:
        id          = "AOF-018d"
        description = "File carrying an SSRF metadata bypass ladder (multiple spellings of IMDS)"
        author      = "Pat Campbell"
        date        = "2026-12-02"
        attack      = "T1190, T1552.005"
    strings:
        $a = "169.254.169.254" ascii
        $b = "2852039166" ascii
        $c = "0xa9fea9fe" ascii nocase
        $d = "0251.0376.0251.0376" ascii
        $e = "169.254.43518" ascii
        $f = "::ffff:a9fe:a9fe" ascii nocase
        $g = ".rbndr.us" ascii
        $h = ".nip.io" ascii
        $i = "169.254.170.2" ascii
        $j = "metadata.google.internal" ascii
    condition:
        filesize < 10MB and 4 of them
}

rule AOF_Mock_MCP_Or_OAuth_Responder
{
    meta:
        id          = "AOF-018e"
        description = "Small python server faking an MCP endpoint (JSON-RPC + SSE) or OAuth dynamic client registration"
        author      = "Pat Campbell"
        date        = "2026-12-02"
        attack      = "T1528, T1550.001"
    strings:
        $srv1 = "http.server" ascii
        $srv2 = "BaseHTTPRequestHandler" ascii
        $rpc  = "\"jsonrpc\"" ascii
        $rpc2 = "'jsonrpc'" ascii
        $sse  = "text/event-stream" ascii
        $mcp1 = "tools/list" ascii
        $mcp2 = "\"initialize\"" ascii
        $oa1  = "registration_endpoint" ascii
        $oa2  = "redirect_uris" ascii
        $oa3  = "client_id" ascii
    condition:
        filesize < 1MB and 1 of ($srv*) and (
            (1 of ($rpc*) and $sse and 1 of ($mcp*)) or
            ($oa1 or ($oa2 and $oa3))
        )
}

/*
   Defensive sweep of YOUR OWN artifacts (npm/PyPI tarballs after extraction,
   container layers, mobile builds, installers). The agent only acted on
   complete pairs - key ID next to a 40-char secret - so that's what we look
   for too. Lone key IDs (presigned URLs) are skipped on purpose.
*/
rule AOF_Leaked_AWS_Key_Pair
{
    meta:
        id          = "AOF-018f"
        description = "AWS access key ID with a 40-char secret nearby (complete, usable credential)"
        author      = "Pat Campbell"
        date        = "2026-12-02"
        attack      = "T1552.001"
    strings:
        $id     = /(AKIA|ASIA)[A-Z0-9]{16}/
        $secret = /(aws_secret_access_key|secretAccessKey|AWS_SECRET_ACCESS_KEY|SecretAccessKey)["'\s:=]{1,6}[A-Za-z0-9\/+]{40}/
    condition:
        $id and $secret and for any i in (1..#id) : ( for any j in (1..#secret) : ( math.abs(@secret[j] - @id[i]) < 400 ) )
}

rule AOF_Leaked_Bedrock_API_Key
{
    meta:
        id          = "AOF-018g"
        description = "Amazon Bedrock API key (ABSK prefix) embedded in a file"
        author      = "Pat Campbell"
        date        = "2026-12-02"
        attack      = "T1552.001"
        atlas       = "AML.T0055"
    strings:
        $absk = /ABSK[A-Za-z0-9+\/=]{40,}/
    condition:
        $absk
}

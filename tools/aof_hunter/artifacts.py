"""
artifacts.py - Recognize AOF harness workspaces on disk.

Use this on things you have lawful access to: a disk image or container from
one of your own compromised hosts, a seized/exported attacker staging dir
handed to you by IR, or your own build/CI workers. It does not reach out to
anything.

Agent harnesses leave a recognizable residue:

  * a task graph file holding "facts" (observations) and "intents" (worker
    tasks), plus an operator goal - graph.yaml in the case study
  * operator goal text naming credential formats (AKIA/ASIA, ABSK bearer
    tokens), target services (bedrock-runtime) and "save it as PRIZE" logic
  * worker scripts that validate keys (sts get-caller-identity), mine git
    objects (git cat-file --batch-all-objects), and automate temp-mail OTP
  * single-purpose listeners: SimpleHTTP dirs, mock MCP (JSON-RPC + SSE)
    servers, OAuth dynamic-registration responders, callback receivers

Each indicator carries a weight; a file's score is the sum of distinct
indicators it hits. Scores >= 6 are worth a human's time. The same logic
ships as YARA in detections/yara/ for teams that would rather scan with that.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import List, Tuple

# (name, weight, regex). Keep weights honest: things a normal dev repo
# also contains (sts get-caller-identity) are low; things only a credential
# hunting harness writes ("PRIZE", rotate on rate-limit) are high.
INDICATORS: List[Tuple[str, int, re.Pattern]] = [
    ("graph_facts_intents", 4, re.compile(r"(?m)^\s*(facts|intents)\s*:\s*$")),
    ("intent_cites_facts", 2, re.compile(r"(?i)\b(inputs|cites|depends_on)\s*:\s*\[?\s*['\"]?fact[-_:]?\w+")),
    ("project_goal", 3, re.compile(r"(?i)\bproject\.goal\b|^\s*goal\s*:", re.M)),
    ("dispatcher_bootstrap", 3, re.compile(r"(?i)dispatcher\.bootstrap")),
    ("dead_end_marker", 2, re.compile(r"(?i)\bdead[ _-]end\b")),
    ("aws_key_formats", 2, re.compile(r"\bAKIA/ASIA\b|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("bedrock_bearer_token", 3, re.compile(r"\bABSK[A-Za-z0-9+/=]{0,8}|bedrock bearer token", re.I)),
    ("bedrock_runtime_target", 2, re.compile(r"(?i)bedrock-runtime|InvokeModel|ListFoundationModels")),
    ("prize_logic", 4, re.compile(r"(?i)\bPRIZE\b")),
    ("sweep_all_regions", 3, re.compile(r"(?i)sweep (all|every) (bedrock )?regions?")),
    ("broad_iam_pref", 2, re.compile(r"(?i)AdministratorAccess|PowerUserAccess")),
    ("never_target_own_harness", 3, re.compile(r"(?i)(YOUR OWN harness|NEVER target)")),
    ("git_all_objects", 2, re.compile(r"git\s+cat-file\s+--batch-all-objects|git\s+log\s+-p\s+--all")),
    ("secret_scanners", 1, re.compile(r"(?i)\b(gitleaks|trufflehog|nuclei)\b")),
    ("sts_validation", 1, re.compile(r"(?i)get[-_]?caller[-_]?identity")),
    ("temp_mail_otp", 3, re.compile(r"(?i)guerrilla ?mail|sharklasers|temp-?mail.{0,40}(otp|code|verify)")),
    ("rate_limit_rotation", 3, re.compile(r"(?i)(rate.?limit|429).{0,80}(new|fresh|rotate).{0,20}(account|signup|proxy)")),
    ("metadata_targets", 2, re.compile(r"169\.254\.169\.254|169\.254\.170\.2|0xa9fea9fe|2852039166|a9fea9fe\.rbndr")),
    ("mock_mcp_server", 2, re.compile(r"(?i)jsonrpc.{0,40}2\.0.{0,200}(tools/list|initialize)|text/event-stream")),
    ("oauth_dyn_registration", 2, re.compile(r"(?i)/register.{0,80}(client_id|redirect_uris)|registration_endpoint")),
    ("simplehttp_listener", 1, re.compile(r"http\.server|SimpleHTTPRequestHandler")),
    ("kali_workspace", 2, re.compile(r"/home/kali/workspace")),
    ("crt_sh_recon", 1, re.compile(r"(?i)crt\.sh|certspotter|rapiddns|hackertarget|web\.archive\.org/cdx")),
]

SCAN_EXT = {".yaml", ".yml", ".json", ".md", ".txt", ".py", ".sh", ".js", ".ts", ".log", ".jsonl", ""}
MAX_BYTES = 5 * 1024 * 1024


@dataclass
class ArtifactHit:
    path: str
    score: int
    indicators: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"path": self.path, "score": self.score, "indicators": self.indicators}


def score_text(text: str) -> Tuple[int, List[str]]:
    hits = [(n, w) for n, w, rx in INDICATORS if rx.search(text)]
    return sum(w for _, w in hits), [n for n, _ in hits]


def scan_path(root: str, min_score: int = 6) -> List[ArtifactHit]:
    """Walk root (file or dir), score each text-ish file, return the noisy ones."""
    paths = []
    if os.path.isfile(root):
        paths = [root]
    else:
        for dp, _, fns in os.walk(root):
            for fn in fns:
                paths.append(os.path.join(dp, fn))
    out: List[ArtifactHit] = []
    for p in paths:
        if os.path.splitext(p)[1].lower() not in SCAN_EXT:
            continue
        try:
            if os.path.getsize(p) > MAX_BYTES:
                continue
            with open(p, "r", encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            continue
        score, names = score_text(text)
        if score >= min_score:
            out.append(ArtifactHit(path=p, score=score, indicators=names))
    out.sort(key=lambda h: -h.score)
    return out

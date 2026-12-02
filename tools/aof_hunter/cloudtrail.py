"""
cloudtrail.py - CloudTrail analytics for credential-hunting AOFs.

Four behaviors from the case study translate directly into CloudTrail:

  1. s3_key_guessing     - bursts of failed object reads on secret-shaped
                           keys (.env, .aws/credentials, *.tfstate ...)
  2. anon_bucket_recon   - anonymous GetBucketPolicy / GetBucketAcl reads
  3. bedrock_region_sweep- one credential touching Bedrock in many regions
                           in a short window ("if home region fails, sweep
                           ALL Bedrock regions" was literally in the prompt)
  4. validate_then_use   - sts:GetCallerIdentity from an IP that then calls
                           Bedrock (or anything) with the same key: the
                           agent's "is this key live?" step followed by use.

S3 object-level events need data events enabled on the trail (or use S3
server access logs). Bedrock InvokeModel shows up as a data event too on
current trails; management events still catch ListFoundationModels,
GetFoundationModelAvailability and model-access changes.
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Dict, List, Set

from .logs import CloudTrailEvent

# Object keys an agent guesses when it's hunting for secrets/config.
SECRET_KEY_RE = re.compile(
    r"(?i)(^|/)(\.env(\.[\w-]+)?|\.aws/(credentials|config)|credentials(\.json)?|"
    r"[\w.-]*\.tfstate(\.backup)?|terraform\.tfvars|\.git/config|id_rsa|"
    r"\.npmrc|\.pypirc|\.docker/config\.json|kubeconfig|\.kube/config|"
    r"secrets?\.(ya?ml|json)|config\.(ya?ml|json)|settings\.py|"
    r"application(-\w+)?\.(properties|ya?ml)|wp-config\.php|\.netrc|"
    r"service[-_]?account[\w-]*\.json)$"
)

FAIL_CODES = {"AccessDenied", "NoSuchKey", "AllAccessDisabled", "NoSuchBucket", "403", "404"}


@dataclass
class Finding:
    rule: str
    actor: str
    summary: str
    first_seen: str
    last_seen: str
    count: int
    evidence: List[str] = field(default_factory=list)
    attack: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def s3_key_guessing(events: List[CloudTrailEvent], min_fails: int = 25,
                    min_secret_keys: int = 5) -> List[Finding]:
    """Failed GetObject/HeadObject bursts that lean on secret-shaped keys."""
    by_actor: Dict[str, List[CloudTrailEvent]] = defaultdict(list)
    for e in events:
        if e.event_source == "s3.amazonaws.com" and e.event_name in ("GetObject", "HeadObject") \
                and e.error_code in FAIL_CODES:
            by_actor[e.source_ip or e.arn or "anonymous"].append(e)

    out = []
    for actor, evs in by_actor.items():
        secret_hits = sorted({e.key for e in evs if SECRET_KEY_RE.search(e.key)})
        if len(evs) >= min_fails and len(secret_hits) >= min_secret_keys:
            out.append(Finding(
                rule="s3_key_guessing", actor=actor,
                summary=f"{len(evs)} failed object reads across {len({e.key for e in evs})} keys, "
                        f"{len(secret_hits)} secret-shaped",
                first_seen=evs[0].ts.isoformat(), last_seen=evs[-1].ts.isoformat(),
                count=len(evs), evidence=secret_hits[:15],
                attack=["T1619", "T1530", "T1552.001", "T1595.003"],
            ))
    return out


def anon_bucket_recon(events: List[CloudTrailEvent]) -> List[Finding]:
    """Anonymous reads of bucket policy / ACL / listing."""
    names = {"GetBucketPolicy", "GetBucketAcl", "GetBucketPolicyStatus",
             "ListObjects", "ListObjectsV2", "GetBucketLocation"}
    by_actor: Dict[str, List[CloudTrailEvent]] = defaultdict(list)
    for e in events:
        if e.event_source == "s3.amazonaws.com" and e.event_name in names and \
                (e.identity_type in ("AWSAccount", "Anonymous", "") and not e.arn):
            by_actor[e.source_ip or "unknown"].append(e)
    return [Finding(
        rule="anon_bucket_recon", actor=a,
        summary=f"{len(v)} anonymous bucket metadata reads on {len({e.bucket for e in v})} bucket(s)",
        first_seen=v[0].ts.isoformat(), last_seen=v[-1].ts.isoformat(), count=len(v),
        evidence=sorted({f"{e.event_name}:{e.bucket}:{e.error_code or 'OK'}" for e in v})[:15],
        attack=["T1619", "T1580"],
    ) for a, v in by_actor.items() if len(v) >= 3]


def bedrock_region_sweep(events: List[CloudTrailEvent], window_minutes: int = 60,
                         min_regions: int = 3) -> List[Finding]:
    """One access key calling Bedrock in >= min_regions regions inside the window."""
    by_key: Dict[str, List[CloudTrailEvent]] = defaultdict(list)
    for e in events:
        if e.event_source in ("bedrock.amazonaws.com", "bedrock-runtime.amazonaws.com"):
            by_key[e.access_key or e.arn].append(e)

    out = []
    win = timedelta(minutes=window_minutes)
    for key, evs in by_key.items():
        # Sliding window over sorted events.
        left = 0
        best: Set[str] = set()
        best_span = (evs[0], evs[0])
        for right in range(len(evs)):
            while evs[right].ts - evs[left].ts > win:
                left += 1
            regions = {e.region for e in evs[left:right + 1]}
            if len(regions) > len(best):
                best, best_span = regions, (evs[left], evs[right])
        if len(best) >= min_regions:
            errs = sum(1 for e in evs if e.error_code)
            out.append(Finding(
                rule="bedrock_region_sweep", actor=key,
                summary=f"Bedrock calls in {len(best)} regions within {window_minutes}m "
                        f"({errs} errors of {len(evs)} calls)",
                first_seen=best_span[0].ts.isoformat(), last_seen=best_span[1].ts.isoformat(),
                count=len(evs),
                evidence=sorted(best) + sorted({e.event_name for e in evs}),
                attack=["T1078.004", "T1526", "T1496.004", "AML.T0040"],
            ))
    return out


# Internal ranges spelled out explicitly. ipaddress.is_global would also
# exclude the RFC 5737 documentation ranges our sample data uses.
_INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
    "169.254.0.0/16", "127.0.0.0/8", "fc00::/7", "fe80::/10", "::1/128")]


def _is_external_ip(ip: str) -> bool:
    """True for a routable public IP. CloudTrail also uses service names
    (e.g. 'bedrock.amazonaws.com') as sourceIPAddress - those are False."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not any(addr in net for net in _INTERNAL_NETS) and not addr.is_loopback


def validate_then_use(events: List[CloudTrailEvent], follow_minutes: int = 30) -> List[Finding]:
    """GetCallerIdentity, then the same key used from the same IP soon after.

    On its own GetCallerIdentity is noise - every SDK and CLI calls it. The
    tell is the pairing: a key that's validated from an IP and then pointed
    at Bedrock (or IAM/permissions discovery) from that IP within minutes.
    """
    interesting_sources = {"bedrock.amazonaws.com", "bedrock-runtime.amazonaws.com", "iam.amazonaws.com"}
    out = []
    win = timedelta(minutes=follow_minutes)
    # Workloads inside your VPC validate their own role all day; the case we
    # care about is a key being tested from the internet.
    sts_calls = [e for e in events if e.event_name == "GetCallerIdentity" and _is_external_ip(e.source_ip)]
    for s in sts_calls:
        follow = [e for e in events
                  if e.access_key == s.access_key and e.source_ip == s.source_ip
                  and e.event_source in interesting_sources
                  and timedelta(0) <= e.ts - s.ts <= win]
        if follow:
            out.append(Finding(
                rule="validate_then_use", actor=f"{s.access_key}@{s.source_ip}",
                summary=f"sts:GetCallerIdentity followed by {len(follow)} "
                        f"Bedrock/IAM calls within {follow_minutes}m",
                first_seen=s.ts.isoformat(), last_seen=follow[-1].ts.isoformat(),
                count=len(follow) + 1,
                evidence=sorted({f"{e.event_source}:{e.event_name}" for e in follow}),
                attack=["T1078.004", "T1087.004", "T1069.003", "AML.T0012"],
            ))
    # Collapse duplicates (same key+ip validated repeatedly).
    dedup: Dict[str, Finding] = {}
    for f in out:
        if f.actor not in dedup:
            dedup[f.actor] = f
        else:
            dedup[f.actor].count += f.count
    return list(dedup.values())


def run_all(events: List[CloudTrailEvent]) -> List[Finding]:
    return (s3_key_guessing(events) + anon_bucket_recon(events)
            + bedrock_region_sweep(events) + validate_then_use(events))

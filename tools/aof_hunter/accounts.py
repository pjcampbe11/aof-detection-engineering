"""
accounts.py - Stitch disposable accounts back into one campaign.

The single most useful thing in the source incident was not a signature. It
was correlation: no individual account looked bad enough to matter, because
the agent threw each one away the moment a rate limit fired. Grouping the
accounts by what they *shared* (source IPs, email domains, callback hosts
they asked the server to fetch) revealed one operator.

This module does that grouping with union-find:

  * every account is a node
  * every shared attribute value links the accounts that used it
  * connected components = campaigns

Attributes that everybody shares (a big corporate NAT, gmail.com) would glue
the whole user base into one blob, so values used by more than
`max_fanout` accounts are ignored, and common webmail domains are excluded
from email-domain linking by default.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Set

from .logs import WebEvent
from .ssrf import _extract_host, extract_urls, normalize_ip, scan_request

# Webmail domains are too common to link on. Disposable domains are the
# opposite - they're the strongest link there is.
COMMON_MAIL_DOMAINS = {
    "gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "icloud.com",
    "proton.me", "protonmail.com", "aol.com", "live.com", "msn.com",
}

# Seed list of disposable / temp-mail providers. Extend from your own
# signup data; the reference indicators in iocs/ are actor-owned domains.
DISPOSABLE_MAIL_DOMAINS = {
    "guerrillamail.com", "guerrillamail.net", "guerrillamail.org", "sharklasers.com",
    "grr.la", "guerrillamailblock.com", "pokemail.net", "spam4.me",
    "mailinator.com", "10minutemail.com", "temp-mail.org", "tempmail.dev",
    "yopmail.com", "getnada.com", "dispostable.com", "trashmail.com",
    "maildrop.cc", "mohmal.com", "emailondeck.com", "tempmailo.com",
}


class _UnionFind:
    def __init__(self):
        self.parent: Dict[str, str] = {}

    def find(self, x: str) -> str:
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]  # path halving
            x = self.parent[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


@dataclass
class Campaign:
    accounts: Set[str] = field(default_factory=set)
    ips: Set[str] = field(default_factory=set)
    email_domains: Set[str] = field(default_factory=set)
    callback_hosts: Set[str] = field(default_factory=set)
    disposable_domains: Set[str] = field(default_factory=set)
    ssrf_hits: int = 0          # SSRF findings raised by these accounts
    signups: int = 0            # signup events seen for these accounts
    rate_limited: int = 0       # 429 responses - the rotation trigger
    first_seen: str = ""
    last_seen: str = ""

    @property
    def signals(self) -> List[str]:
        """Why this cluster is worth a look. Empty = shared infra only."""
        sig = []
        if self.disposable_domains:
            sig.append("disposable_email")
        if self.ssrf_hits:
            sig.append("ssrf_payloads")
        if self.signups and self.rate_limited:
            sig.append("signup_after_rate_limit")
        if self.email_domains and len(self.accounts) >= 3 and \
                len(self.email_domains - COMMON_MAIL_DOMAINS) == len(self.email_domains) <= 3 and self.signups:
            sig.append("new_accounts_on_uncommon_domains")
        return sig

    def to_dict(self) -> dict:
        return {
            "account_count": len(self.accounts),
            "signals": self.signals,
            "ssrf_hits": self.ssrf_hits,
            "signups": self.signups,
            "rate_limited": self.rate_limited,
            "accounts": sorted(self.accounts),
            "ips": sorted(self.ips),
            "email_domains": sorted(self.email_domains),
            "disposable_domains": sorted(self.disposable_domains),
            "callback_hosts": sorted(self.callback_hosts),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }


def cluster_accounts(
    events: Iterable[WebEvent],
    min_accounts: int = 3,
    max_fanout: int = 20,
    require_signal: bool = True,
    extra_disposable: Iterable[str] = (),
) -> List[Campaign]:
    """Group accounts that share infrastructure. Returns clusters >= min_accounts."""
    disposable = DISPOSABLE_MAIL_DOMAINS | {d.lower() for d in extra_disposable}

    # attribute value -> accounts that used it
    links: Dict[str, Set[str]] = defaultdict(set)
    per_account: Dict[str, Dict[str, Set[str]]] = defaultdict(lambda: defaultdict(set))
    seen_times: Dict[str, List[str]] = defaultdict(list)
    counters: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))

    for ev in events:
        acct = ev.account or (f"email:{ev.email}" if ev.email else "")
        if not acct:
            continue
        seen_times[acct].append(ev.ts.isoformat())
        counters[acct]["signups"] += ev.event == "signup"
        counters[acct]["rate_limited"] += ev.status == 429
        counters[acct]["ssrf"] += len(scan_request(ev.path, ev.query, ev.body))
        if ev.src_ip:
            links[f"ip:{ev.src_ip}"].add(acct)
            per_account[acct]["ips"].add(ev.src_ip)
        dom = ev.email_domain
        if dom:
            per_account[acct]["email_domains"].add(dom)
            if dom not in COMMON_MAIL_DOMAINS:
                links[f"mail:{dom}"].add(acct)
            if dom in disposable or any(dom.endswith("." + d) for d in disposable):
                per_account[acct]["disposable"].add(dom)
        # Callback hosts: every external host this account asked our server
        # to fetch. Popular hosts (github.com etc.) get dropped by max_fanout
        # below; an attacker's private redirector is shared by only its
        # own accounts, which is exactly the link we want.
        for url in extract_urls(f"{ev.query} {ev.body}"):
            try:
                _, host = _extract_host(url)
            except ValueError:
                continue
            if host and not normalize_ip(host):
                links[f"cb:{host}"].add(acct)
                per_account[acct]["callbacks"].add(host)

    uf = _UnionFind()
    for acct in per_account:
        uf.find(acct)
    for key, accts in links.items():
        if len(accts) < 2 or len(accts) > max_fanout:
            continue
        accts = sorted(accts)
        for other in accts[1:]:
            uf.union(accts[0], other)

    groups: Dict[str, Campaign] = defaultdict(Campaign)
    for acct, attrs in per_account.items():
        c = groups[uf.find(acct)]
        c.accounts.add(acct)
        c.ips |= attrs["ips"]
        c.email_domains |= attrs["email_domains"]
        c.callback_hosts |= attrs["callbacks"]
        c.disposable_domains |= attrs["disposable"]
        c.ssrf_hits += counters[acct]["ssrf"]
        c.signups += counters[acct]["signups"]
        c.rate_limited += counters[acct]["rate_limited"]
        times = sorted(seen_times[acct])
        if times:
            c.first_seen = min(filter(None, [c.first_seen, times[0]]))
            c.last_seen = max(filter(None, [c.last_seen, times[-1]]))

    out = [c for c in groups.values() if len(c.accounts) >= min_accounts
           and (c.signals or not require_signal)]
    out.sort(key=lambda c: -len(c.accounts))
    return out

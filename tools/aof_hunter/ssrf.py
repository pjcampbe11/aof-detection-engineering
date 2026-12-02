"""
ssrf.py - Find SSRF payloads hidden in user-supplied URLs.

Autonomous offensive frameworks (AOFs) don't send one SSRF probe. They walk a
bypass ladder: plain 169.254.169.254, then decimal / hex / octal forms of the
same address, then malformed URLs that confuse parsers, then redirectors and
DNS-rebinding names. A detection that only string-matches "169.254.169.254"
catches the first rung and misses the rest.

This module takes any URL (or any string that might contain URLs), pulls the
host out, and answers one question: "if a server fetched this, where would it
really go?" It does that by:

  1. Extracting every URL-looking value from a request (query params,
     URL-encoded blobs, JSON bodies passed through as strings).
  2. Normalizing the host the way inet_aton() and most HTTP clients do, so
     2852039166, 0xa9fea9fe, 0251.0376.0251.0376 and 169.254.43518 all
     collapse to 169.254.169.254.
  3. Decoding wildcard-DNS names (nip.io / sslip.io) and rebinding names
     (rbndr.us style "<hexA>.<hexB>.rbndr.us") back to the IPs they resolve to.
  4. Classifying the result: cloud metadata, loopback, private, link-local,
     rebinding, wildcard-DNS, tunnel/callback service, or clean.

Only the Python standard library is used so this runs anywhere a SOC analyst
can get a shell.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Iterable, List, Optional
from urllib.parse import unquote, urlsplit, parse_qsl

# ---------------------------------------------------------------------------
# Reference data
# ---------------------------------------------------------------------------

# Cloud metadata endpoints. These are the "prize" for an SSRF that wants
# credentials. Keep this list in sync with detections/*/ lookups.
METADATA_IPS = {
    "169.254.169.254": "AWS/Azure/GCP/OCI IMDS",
    "169.254.170.2": "AWS ECS task metadata (container credentials)",
    "169.254.170.23": "AWS EKS Pod Identity agent",
    "100.100.100.200": "Alibaba Cloud metadata",
    "168.63.129.16": "Azure WireServer",
    "192.0.0.192": "Oracle Cloud legacy metadata",
    "fd00:ec2::254": "AWS IMDS over IPv6",
    "fd00:ec2::23": "AWS EKS Pod Identity over IPv6",
}

# Metadata hostnames that resolve to the IPs above inside the cloud.
# Hostnames that always mean "this machine". Many filters check IPs only.
LOOPBACK_HOSTNAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback", "0"}

METADATA_HOSTNAMES = {
    "metadata.google.internal": "GCP metadata",
    "metadata.goog": "GCP metadata",
    "metadata": "GCP short name",
    "instance-data": "AWS legacy IMDS name",
    "instance-data.ec2.internal": "AWS legacy IMDS name",
    "metadata.azure.com": "Azure metadata alias",
}

# Wildcard DNS services: "<ip>.nip.io" resolves to <ip>. Used to smuggle an
# internal IP past a hostname allowlist.
WILDCARD_DNS_SUFFIXES = (
    "nip.io", "sslip.io", "xip.io", "traefik.me", "localtest.me",
    "lvh.me", "vcap.me", "1u.ms", "localh.st",
)

# DNS rebinding services. The name resolves to a public IP the first time
# (passes validation) and flips to an internal IP on the real fetch.
REBINDING_SUFFIXES = ("rbndr.us", "rebind.it", "rebind.network", "1u.ms")

# Public tunnels, redirectors and out-of-band (OOB) callback catchers. A user
# URL pointing here is not an attack by itself, but in an SSRF context it is
# how the agent bounces redirects and confirms blind fetches.
TUNNEL_OOB_SUFFIXES = (
    "ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com",
    "loca.lt", "localtunnel.me", "serveo.net", "pinggy.link", "bore.pub",
    "oast.fun", "oast.me", "oast.live", "oast.site", "oast.online",
    "oast.pro", "interact.sh", "burpcollaborator.net", "oastify.com",
    "requestbin.net", "pipedream.net", "webhook.site", "dnslog.cn",
    "canarytokens.com",
)

# Schemes that a URL-fetch feature should never accept.
DANGEROUS_SCHEMES = {"file", "gopher", "dict", "ftp", "ldap", "tftp", "jar", "netdoc"}

# Pulls URL-ish things out of free text. Deliberately loose; we validate after.
# Accepts forward or back slashes after the scheme (http:\\\\host is a
# classic parser-confusion trick).
_URL_RE = re.compile(r"(?i)\b(?:[a-z][a-z0-9+.\-]{1,15}):[/\\]{1,3}[^\s\"'<>`]+")


@dataclass
class SSRFFinding:
    """One suspicious URL and everything we learned about it."""
    raw: str                      # the URL exactly as we found it
    host: str                     # host as written (may be encoded)
    resolved_ip: Optional[str]    # where it really points, if we could tell
    categories: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    @property
    def severity(self) -> str:
        """Rough triage label. Metadata targets outrank everything else."""
        if "metadata" in self.categories:
            return "high"
        if {"loopback", "private", "link_local", "rebinding", "dangerous_scheme"} & set(self.categories):
            return "medium"
        return "low"

    def to_dict(self) -> dict:
        return {
            "raw": self.raw, "host": self.host, "resolved_ip": self.resolved_ip,
            "categories": self.categories, "notes": self.notes,
            "severity": self.severity,
        }


# ---------------------------------------------------------------------------
# IP normalization
# ---------------------------------------------------------------------------

def _parse_ipv4_part(part: str) -> Optional[int]:
    """Parse one dotted component the way inet_aton() does.

    0x prefix -> hex, leading 0 -> octal, otherwise decimal. Returns None if
    the component isn't numeric at all (so "example" is not an IP).
    """
    if not part:
        return None
    try:
        if part.lower().startswith("0x"):
            return int(part[2:] or "0", 16)
        if len(part) > 1 and part.startswith("0"):
            return int(part, 8)
        return int(part, 10)
    except ValueError:
        return None


def normalize_ipv4(host: str) -> Optional[str]:
    """Collapse any inet_aton()-legal IPv4 spelling into dotted-quad.

    Handles the forms AOF agents cycle through:
      2852039166            -> 169.254.169.254   (single 32-bit decimal)
      0xa9fea9fe            -> 169.254.169.254   (single 32-bit hex)
      0251.0376.0251.0376   -> 169.254.169.254   (octal octets)
      169.254.43518         -> 169.254.169.254   (a.b.c with 16-bit tail)
      169.16689662          -> 169.254.169.254   (a.b with 24-bit tail)
    """
    host = host.strip("[]").rstrip(".")
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    nums = [_parse_ipv4_part(p) for p in parts]
    if any(n is None for n in nums):
        return None

    # The last component fills all remaining bytes; earlier ones are 1 byte.
    *head, tail = nums
    if any(n > 255 for n in head):
        return None
    tail_bytes = 4 - len(head)
    if tail >= 256 ** tail_bytes:
        return None
    value = 0
    for n in head:
        value = (value << 8) | n
    value = (value << (8 * tail_bytes)) | tail
    return str(ipaddress.IPv4Address(value))


def normalize_ip(host: str) -> Optional[str]:
    """Return a canonical IP string for an IPv4/IPv6 host, else None.

    IPv4-mapped IPv6 (::ffff:169.254.169.254, ::ffff:a9fe:a9fe) is unwrapped
    to its IPv4 form, because that is what the socket will actually hit.
    """
    h = host.strip("[]")
    # Strip IPv6 zone IDs like fe80::1%25eth0
    h = h.split("%")[0]
    if ":" in h:
        try:
            ip6 = ipaddress.IPv6Address(h)
        except ValueError:
            return None
        if ip6.ipv4_mapped:
            return str(ip6.ipv4_mapped)
        return str(ip6)
    return normalize_ipv4(h)


# ---------------------------------------------------------------------------
# Hostname decoding (wildcard DNS and rebinding services)
# ---------------------------------------------------------------------------

def _hex8_to_ip(label: str) -> Optional[str]:
    """'a9fea9fe' -> '169.254.169.254'. Used by rbndr.us and nip.io hex form."""
    if re.fullmatch(r"[0-9a-fA-F]{8}", label):
        return str(ipaddress.IPv4Address(int(label, 16)))
    return None


def decode_wildcard_dns(host: str) -> Optional[str]:
    """Pull the embedded IP out of a nip.io / sslip.io style name.

    Supports the three common spellings:
      169.254.169.254.nip.io
      app-169-254-169-254.sslip.io
      a9fea9fe.nip.io
    """
    h = host.lower().rstrip(".")
    for suffix in WILDCARD_DNS_SUFFIXES:
        if h == suffix or not h.endswith("." + suffix):
            continue
        prefix = h[: -(len(suffix) + 1)]
        # Dotted form: grab the last four numeric labels.
        m = re.search(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$", prefix)
        if m:
            return normalize_ipv4(".".join(m.groups()))
        # Dashed form.
        m = re.search(r"(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})$", prefix)
        if m:
            return normalize_ipv4(".".join(m.groups()))
        # Hex form.
        last = prefix.split(".")[-1].split("-")[-1]
        ip = _hex8_to_ip(last)
        if ip:
            return ip
        # Suffix matched but we couldn't decode; the default for these
        # services is 127.0.0.1, so treat it as loopback-ish.
        return None
    return None


def decode_rebinding(host: str) -> List[str]:
    """Return every IP a rebinding name could flip between.

    rbndr.us names look like <hexA>.<hexB>.rbndr.us; the resolver answers
    with A or B at random. We return both so the caller can see the internal
    one (that's the attack) next to the public decoy.
    """
    h = host.lower().rstrip(".")
    for suffix in REBINDING_SUFFIXES:
        if h.endswith("." + suffix):
            labels = h[: -(len(suffix) + 1)].split(".")
            ips = [ip for ip in (_hex8_to_ip(l) for l in labels) if ip]
            return ips
    return []


def _suffix_match(host: str, suffixes: Iterable[str]) -> Optional[str]:
    h = host.lower().rstrip(".")
    for s in suffixes:
        if h == s or h.endswith("." + s):
            return s
    return None


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

def classify_ip(ip: str) -> List[str]:
    """Bucket an IP into the categories an SSRF filter should block."""
    cats: List[str] = []
    if ip in METADATA_IPS:
        cats.append("metadata")
    addr = ipaddress.ip_address(ip)
    if addr.is_loopback or addr.is_unspecified:
        # 0.0.0.0 / :: connects to the local host on Linux - a classic
        # loopback filter bypass, so it gets the same bucket.
        cats.append("loopback")
    elif addr.is_link_local:
        cats.append("link_local")
    elif addr.is_private or addr.is_reserved or addr.is_unspecified or not addr.is_global:
        # is_private covers RFC1918 and ULA (fc00::/7). "not is_global" picks
        # up the rest of the non-routable space, e.g. CGNAT 100.64/10 where
        # Alibaba's metadata service lives.
        cats.append("private")
    return cats


def _extract_host(url: str) -> tuple[str, str]:
    """Return (scheme, host) from a URL, tolerating some parser tricks.

    Agents feed things like http://evil.com@169.254.169.254/ (userinfo trick)
    and http://169.254.169.254#@allowed.com/ (fragment trick). urlsplit gets
    both right, which is the point: we want what the *fetcher* sees.
    Backslash variants (http:\\\\host) are normalized first because several
    HTTP libraries treat backslash as a path separator.
    """
    fixed = url.replace("\\", "/")
    # Collapse scheme:/host and scheme:///host into scheme://host
    fixed = re.sub(r"^([a-zA-Z][\w+.\-]*):/+", r"\1://", fixed)
    parts = urlsplit(fixed)
    host = parts.hostname or ""
    # urlsplit lowercases and strips brackets from hostname already.
    return (parts.scheme or "").lower(), host


def analyze_url(url: str) -> Optional[SSRFFinding]:
    """Analyze one URL. Returns a finding if anything is off, else None."""
    url = url.strip()
    try:
        scheme, host = _extract_host(url)
    except ValueError:
        # urlsplit raises on some malformed IPv6 brackets - itself a signal.
        return SSRFFinding(raw=url, host="", resolved_ip=None,
                           categories=["malformed"], notes=["URL failed to parse"])

    finding = SSRFFinding(raw=url, host=host, resolved_ip=None)

    if scheme in DANGEROUS_SCHEMES:
        finding.categories.append("dangerous_scheme")
        finding.notes.append(f"scheme {scheme}:// should never reach a fetcher")

    if not host:
        return finding if finding.categories else None

    # 1. Literal or encoded IP.
    ip = normalize_ip(host)
    if ip:
        finding.resolved_ip = ip
        if ip != host.strip("[]"):
            finding.categories.append("encoded_ip")
            finding.notes.append(f"{host} is an alternate spelling of {ip}")
        finding.categories.extend(classify_ip(ip))

    # 2. Known metadata hostnames.
    if host.lower().rstrip(".") in METADATA_HOSTNAMES:
        finding.categories.append("metadata")
        finding.notes.append(METADATA_HOSTNAMES[host.lower().rstrip(".")])

    # 2b. Loopback by name.
    if host.lower().rstrip(".") in LOOPBACK_HOSTNAMES or host.lower().endswith(".localhost"):
        finding.categories.append("loopback")

    # 3. Wildcard DNS (nip.io etc).
    if _suffix_match(host, WILDCARD_DNS_SUFFIXES):
        finding.categories.append("wildcard_dns")
        embedded = decode_wildcard_dns(host)
        if embedded:
            finding.resolved_ip = embedded
            finding.notes.append(f"wildcard DNS name resolves to {embedded}")
            finding.categories.extend(classify_ip(embedded))

    # 4. DNS rebinding.
    rebind_ips = decode_rebinding(host)
    if _suffix_match(host, REBINDING_SUFFIXES):
        finding.categories.append("rebinding")
        if rebind_ips:
            finding.notes.append("rebinding pair: " + " <-> ".join(rebind_ips))
            for rip in rebind_ips:
                for c in classify_ip(rip):
                    if c not in finding.categories:
                        finding.categories.append(c)
                if rip in METADATA_IPS:
                    finding.resolved_ip = rip

    # 5. Tunnels / OOB catchers.
    oob = _suffix_match(host, TUNNEL_OOB_SUFFIXES)
    if oob:
        finding.categories.append("tunnel_or_oob")
        finding.notes.append(f"public tunnel / callback service ({oob})")

    # De-duplicate categories while keeping order.
    seen = set()
    finding.categories = [c for c in finding.categories if not (c in seen or seen.add(c))]
    return finding if finding.categories else None


def extract_urls(text: str, max_depth: int = 3) -> List[str]:
    """Find URLs in a blob, URL-decoding repeatedly to unwrap nesting.

    Redirect chains often arrive as ?url=https%3A%2F%2Fredir%2F%3Fnext%3D...
    so we decode up to max_depth times and collect everything we see.
    """
    found: List[str] = []
    current = text
    for _ in range(max_depth):
        for m in _URL_RE.finditer(current):
            u = m.group(0).rstrip(").,;]}")
            if u not in found:
                found.append(u)
            # Redirector chains embed the real target inside the outer URL
            # (https://redir.example/r?to=http://169.254.169.254/). Pull those
            # nested URLs out too, so the inner target gets classified.
            inner = u[u.find(":") + 3:]
            for n in _URL_RE.finditer(inner):
                nu = n.group(0).rstrip(").,;]}")
                if nu not in found:
                    found.append(nu)
        decoded = unquote(current)
        if decoded == current:
            break
        current = decoded
    return found


def scan_request(path: str = "", query: str = "", body: str = "") -> List[SSRFFinding]:
    """Scan every URL-ish value in a request. Also checks bare-host params.

    Some fetch endpoints take host=, target=, callback= without a scheme, so
    we also run parameter *values* through the IP/host logic directly.
    """
    findings: List[SSRFFinding] = []
    blobs = [path or "", query or "", body or ""]
    seen_raw = set()

    for blob in blobs:
        for url in extract_urls(blob):
            if url in seen_raw:
                continue
            seen_raw.add(url)
            f = analyze_url(url)
            if f:
                findings.append(f)

    # Scheme-less parameter values, e.g. ?host=0xa9fea9fe
    for k, v in parse_qsl(query or "", keep_blank_values=False):
        v = v.strip()
        if not v or "://" in v or v in seen_raw:
            continue
        if re.fullmatch(r"[\w.\-:\[\]%]+", v) and (normalize_ip(v) or "." in v):
            f = analyze_url("http://" + v)
            if f and f.categories:
                f.raw = f"{k}={v}"
                seen_raw.add(v)
                findings.append(f)
    return findings

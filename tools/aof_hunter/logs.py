"""
logs.py - Load web/app logs and CloudTrail into one simple shape.

Every shop logs HTTP differently. Rather than force a schema, the loader
accepts three inputs and maps common field names onto a WebEvent:

  * JSON Lines  (one JSON object per line - most app/WAF/ALB exports)
  * CSV         (header row required - SIEM exports)
  * Combined Log Format (Apache/Nginx access logs)

If your field names differ, extend FIELD_ALIASES rather than editing the
analyzers. The analyzers only ever see WebEvent / CloudTrailEvent.
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterator, List, Optional
from urllib.parse import urlsplit

# Field name aliases, checked in order. Left side is our name.
FIELD_ALIASES = {
    "ts": ["ts", "timestamp", "time", "@timestamp", "_time", "TimeGenerated", "date"],
    "src_ip": ["src_ip", "client_ip", "clientip", "c_ip", "cIP", "remote_addr", "ip", "source_ip"],
    "method": ["method", "http_method", "cs_method", "csMethod", "verb"],
    "url": ["url", "request_url", "uri_full"],
    "path": ["path", "uri", "uri_path", "cs_uri_stem", "csUriStem", "request_path"],
    "query": ["query", "uri_query", "cs_uri_query", "csUriQuery", "query_string", "qs"],
    "status": ["status", "status_code", "sc_status", "scStatus", "http_status"],
    "account": ["account", "account_id", "user", "user_id", "uid", "principal"],
    "email": ["email", "user_email", "signup_email"],
    "user_agent": ["user_agent", "useragent", "http_user_agent", "cs_user_agent", "ua"],
    "body": ["body", "request_body", "payload"],
    "event": ["event", "event_type", "action"],   # e.g. "signup", "request"
}


@dataclass
class WebEvent:
    ts: datetime
    src_ip: str = ""
    method: str = ""
    path: str = ""
    query: str = ""
    status: int = 0
    account: str = ""
    email: str = ""
    user_agent: str = ""
    body: str = ""
    event: str = "request"

    @property
    def email_domain(self) -> str:
        return self.email.rsplit("@", 1)[-1].lower() if "@" in self.email else ""


@dataclass
class CloudTrailEvent:
    ts: datetime
    event_source: str
    event_name: str
    region: str
    source_ip: str
    access_key: str
    arn: str
    identity_type: str
    error_code: str
    bucket: str = ""
    key: str = ""
    user_agent: str = ""


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _open(path: str):
    """Open plain or gzip text transparently."""
    if path.endswith(".gz"):
        return io.TextIOWrapper(gzip.open(path, "rb"), encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def parse_ts(value) -> datetime:
    """Parse the timestamp shapes we actually see in exports. Always UTC-aware."""
    if isinstance(value, (int, float)):
        # epoch seconds or millis
        v = value / 1000 if value > 1e11 else value
        return datetime.fromtimestamp(v, tz=timezone.utc)
    s = str(value).strip()
    if re.fullmatch(r"\d{10}(\.\d+)?", s) or re.fullmatch(r"\d{13}", s):
        return parse_ts(float(s))
    # Apache: 02/Nov/2026:14:03:11 +0000
    try:
        return datetime.strptime(s, "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
    except ValueError:
        pass
    s = s.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        dt = datetime.strptime(s[:19], "%Y-%m-%d %H:%M:%S")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _pick(row: dict, name: str, default=""):
    for alias in FIELD_ALIASES[name]:
        if alias in row and row[alias] not in (None, ""):
            return row[alias]
    return default


def _row_to_event(row: dict) -> Optional[WebEvent]:
    ts_raw = _pick(row, "ts", None)
    if ts_raw is None:
        return None
    path = str(_pick(row, "path"))
    query = str(_pick(row, "query"))
    full = str(_pick(row, "url"))
    if full and not path:
        parts = urlsplit(full)
        path, query = parts.path, query or parts.query
    if "?" in path and not query:
        path, query = path.split("?", 1)
    try:
        status = int(_pick(row, "status", 0) or 0)
    except ValueError:
        status = 0
    body = _pick(row, "body")
    if isinstance(body, (dict, list)):
        body = json.dumps(body)
    return WebEvent(
        ts=parse_ts(ts_raw),
        src_ip=str(_pick(row, "src_ip")),
        method=str(_pick(row, "method")).upper(),
        path=path, query=query.lstrip("?"), status=status,
        account=str(_pick(row, "account")),
        email=str(_pick(row, "email")),
        user_agent=str(_pick(row, "user_agent")),
        body=str(body),
        event=str(_pick(row, "event", "request")).lower(),
    )


# Apache/Nginx combined: ip - user [time] "METHOD /path?q HTTP/1.1" status size "ref" "ua"
_CLF_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<target>\S+)[^"]*" (?P<status>\d{3}) \S+'
    r'(?: "[^"]*" "(?P<ua>[^"]*)")?'
)


# ---------------------------------------------------------------------------
# public loaders
# ---------------------------------------------------------------------------

def load_web(path: str) -> List[WebEvent]:
    """Load a web/app log. Format is sniffed from the first non-blank line."""
    events: List[WebEvent] = []
    with _open(path) as fh:
        first = ""
        lines = fh.read().splitlines()
    for line in lines:
        if line.strip():
            first = line.strip()
            break
    if not first:
        return events

    if first.startswith("{"):
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                ev = _row_to_event(json.loads(line))
            except json.JSONDecodeError:
                continue
            if ev:
                events.append(ev)
    elif _CLF_RE.match(first):
        for line in lines:
            m = _CLF_RE.match(line)
            if not m:
                continue
            target = m["target"]
            p, _, q = target.partition("?")
            events.append(WebEvent(
                ts=parse_ts(m["ts"]), src_ip=m["ip"], method=m["method"],
                path=p, query=q, status=int(m["status"]),
                account="" if m["user"] == "-" else m["user"],
                user_agent=m["ua"] or "",
            ))
    else:
        reader = csv.DictReader(lines)
        for row in reader:
            ev = _row_to_event(row)
            if ev:
                events.append(ev)

    events.sort(key=lambda e: e.ts)
    return events


def iter_cloudtrail_records(path: str) -> Iterator[dict]:
    """Yield raw CloudTrail records from a {"Records":[...]} file or JSONL."""
    with _open(path) as fh:
        text = fh.read()
    text = text.strip()
    if not text:
        return
    if text.startswith("{") and '"Records"' in text[:200]:
        yield from json.loads(text).get("Records", [])
        return
    for line in text.splitlines():
        line = line.strip()
        if line:
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue


def load_cloudtrail(path: str) -> List[CloudTrailEvent]:
    out: List[CloudTrailEvent] = []
    for r in iter_cloudtrail_records(path):
        ui = r.get("userIdentity") or {}
        rp = r.get("requestParameters") or {}
        out.append(CloudTrailEvent(
            ts=parse_ts(r.get("eventTime", "1970-01-01T00:00:00Z")),
            event_source=r.get("eventSource", ""),
            event_name=r.get("eventName", ""),
            region=r.get("awsRegion", ""),
            source_ip=r.get("sourceIPAddress", ""),
            access_key=ui.get("accessKeyId", ""),
            arn=ui.get("arn", ""),
            identity_type=ui.get("type", ""),
            error_code=r.get("errorCode", "") or "",
            bucket=str(rp.get("bucketName", "")),
            key=str(rp.get("key", "")),
            user_agent=r.get("userAgent", ""),
        ))
    out.sort(key=lambda e: e.ts)
    return out

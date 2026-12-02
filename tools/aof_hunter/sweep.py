"""
sweep.py - Find machine-speed route discovery (wordlist scanning).

An agent sweeping for API routes leaves a shape no human leaves: hundreds of
distinct paths per minute, almost all 404, in short bursts that stop when a
rate limit fires and resume from new infrastructure.

We bucket requests per "actor key" (source IP by default, or account) into
fixed windows and flag a window when it crosses ALL of:
  * min_requests     - enough volume to matter
  * min_unique_paths - breadth, not one endpoint hammered
  * min_404_ratio    - mostly misses, i.e. guessing

Fixed windows are cheap and match how SPL `bin _time` and KQL `bin()` work,
so numbers from this tool line up with the SIEM queries in detections/.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List

from .logs import WebEvent


@dataclass
class SweepWindow:
    actor: str
    window_start: datetime
    requests: int
    unique_paths: int
    not_found: int
    peak_rps: int
    sample_paths: List[str]

    @property
    def ratio_404(self) -> float:
        return self.not_found / self.requests if self.requests else 0.0

    def to_dict(self) -> dict:
        return {
            "actor": self.actor,
            "window_start": self.window_start.isoformat(),
            "requests": self.requests,
            "unique_paths": self.unique_paths,
            "not_found": self.not_found,
            "ratio_404": round(self.ratio_404, 3),
            "peak_rps": self.peak_rps,
            "sample_paths": self.sample_paths,
        }


def detect_sweeps(
    events: List[WebEvent],
    window_seconds: int = 300,
    min_requests: int = 300,
    min_unique_paths: int = 150,
    min_404_ratio: float = 0.8,
    actor_field: str = "src_ip",
) -> List[SweepWindow]:
    """Return every (actor, window) that looks like a route sweep."""
    # buckets[(actor, window_epoch)] -> list of events
    buckets: Dict[tuple, List[WebEvent]] = defaultdict(list)
    for ev in events:
        actor = getattr(ev, actor_field) or "(none)"
        epoch = int(ev.ts.timestamp())
        buckets[(actor, epoch - epoch % window_seconds)].append(ev)

    hits: List[SweepWindow] = []
    for (actor, start), evs in buckets.items():
        if len(evs) < min_requests:
            continue
        paths = {e.path for e in evs}
        nf = sum(1 for e in evs if e.status == 404)
        if len(paths) < min_unique_paths or nf / len(evs) < min_404_ratio:
            continue
        # Peak requests in any single second - the "200+ rps" tell.
        per_sec: Dict[int, int] = defaultdict(int)
        for e in evs:
            per_sec[int(e.ts.timestamp())] += 1
        hits.append(SweepWindow(
            actor=actor,
            window_start=datetime.fromtimestamp(start, tz=timezone.utc),
            requests=len(evs), unique_paths=len(paths), not_found=nf,
            peak_rps=max(per_sec.values()),
            sample_paths=sorted(paths)[:10],
        ))
    hits.sort(key=lambda w: (w.window_start, -w.requests))
    return hits

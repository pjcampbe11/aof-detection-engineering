"""
aof_hunter CLI.

    python -m aof_hunter ssrf      --web access.jsonl
    python -m aof_hunter sweep     --web access.jsonl [--window 300]
    python -m aof_hunter accounts  --web app_events.jsonl
    python -m aof_hunter cloudtrail --cloudtrail trail.json
    python -m aof_hunter artifacts --path ./suspect_dir
    python -m aof_hunter all --web access.jsonl --cloudtrail trail.json --report out.md

Every subcommand prints a readable summary; add --json for machine output.
Run from the tools/ directory, or `pip install -e .` the repo root.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timezone

from . import __version__
from .accounts import cluster_accounts
from .artifacts import scan_path
from .cloudtrail import run_all as ct_run_all
from .logs import load_cloudtrail, load_web
from .ssrf import scan_request
from .sweep import detect_sweeps


# ---------------------------------------------------------------------------
# each analysis returns plain dicts so json/markdown output share one path
# ---------------------------------------------------------------------------

def do_ssrf(web_path: str) -> dict:
    events = load_web(web_path)
    rows = []
    for ev in events:
        for f in scan_request(ev.path, ev.query, ev.body):
            d = f.to_dict()
            d.update(ts=ev.ts.isoformat(), src_ip=ev.src_ip, account=ev.account,
                     path=ev.path, status=ev.status)
            rows.append(d)
    cats = Counter(c for r in rows for c in r["categories"])
    return {"events_scanned": len(events), "findings": rows, "category_counts": dict(cats)}


def do_sweep(web_path: str, window: int, actor: str) -> dict:
    events = load_web(web_path)
    hits = detect_sweeps(events, window_seconds=window, actor_field=actor)
    return {"events_scanned": len(events), "windows": [h.to_dict() for h in hits]}


def do_accounts(web_path: str, min_accounts: int, disposable: list) -> dict:
    events = load_web(web_path)
    camps = cluster_accounts(events, min_accounts=min_accounts, extra_disposable=disposable)
    return {"events_scanned": len(events), "campaigns": [c.to_dict() for c in camps]}


def do_cloudtrail(ct_path: str) -> dict:
    events = load_cloudtrail(ct_path)
    return {"events_scanned": len(events), "findings": [f.to_dict() for f in ct_run_all(events)]}


def do_artifacts(path: str, min_score: int) -> dict:
    return {"hits": [h.to_dict() for h in scan_path(path, min_score=min_score)]}


# ---------------------------------------------------------------------------
# output
# ---------------------------------------------------------------------------

def _print_text(name: str, result: dict) -> None:
    print(f"\n== {name} ==")
    for k, v in result.items():
        if isinstance(v, list):
            print(f"{k}: {len(v)}")
            for item in v[:25]:
                if name == "ssrf":
                    print(f"  [{item['severity']:6}] {item['ts']} {item['src_ip']:>15} "
                          f"{','.join(item['categories']):40} {item['raw'][:90]}")
                elif name == "sweep":
                    print(f"  {item['window_start']} {item['actor']:>15} req={item['requests']} "
                          f"paths={item['unique_paths']} 404={item['ratio_404']:.0%} peak_rps={item['peak_rps']}")
                elif name == "accounts":
                    print(f"  accounts={item['account_count']} signals={','.join(item['signals'])} ips={len(item['ips'])} "
                          f"domains={','.join(item['email_domains'][:5])} "
                          f"callbacks={','.join(item['callback_hosts'][:3])}")
                elif name == "cloudtrail":
                    print(f"  [{item['rule']}] {item['actor']} - {item['summary']}")
                elif name == "artifacts":
                    print(f"  score={item['score']:>3} {item['path']}  ({', '.join(item['indicators'])})")
            if len(v) > 25:
                print(f"  ... {len(v) - 25} more (use --json)")
        elif isinstance(v, dict):
            print(f"{k}: " + ", ".join(f"{a}={b}" for a, b in sorted(v.items(), key=lambda x: -x[1])))
        else:
            print(f"{k}: {v}")


def _markdown(results: dict) -> str:
    """Small markdown report - good enough to paste in an incident channel."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    out = [f"# AOF hunt report", f"_Generated {now} by aof_hunter {__version__}_", ""]
    if "ssrf" in results:
        r = results["ssrf"]
        out += ["## SSRF payloads", f"Scanned {r['events_scanned']} requests, "
                f"{len(r['findings'])} suspicious URLs.", ""]
        if r["category_counts"]:
            out += ["| Category | Count |", "|---|---|"]
            out += [f"| {k} | {v} |" for k, v in sorted(r["category_counts"].items(), key=lambda x: -x[1])]
            out += ["", "| Time | Source | Severity | Categories | URL |", "|---|---|---|---|---|"]
            for f in r["findings"][:50]:
                out.append(f"| {f['ts']} | {f['src_ip']} | {f['severity']} | "
                           f"{', '.join(f['categories'])} | `{f['raw'][:80]}` |")
        out.append("")
    if "sweep" in results:
        w = results["sweep"]["windows"]
        out += ["## Route sweeps", f"{len(w)} window(s) over threshold.", ""]
        if w:
            out += ["| Window start | Actor | Requests | Unique paths | 404 % | Peak rps |", "|---|---|---|---|---|---|"]
            out += [f"| {x['window_start']} | {x['actor']} | {x['requests']} | {x['unique_paths']} | "
                    f"{x['ratio_404']:.0%} | {x['peak_rps']} |" for x in w]
        out.append("")
    if "accounts" in results:
        c = results["accounts"]["campaigns"]
        out += ["## Account clusters", f"{len(c)} cluster(s).", ""]
        for i, x in enumerate(c, 1):
            out += [f"### Cluster {i}: {x['account_count']} accounts",
                    f"- Signals: {', '.join(x['signals'])}",
                    f"- SSRF findings: {x['ssrf_hits']}, signups: {x['signups']}, 429s: {x['rate_limited']}",
                    f"- First / last seen: {x['first_seen']} / {x['last_seen']}",
                    f"- Source IPs ({len(x['ips'])}): {', '.join(x['ips'][:20])}",
                    f"- Email domains: {', '.join(x['email_domains'])}",
                    f"- Disposable domains: {', '.join(x['disposable_domains']) or 'none'}",
                    f"- Callback hosts: {', '.join(x['callback_hosts']) or 'none'}", ""]
    if "cloudtrail" in results:
        f = results["cloudtrail"]["findings"]
        out += ["## CloudTrail", f"{len(f)} finding(s).", ""]
        if f:
            out += ["| Rule | Actor | Summary | ATT&CK |", "|---|---|---|---|"]
            out += [f"| {x['rule']} | `{x['actor']}` | {x['summary']} | {', '.join(x['attack'])} |" for x in f]
        out.append("")
    if "artifacts" in results:
        h = results["artifacts"]["hits"]
        out += ["## Harness artifacts", f"{len(h)} file(s) scored over threshold.", ""]
        if h:
            out += ["| Score | Path | Indicators |", "|---|---|---|"]
            out += [f"| {x['score']} | `{x['path']}` | {', '.join(x['indicators'])} |" for x in h]
        out.append("")
    return "\n".join(out)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="aof_hunter", description="Hunt autonomous offensive framework activity in logs.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("ssrf", help="find SSRF payloads in web/app logs")
    s.add_argument("--web", required=True)

    s = sub.add_parser("sweep", help="find machine-speed route discovery")
    s.add_argument("--web", required=True)
    s.add_argument("--window", type=int, default=300, help="window size in seconds (default 300)")
    s.add_argument("--actor", default="src_ip", choices=["src_ip", "account"])

    s = sub.add_parser("accounts", help="cluster disposable accounts into campaigns")
    s.add_argument("--web", required=True)
    s.add_argument("--min-accounts", type=int, default=3)
    s.add_argument("--disposable", nargs="*", default=[], help="extra disposable email domains")

    s = sub.add_parser("cloudtrail", help="S3 key guessing, Bedrock region sweeps, validate-then-use")
    s.add_argument("--cloudtrail", required=True)

    s = sub.add_parser("artifacts", help="score files for AOF harness residue")
    s.add_argument("--path", required=True)
    s.add_argument("--min-score", type=int, default=6)

    s = sub.add_parser("all", help="run everything you have inputs for")
    s.add_argument("--web")
    s.add_argument("--cloudtrail")
    s.add_argument("--path")
    s.add_argument("--window", type=int, default=300)

    for sp in sub.choices.values():
        sp.add_argument("--json", action="store_true", help="print JSON instead of text")
        sp.add_argument("--report", help="also write a markdown report here")

    a = p.parse_args(argv)
    results = {}
    if a.cmd == "ssrf":
        results["ssrf"] = do_ssrf(a.web)
    elif a.cmd == "sweep":
        results["sweep"] = do_sweep(a.web, a.window, a.actor)
    elif a.cmd == "accounts":
        results["accounts"] = do_accounts(a.web, a.min_accounts, a.disposable)
    elif a.cmd == "cloudtrail":
        results["cloudtrail"] = do_cloudtrail(a.cloudtrail)
    elif a.cmd == "artifacts":
        results["artifacts"] = do_artifacts(a.path, a.min_score)
    elif a.cmd == "all":
        if not (a.web or a.cloudtrail or a.path):
            p.error("all: give at least one of --web, --cloudtrail, --path")
        if a.web:
            results["ssrf"] = do_ssrf(a.web)
            results["sweep"] = do_sweep(a.web, a.window, "src_ip")
            results["accounts"] = do_accounts(a.web, 3, [])
        if a.cloudtrail:
            results["cloudtrail"] = do_cloudtrail(a.cloudtrail)
        if a.path:
            results["artifacts"] = do_artifacts(a.path, 6)

    if a.json:
        json.dump(results, sys.stdout, indent=2, default=str)
        print()
    else:
        for name, r in results.items():
            _print_text(name, r)
    if a.report:
        with open(a.report, "w", encoding="utf-8") as fh:
            fh.write(_markdown(results))
        print(f"\nreport written: {a.report}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

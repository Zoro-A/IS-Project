"""DGA-Guard command-line scanner.

Examples
  python scan.py google.com xjkq8vze2lpa.com
  python scan.py --file samples/dns_queries.log
  python scan.py --pcap samples/demo_capture.pcap
  python scan.py --pcap capture.pcap --json > report.json

For live traffic use monitor.py instead.
"""
from __future__ import annotations

import argparse
import json
import sys

from dgaguard.detector import Detector
from dgaguard.sources import DnsEvent, analyse_records, read_log, read_pcap

RED, GREEN, YELLOW, DIM, BOLD, RESET = "\033[31m", "\033[32m", "\033[33m", "\033[2m", "\033[1m", "\033[0m"


def _fmt(v, pct=False):
    if v is None or v != v:  # None or NaN: the source had no answers / times
        return "-"
    return f"{v:.0%}" if pct else str(int(v))


def paint(text, color, enabled):
    return f"{color}{text}{RESET}" if enabled else text


def main(argv=None):
    ap = argparse.ArgumentParser(description="Detect DGA (botnet) domains.")
    ap.add_argument("domains", nargs="*", help="domain names or URLs to check")
    ap.add_argument("--file", help="text or DNS log file (one query per line)")
    ap.add_argument("--pcap", help="packet capture (.pcap / .pcapng) to extract DNS queries from")
    ap.add_argument("--threshold", type=float, default=None, help="DGA score threshold (default 0.5)")
    ap.add_argument("--all", action="store_true", help="list legitimate domains too")
    ap.add_argument("--explain", action="store_true", help="show why each domain was flagged")
    ap.add_argument("--json", action="store_true", help="print machine-readable JSON")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args(argv)

    records = [DnsEvent(0.0, "-", d, None) for d in args.domains]
    if args.file:
        records += read_log(args.file)
    if args.pcap:
        records += read_pcap(args.pcap)
    if not records:
        ap.error("give at least one domain, --file or --pcap")

    det = Detector(threshold=args.threshold)
    domains, hosts = analyse_records(det, records)
    if domains.empty:
        print("No internet domain names found (local, reverse and single-label names are skipped).")
        return 0

    if args.json:
        print(json.dumps({"hosts": hosts.to_dict("records"),
                          "domains": domains.to_dict("records")}, indent=2, default=str))
        return 0

    color = sys.stdout.isatty() and not args.no_color
    shown = domains if args.all else domains[domains.verdict == "DGA"]
    print(paint(f"\nDGA-Guard: {len(domains)} unique domains, "
                f"{(domains.verdict == 'DGA').sum()} flagged as DGA\n", BOLD, color))
    if len(shown):
        print(f"{'VERDICT':8} {'SCORE':>6}  {'DOMAIN':40} {'ANSWER':9} {'LIKELY FAMILY':16} HOSTS")
        for r in shown.itertuples():
            v = paint(f"{r.verdict:8}", RED if r.verdict == "DGA" else GREEN, color)
            fam = f"{r.likely_family} ({r.family_prob:.0%})" if r.likely_family else ""
            print(f"{v} {r.score:6.3f}  {r.domain[:40]:40} {r.answer or '-':9} {fam:16} {r.hosts}")
            if args.explain and r.reasons:
                for reason in r.reasons.split("; "):
                    print(paint(f"{'':17}- {reason}", DIM, color))
    elif not args.all:
        print("No DGA domains found.")

    if len(hosts) > 1 or (len(hosts) == 1 and hosts.host.iloc[0] != "-"):
        print(paint("\nPer-host summary  (DGA = names the model flags; NX = names that do not "
                    "exist; BURST = most new names in 60 s)", BOLD, color))
        print(f"{'HOST':16} {'QUERIES':>7} {'UNIQUE':>6} {'DGA':>4} {'NX':>4} {'NX%':>4} "
              f"{'BURST':>5}  {'FAMILY':12} STATUS")
        for h in hosts.itertuples():
            st = paint(h.status, RED if h.status != "ok" else GREEN, color)
            print(f"{h.host:16} {h.queries:7} {h.unique_domains:6} {h.dga_domains:4} "
                  f"{_fmt(h.nx_domains):>4} {_fmt(h.nx_share, True):>4} {_fmt(h.peak_burst):>5}  "
                  f"{h.likely_family:12} {st}")
            if h.status != "ok" and h.reasons:
                for reason in h.reasons.split("; "):
                    print(paint(f"{'':18}- {reason}", DIM, color))
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())

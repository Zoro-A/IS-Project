"""DGA-Guard live monitor.

Watches DNS traffic as it happens, flags DGA-like names and bot behaviour
(bursts of failed NXDOMAIN lookups), and raises an alert per infected host.

Examples
  python monitor.py                                   # live capture on the default interface
  python monitor.py --iface "Wi-Fi"                   # choose the interface
  python monitor.py --list-ifaces
  python monitor.py --replay samples/demo_capture.pcap --speed 30    # demo, no network needed

Live capture needs Npcap on Windows (https://npcap.com) or libpcap on
Linux/macOS, and usually an administrator / root terminal. While it runs,
the dashboard's "Live monitor" tab shows the same state (run: streamlit run app.py).
Only DNS traffic (UDP port 53) is captured; nothing is sent on the network.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from dgaguard.behaviour import STATUS_OK, Thresholds

ROOT = Path(__file__).resolve().parent
DEFAULT_OUT = ROOT / "live_state"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Live DGA / botnet DNS monitor.")
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--iface", help="network interface to capture on (default: scapy's default route)")
    src.add_argument("--replay", help="replay a .pcap file instead of capturing live")
    src.add_argument("--list-ifaces", action="store_true", help="list capture interfaces and exit")
    ap.add_argument("--speed", type=float, default=1.0, help="replay speed multiplier (default 1)")
    ap.add_argument("--duration", type=float, help="stop live capture after N seconds")
    ap.add_argument("--window", type=float, default=600, help="behaviour window in seconds (default 600)")
    ap.add_argument("--nx-min", type=int, default=10, help="NXDOMAIN names in the window to alert (default 10)")
    ap.add_argument("--threshold", type=float, help="DGA score threshold (default 0.5)")
    ap.add_argument("--out", default=str(DEFAULT_OUT), help="folder for state.json / alerts.jsonl")
    ap.add_argument("--quiet", action="store_true",
                    help="print alerts only, not each DGA-like name or the status line")
    ap.add_argument("--heartbeat", type=float, default=10,
                    help="print a status line every N seconds (default 10, 0 = off)")
    args = ap.parse_args(argv)

    if args.list_ifaces:
        from scapy.all import conf, get_working_ifaces
        print(f"default: {conf.iface}")
        for i in get_working_ifaces():
            print(f"  {i.name:40}  {getattr(i, 'ip', '') or ''}")
        return 0

    from dgaguard.detector import Detector
    from dgaguard.live import LiveMonitor

    th = Thresholds(window_s=args.window, nx_min=args.nx_min)
    source = f"replay of {Path(args.replay).name} at {args.speed:g}x" if args.replay else \
        f"live capture on {args.iface or 'default interface'}"
    mon = LiveMonitor(Detector(threshold=args.threshold), th, out_dir=args.out, source=source,
                      printer=lambda s: print(s, flush=True), show_domains=not args.quiet,
                      heartbeat_s=0 if args.quiet else args.heartbeat)
    print(f"DGA-Guard live monitor: {source}.  Ctrl+C to stop.", flush=True)
    if not args.quiet:
        print("Prints DGA-like names and alerts as they happen, plus a status line every "
              f"{args.heartbeat:g} s.\n" if args.heartbeat else
              "Prints DGA-like names and alerts as they happen.\n", flush=True)
    try:
        if args.replay:
            mon.run_replay(args.replay, speed=args.speed)
        else:
            mon.run_sniff(iface=args.iface, duration=args.duration)
    except KeyboardInterrupt:
        mon.process()
    except (PermissionError, OSError, RuntimeError) as exc:
        print(f"\nCould not capture: {exc}\n"
              "On Windows install Npcap (https://npcap.com) and run the terminal as Administrator; "
              "on Linux/macOS run with sudo. Use --replay to try the monitor without capturing.")
        return 1

    rows = mon.host_rows()
    c = mon.counts
    print(f"\nSummary: {c['queries']} DNS queries, {c['answers']} answers "
          f"({c['nxdomain']} NXDOMAIN), {len(mon.cache)} unique names scored.")
    if rows:
        print(f"{'HOST':16} {'QUERIES':>7} {'UNIQUE':>6} {'DGA':>4} {'NX':>4}  STATUS")
        for r in sorted(rows, key=lambda r: (r['status'] == STATUS_OK, -r['dga_domains'])):
            print(f"{r['host']:16} {r['queries']:7} {r['unique_domains']:6} {r['dga_domains']:4} "
                  f"{r['nx_domains']:4}  {r['status']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Simulate an infected machine's DNS behaviour, safely, for the live demo.

The "bot" looks up a list of DGA-style names one after another, like real
malware hunting for its command server. Every name uses the reserved
``.test`` top-level domain (RFC 6761), which never exists on the internet:
the DNS server answers NXDOMAIN, exactly as for unregistered DGA domains,
but no real (possibly malicious) domain is ever contacted.

Run the live monitor in one terminal and this in another:
  python monitor.py
  python scripts/simulate_bot.py --family emotet       # random-looking names
  python scripts/simulate_bot.py --family suppobox     # dictionary words: lexically invisible

Names come from the held-out test split of the dataset (so the models never
saw them); without the dataset a textbook random DGA is used instead.
"""
from __future__ import annotations

import argparse
import datetime as dt
import random
import socket
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from dgaguard.attack import classic_dga  # noqa: E402
from dgaguard.domain import normalise  # noqa: E402

TLD = "test"


def bot_names(family: str, count: int, seed: int) -> list[str]:
    data = ROOT / "data" / "processed" / "dataset.csv.gz"
    if family != "classic" and data.exists():
        import pandas as pd
        df = pd.read_csv(data, keep_default_na=False, usecols=["label", "family", "split"])
        pool = df[(df.split == "test") & (df.family == family)].label
        if len(pool):
            return [f"{n}.{TLD}" for n in pool.sample(min(count, len(pool)), random_state=seed)]
        print(f"unknown family '{family}', using the classic random DGA")
    day = dt.date.today() + dt.timedelta(days=seed)
    return [f"{normalise(d)[0]}.{TLD}" for d in classic_dga(day, count)]


def lookup_os(name: str) -> str:
    """Ask the operating system's resolver (what malware normally does)."""
    try:
        socket.getaddrinfo(name, None)
        return "resolved"
    except socket.gaierror:
        return "NXDOMAIN / no answer"


def lookup_direct(name: str, server: str) -> str:
    """Send one raw DNS query over UDP to ``server`` (no admin rights needed)."""
    from scapy.all import DNS, DNSQR
    q = DNS(id=random.randint(0, 65535), rd=1, qd=DNSQR(qname=name))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(2)
        s.sendto(bytes(q), (server, 53))
        try:
            ans = DNS(s.recv(4096))
            return {0: "resolved", 3: "NXDOMAIN"}.get(int(ans.rcode), f"rcode {ans.rcode}")
        except socket.timeout:
            return "timeout"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Simulate a DGA bot's DNS lookups (reserved .test names only).")
    ap.add_argument("--family", default="emotet",
                    help="DGA family to imitate, e.g. emotet, necurs, suppobox, matsnu, or 'classic'")
    ap.add_argument("--count", type=int, default=30, help="number of lookups (default 30)")
    ap.add_argument("--interval", type=float, default=1.0, help="seconds between lookups (default 1)")
    ap.add_argument("--resolver", help="send queries straight to this DNS server IP instead of the OS resolver")
    ap.add_argument("--seed", type=int, default=0)
    args = ap.parse_args(argv)

    names = bot_names(args.family, args.count, args.seed)
    how = f"DNS server {args.resolver}" if args.resolver else "the system resolver"
    print(f"Simulated {args.family} bot: {len(names)} lookups via {how}, every {args.interval:g} s")
    for i, name in enumerate(names, 1):
        result = lookup_direct(name, args.resolver) if args.resolver else lookup_os(name)
        print(f"  [{i:3}/{len(names)}] {name:45} {result}", flush=True)
        time.sleep(args.interval)
    return 0


if __name__ == "__main__":
    sys.exit(main())

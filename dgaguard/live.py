"""Live monitoring: watch DNS traffic as it happens and raise alerts.

Packets come either from a network interface (scapy + Npcap/libpcap) or from
a pcap file replayed in real time (for demos and testing). A capture thread
only parses packets and queues them; the main loop drains the queue twice a
second, scores new domains in one batch (scoring is far cheaper per domain in
batches), feeds the behavioural tracker, and prints / records alerts.

State for the dashboard is written to ``<out_dir>/state.json`` (rewritten
every update) and alerts are appended to ``<out_dir>/alerts.jsonl``.
"""
from __future__ import annotations

import json
import os
import queue
import threading
import time
from collections import Counter, deque
from datetime import datetime
from pathlib import Path

from .behaviour import STATUS_OK, BehaviourTracker, Thresholds, worse
from .domain import is_internet_name
from .sources import parse_dns_packet

ANSWER_TIMEOUT_S = 30.0  # forget unanswered queries after this long


def _clock(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%H:%M:%S")


class LiveMonitor:
    def __init__(self, detector, thresholds: Thresholds | None = None, out_dir: str | Path | None = None,
                 source: str = "", printer=print, show_domains: bool = True, heartbeat_s: float = 0):
        self.detector = detector
        # Print a one-line "still watching" summary every heartbeat_s seconds
        # (0 = off), so a quiet screen never looks like a dead monitor.
        self.heartbeat_s = heartbeat_s
        self._last_beat = time.time()
        self._beat_queries = 0
        self.tracker = BehaviourTracker(thresholds)
        self.out_dir = Path(out_dir) if out_dir else None
        self.source = source
        self.print = printer
        self.show_domains = show_domains
        self.q: queue.Queue = queue.Queue()
        self.cache: dict[str, object] = {}         # domain -> detector Result
        self.open_queries: dict[tuple, tuple] = {}  # key -> (ts, host, domain)
        self.status: dict[str, str] = {}
        self.reasons: dict[str, list] = {}
        self.families: dict[str, Counter] = {}
        # Totals since the monitor started (the tracker only keeps the window).
        self.totals: dict[str, dict] = {}
        self.alerts: deque = deque(maxlen=100)
        self.flagged: deque = deque(maxlen=100)
        self.counts = Counter()
        self.now = 0.0
        self.started = time.time()
        if self.out_dir:
            self.out_dir.mkdir(parents=True, exist_ok=True)
            (self.out_dir / "alerts.jsonl").write_text("")

    # ------------------------------------------------------------ intake
    def feed(self, pkt) -> None:
        """Called from the capture thread: parse only, never score here."""
        self.counts["packets"] += 1
        try:
            p = parse_dns_packet(pkt)
        except Exception:  # malformed packet
            return
        if p is not None:
            self.q.put(p)

    # ------------------------------------------------------------ processing
    def process(self) -> None:
        items = []
        while True:
            try:
                items.append(self.q.get_nowait())
            except queue.Empty:
                break
        if not items:
            return
        new = list(dict.fromkeys(p[3] for p in items if p[0] == "query"
                                 and is_internet_name(p[3]) and p[3] not in self.cache))
        if new:
            for r in self.detector.analyse(new):
                self.cache[r.domain] = r
        touched = set()
        for p in items:
            self.now = max(self.now, p[1])
            if p[0] == "query":
                _, ts, host, domain, key = p
                if not is_internet_name(domain):
                    continue
                self.counts["queries"] += 1
                r = self.cache[domain]
                dga = r.verdict == "DGA"
                self.tracker.observe(ts, host, domain, dga=dga)
                tot = self._totals(host)
                tot["queries"] += 1
                tot["domains"].add(domain)
                if dga:
                    tot["dga"].add(domain)
                self.open_queries[key] = (ts, host, domain)
                if dga:
                    fam = r.families[0][0] if r.families else ""
                    self.families.setdefault(host, Counter())[fam] += 1
                    item = {"time": ts, "host": host, "domain": domain, "score": r.score, "family": fam}
                    self.flagged.append(item)
                    if self.show_domains:
                        self.print(f"{_clock(ts)}  {host:15}  DGA-like  {domain:40.40}  "
                                   f"score {r.score:.2f}  {fam}")
                touched.add(host)
            else:
                _, ts, host, domain, key, rcode = p
                q = self.open_queries.pop(key, None)
                if q is None:
                    continue
                self.counts["answers"] += 1
                nx = rcode == "NXDOMAIN"
                self.counts["nxdomain"] += nx
                self.tracker.observe_answer(ts, q[1], q[2], nx)
                if nx:
                    self._totals(q[1])["nx"].add(q[2])
                touched.add(q[1])
        cutoff = self.now - ANSWER_TIMEOUT_S
        for k in [k for k, v in self.open_queries.items() if v[0] < cutoff]:
            del self.open_queries[k]
        for host in touched:
            self._update_host(host)
        self.write_state()

    def _totals(self, host: str) -> dict:
        if host not in self.totals:
            self.totals[host] = {"queries": 0, "domains": set(), "dga": set(), "nx": set()}
        return self.totals[host]

    def _update_host(self, host: str) -> None:
        s = self.tracker.stats(host, self.now)
        status, reasons = self.tracker.classify(s)
        old = self.status.get(host, STATUS_OK)
        # Sticky: a host keeps its worst status even after the burst leaves the
        # window; an infected machine does not heal by going quiet.
        if worse(status, old):
            self.status[host], self.reasons[host] = status, reasons
            fam = self.families.get(host, Counter()).most_common(1)
            alert = {"time": self.now, "host": host, "status": status, "reasons": reasons,
                     "likely_family": fam[0][0] if fam else ""}
            self.alerts.append(alert)
            self.print(f"\n*** ALERT {_clock(self.now)}  {host}  {status}"
                       + (f"  (likely family: {alert['likely_family']})" if alert["likely_family"] else "")
                       + "".join(f"\n      - {r}" for r in reasons) + "\n")
            if self.out_dir:
                with open(self.out_dir / "alerts.jsonl", "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(alert) + "\n")

    # ------------------------------------------------------------ outputs
    def heartbeat(self) -> str:
        """Print and return a one-line summary of what has been seen so far."""
        c = self.counts
        new = c["queries"] - self._beat_queries
        self._beat_queries, self._last_beat = c["queries"], time.time()
        hosts = len(self.tracker.hosts)
        line = (f"{_clock(time.time())}  watching: {c['queries']} DNS lookups (+{new} new) from "
                f"{hosts} host{'s' if hosts != 1 else ''}, {c['nxdomain']} failed (NXDOMAIN), "
                f"{len(self.flagged)} DGA-like, {len(self.alerts)} alert{'s' if len(self.alerts) != 1 else ''}")
        self.print(line)
        return line

    def _maybe_heartbeat(self) -> None:
        if self.heartbeat_s and time.time() - self._last_beat >= self.heartbeat_s:
            self.heartbeat()

    def host_rows(self) -> list[dict]:
        rows = []
        for host in self.tracker.hosts:
            s = self.tracker.stats(host, self.now)
            t = self._totals(host)
            fam = self.families.get(host, Counter()).most_common(1)
            n = len(t["domains"])
            rows.append({"host": host, "status": self.status.get(host, STATUS_OK),
                         "queries": t["queries"], "unique_domains": n,
                         "dga_domains": len(t["dga"]), "nx_domains": len(t["nx"]),
                         "nx_share": round(len(t["nx"]) / n, 3) if n else 0.0,
                         "burst_now": s["burst"],
                         "likely_family": fam[0][0] if fam else "",
                         "reasons": "; ".join(self.reasons.get(host, [])),
                         "last_seen": _clock(s["last_seen"]) if s["last_seen"] else ""})
        return rows

    def write_state(self) -> None:
        if not self.out_dir:
            return
        state = {"source": self.source, "updated": time.time(), "started": self.started,
                 "capture_time": _clock(self.now) if self.now else "",
                 "counts": dict(self.counts), "hosts": self.host_rows(),
                 "alerts": list(self.alerts), "flagged": list(self.flagged)}
        tmp = self.out_dir / "state.json.tmp"
        tmp.write_text(json.dumps(state, default=str))
        os.replace(tmp, self.out_dir / "state.json")

    # ------------------------------------------------------------ runners
    def run_sniff(self, iface=None, duration: float | None = None, stop: threading.Event | None = None):
        """Capture live DNS traffic (UDP port 53). Needs Npcap (Windows) or
        libpcap (Linux/macOS), and usually administrator/root rights."""
        from scapy.all import AsyncSniffer

        sniffer = AsyncSniffer(filter="udp port 53", prn=self.feed, store=False, iface=iface)
        sniffer.start()
        end = time.time() + duration if duration else None
        try:
            while not (stop and stop.is_set()) and not (end and time.time() >= end):
                time.sleep(0.5)
                if getattr(sniffer, "exception", None):
                    raise sniffer.exception
                self.process()
                self._maybe_heartbeat()
        finally:
            try:
                sniffer.stop()
            except Exception:
                pass
            self.process()

    def run_replay(self, path, speed: float = 1.0, stop: threading.Event | None = None):
        """Replay a capture at ``speed`` x its original pace through the same pipeline."""
        from scapy.all import PcapReader

        t_first = wall_first = None
        last_flush = time.time()
        with PcapReader(str(path)) as reader:
            for pkt in reader:
                if stop and stop.is_set():
                    break
                t = float(pkt.time)
                if t_first is None:
                    t_first, wall_first = t, time.time()
                wait = wall_first + (t - t_first) / speed - time.time()
                if wait > 0:
                    time.sleep(wait)
                self.feed(pkt)
                if time.time() - last_flush >= 0.5:
                    self.process()
                    self._maybe_heartbeat()
                    last_flush = time.time()
        self.process()

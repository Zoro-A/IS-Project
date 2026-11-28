"""Behavioural (traffic-pattern) detection of DGA bots.

The lexical models judge each name on its own, so a DGA that builds names
from dictionary words, or imitates real names, slips past them. A bot still
has to *behave* like a bot, though: it walks through a list of domains the
attacker never registered, so the DNS server answers NXDOMAIN ("no such
domain") again and again, in bursts, often at a regular pace. Those signals
do not depend on what the names look like.

``BehaviourTracker`` keeps a sliding time window of every host's lookups and
``classify`` turns the window into a verdict that combines both views.
"""
from __future__ import annotations

import statistics
from collections import deque
from dataclasses import dataclass, field

STATUS_INFECTED = "INFECTED"
STATUS_NX = "SUSPECTED: NXDOMAIN storm"
STATUS_LEXICAL = "SUSPECTED: DGA-like names"
STATUS_OK = "ok"
SEVERITY = {STATUS_OK: 0, STATUS_LEXICAL: 1, STATUS_NX: 2, STATUS_INFECTED: 3}


@dataclass
class Thresholds:
    """Alert thresholds. Defaults are deliberately conservative: a person
    mistyping a few addresses produces 1-3 NXDOMAIN answers, while a bot
    working through its daily list produces dozens within minutes."""
    window_s: float = 600.0     # sliding window: 10 minutes
    nx_min: int = 10            # distinct NXDOMAIN names in the window ...
    nx_ratio: float = 0.30      # ... that are at least 30% of the host's distinct names
    burst_window_s: float = 60.0
    burst_min: int = 10         # distinct new names in 60 s (supporting evidence only)
    lexical_min: int = 3        # distinct names the lexical model flags


@dataclass
class _Host:
    names: deque = field(default_factory=deque)  # (ts, name) for every query
    nx: deque = field(default_factory=deque)     # (ts, name) answered NXDOMAIN
    dga: deque = field(default_factory=deque)    # (ts, name) flagged by the lexical model
    rcodes_seen: bool = False                    # any answer observed for this host?
    queries_total: int = 0
    last_seen: float = 0.0


class BehaviourTracker:
    def __init__(self, thresholds: Thresholds | None = None):
        self.th = thresholds or Thresholds()
        self.hosts: dict[str, _Host] = {}

    def _host(self, host: str) -> _Host:
        if host not in self.hosts:
            self.hosts[host] = _Host()
        return self.hosts[host]

    def observe(self, ts: float, host: str, name: str, *, nx: bool | None = None,
                dga: bool = False) -> None:
        """Record one query. ``nx`` is True/False when the answer is known
        (NXDOMAIN or not) and None when it is not (yet) known."""
        h = self._host(host)
        h.names.append((ts, name))
        h.queries_total += 1
        h.last_seen = max(h.last_seen, ts)
        if dga:
            h.dga.append((ts, name))
        if nx is not None:
            h.rcodes_seen = True
            if nx:
                h.nx.append((ts, name))

    def observe_answer(self, ts: float, host: str, name: str, nx: bool) -> None:
        """Record an answer that arrives after its query (live capture)."""
        h = self._host(host)
        h.rcodes_seen = True
        if nx:
            h.nx.append((ts, name))

    def _evict(self, h: _Host, now: float) -> None:
        cutoff = now - self.th.window_s
        for dq in (h.names, h.nx, h.dga):
            while dq and dq[0][0] < cutoff:
                dq.popleft()

    def stats(self, host: str, now: float) -> dict:
        h = self._host(host)
        self._evict(h, now)
        names = {n for _, n in h.names}
        nx_names = {n for _, n in h.nx}
        recent = now - self.th.burst_window_s
        older = {n for t, n in h.names if t < recent}
        burst = len({n for t, n in h.names if t >= recent} - older)
        # Timing regularity of failed lookups: coefficient of variation of the gaps.
        nx_times = sorted(t for t, _ in h.nx)
        gaps = [b - a for a, b in zip(nx_times, nx_times[1:]) if b > a]
        interval = cv = None
        if len(gaps) >= 5:
            interval = statistics.mean(gaps)
            cv = statistics.pstdev(gaps) / interval if interval else None
        return {
            "host": host,
            "queries_total": h.queries_total,
            "window_queries": len(h.names),
            "unique_domains": len(names),
            "dga_domains": len({n for _, n in h.dga}),
            "nx_domains": len(nx_names),
            "nx_share": round(len(nx_names) / len(names), 3) if names else 0.0,
            "burst": burst,
            "nx_interval_s": round(interval, 2) if interval else None,
            "nx_regular": bool(cv is not None and cv < 0.5),
            "answers_seen": h.rcodes_seen,
            "last_seen": h.last_seen,
        }

    def classify(self, s: dict) -> tuple[str, list[str]]:
        """Return (status, reasons) for a stats dict from ``stats``."""
        th = self.th
        minutes = int(th.window_s // 60)
        behaviour = (s["answers_seen"] and s["nx_domains"] >= th.nx_min
                     and s["nx_share"] >= th.nx_ratio)
        lexical = s["dga_domains"] >= th.lexical_min
        reasons = []
        if lexical:
            reasons.append(f"{s['dga_domains']} DGA-like names")
        if behaviour:
            reasons.append(f"{s['nx_domains']} failed lookups (NXDOMAIN) in {minutes} min, "
                           f"{s['nx_share']:.0%} of its domains")
            if s["burst"] >= th.burst_min:
                reasons.append(f"burst of {s['burst']} new domains in "
                               f"{int(th.burst_window_s)} s")
            if s["nx_regular"]:
                reasons.append(f"regular timing (one failure every ~{s['nx_interval_s']:.1f} s)")
        if behaviour and lexical:
            return STATUS_INFECTED, reasons
        if behaviour:
            return STATUS_NX, reasons
        if lexical:
            if not s["answers_seen"]:
                reasons.append("no DNS answers available to confirm")
            return STATUS_LEXICAL, reasons
        return STATUS_OK, reasons


def worse(a: str, b: str) -> bool:
    """True if status ``a`` is more severe than ``b``."""
    return SEVERITY.get(a, 0) > SEVERITY.get(b, 0)

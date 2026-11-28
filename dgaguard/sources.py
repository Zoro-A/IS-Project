"""Read DNS traffic from packet captures and log files, and summarise per host.

Every reader returns ``DnsEvent`` objects: when a host looked a name up, and
(where the source records it) what the DNS server answered. The answer is
what the behavioural detector needs: bots get NXDOMAIN again and again.
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import pandas as pd

from .behaviour import SEVERITY, BehaviourTracker, Thresholds
from .domain import IPV4_RE, clean, extract_domains, is_internet_name

RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}


@dataclass
class DnsEvent:
    ts: float           # seconds since epoch (0.0 when the source has no times)
    host: str           # client that asked
    domain: str         # cleaned query name
    rcode: str | None   # "NOERROR", "NXDOMAIN", ... or None if no answer was recorded


# --------------------------------------------------------------------- packets
def parse_dns_packet(pkt):
    """Turn one scapy packet into ("query", ts, client, domain, key) or
    ("answer", ts, client, domain, key, rcode); None for anything else.
    ``key`` matches an answer to its query: (client, DNS id, name)."""
    from scapy.all import DNS, DNSQR, IP, IPv6

    if not pkt.haslayer(DNS) or not pkt.haslayer(DNSQR):
        return None
    dns = pkt[DNS]
    qname = pkt[DNSQR].qname
    qname = qname.decode(errors="ignore") if isinstance(qname, bytes) else str(qname)
    domain = clean(qname)
    if not domain:
        return None
    if pkt.haslayer(IP):
        src, dst = pkt[IP].src, pkt[IP].dst
    elif pkt.haslayer(IPv6):
        src, dst = pkt[IPv6].src, pkt[IPv6].dst
    else:
        src = dst = "?"
    ts = float(pkt.time)
    if dns.qr == 0:
        return ("query", ts, src, domain, (src, dns.id, domain))
    rcode = RCODES.get(int(dns.rcode), str(dns.rcode))
    return ("answer", ts, dst, domain, (dst, dns.id, domain), rcode)


def read_pcap(path: str | Path) -> list[DnsEvent]:
    """Every DNS query in a pcap/pcapng, with the server's answer when captured."""
    from scapy.all import PcapReader  # imported lazily: slow import

    events: list[DnsEvent] = []
    open_queries: dict = {}
    with PcapReader(str(path)) as reader:
        for pkt in reader:
            p = parse_dns_packet(pkt)
            if p is None:
                continue
            if p[0] == "query":
                _, ts, host, domain, key = p
                open_queries[key] = len(events)
                events.append(DnsEvent(ts, host, domain, None))
            else:
                idx = open_queries.pop(p[4], None)
                if idx is not None:
                    events[idx].rcode = p[5]
    return events


# --------------------------------------------------------------------- logs
_DNSMASQ_Q = re.compile(r"^(\w{3}\s+\d+ \d\d:\d\d:\d\d) \S+ dnsmasq\[\d+\]: query\[\w+\] (\S+) from (\S+)")
_DNSMASQ_Q2 = re.compile(r"^(\w{3}\s+\d+ \d\d:\d\d:\d\d) dnsmasq\[\d+\]: query\[\w+\] (\S+) from (\S+)")
_DNSMASQ_R = re.compile(r"dnsmasq\[\d+\]: (?:reply|cached|config) (\S+) is (.+)$")
_BIND = re.compile(r"^(\d\d-\w{3}-\d{4} \d\d:\d\d:\d\d(?:\.\d+)?) .*?client (?:@\S+ )?([\d.:a-fA-F]+)#\d+ "
                   r"\((\S+)\): query: (\S+)")


def _syslog_ts(text: str) -> float:
    year = datetime.now().year  # syslog lines carry no year
    return datetime.strptime(f"{year} {' '.join(text.split())}", "%Y %b %d %H:%M:%S").timestamp()


def _bind_ts(text: str) -> float:
    fmt = "%d-%b-%Y %H:%M:%S.%f" if "." in text else "%d-%b-%Y %H:%M:%S"
    return datetime.strptime(text, fmt).timestamp()


def read_log(path: str | Path) -> list[DnsEvent]:
    """Parse a DNS log.

    * dnsmasq / Pi-hole (``query[A] x from ip`` + ``reply x is NXDOMAIN``):
      times and answers.
    * BIND query log (``client ip#port (x): query: x``): times, no answers.
    * Anything else: every domain on a line, the first IPv4 as the client.
    """
    events: list[DnsEvent] = []
    last_open: dict[str, int] = {}  # domain -> index of its latest unanswered query
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            line = line.rstrip("\n")
            m = _DNSMASQ_Q.match(line) or _DNSMASQ_Q2.match(line)
            if m:
                dom = clean(m.group(2))
                last_open[dom] = len(events)
                events.append(DnsEvent(_syslog_ts(m.group(1)), m.group(3), dom, None))
                continue
            m = _DNSMASQ_R.search(line)
            if m:
                idx = last_open.pop(clean(m.group(1)), None)
                if idx is not None:
                    events[idx].rcode = "NXDOMAIN" if "NXDOMAIN" in m.group(2) else "NOERROR"
                continue
            if "dnsmasq[" in line:
                continue  # "forwarded", "validation", ... lines carry no client query
            m = _BIND.match(line)
            if m:
                events.append(DnsEvent(_bind_ts(m.group(1)), m.group(2), clean(m.group(4)), None))
                continue
            ip = IPV4_RE.search(line)
            for dom in dict.fromkeys(extract_domains(line)):  # de-duplicate within a line
                events.append(DnsEvent(0.0, ip.group(0) if ip else "-", dom, None))
    return events


def read_any(path: str | Path) -> list[DnsEvent]:
    p = Path(path)
    if p.suffix.lower() in (".pcap", ".pcapng", ".cap"):
        return read_pcap(p)
    return read_log(p)


# --------------------------------------------------------------------- analysis
def analyse_records(detector, events: list[DnsEvent], thresholds: Thresholds | None = None):
    """Score each unique domain once, replay the events through the behavioural
    tracker, and return (per-domain table, per-host summary)."""
    events = [e for e in events if is_internet_name(e.domain)]
    if not events:
        return pd.DataFrame(), pd.DataFrame()
    uniq = list(dict.fromkeys(e.domain for e in events))
    by_domain = {r.domain: r for r in detector.analyse(uniq)}
    is_dga = {d: by_domain[d].verdict == "DGA" for d in uniq}
    family = {d: (by_domain[d].families[0][0] if by_domain[d].families else "") for d in uniq}

    counts = Counter(e.domain for e in events)
    hosts_of: dict[str, set] = {}
    answers: dict[str, Counter] = {}
    for e in events:
        hosts_of.setdefault(e.domain, set()).add(e.host)
        if e.rcode:
            answers.setdefault(e.domain, Counter())[e.rcode] += 1
    rows = []
    for d in uniq:
        r = by_domain[d]
        fam, fp = (r.families[0] if r.families else ("", 0.0))
        rows.append({"verdict": r.verdict, "score": r.score, "domain": d, "queries": counts[d],
                     "answer": answers[d].most_common(1)[0][0] if d in answers else "",
                     "likely_family": fam if r.verdict == "DGA" else "",
                     "family_prob": fp if r.verdict == "DGA" else None,
                     "hosts": ", ".join(sorted(hosts_of[d])), "reasons": "; ".join(r.reasons)})
    domains = pd.DataFrame(rows).sort_values("score", ascending=False, ignore_index=True)

    # Replay in time order; keep each host's most severe window.
    tracker = BehaviourTracker(thresholds)
    peak: dict[str, tuple] = {}
    for e in sorted(events, key=lambda e: e.ts):
        nx = None if e.rcode is None else e.rcode == "NXDOMAIN"
        tracker.observe(e.ts, e.host, e.domain, nx=nx, dga=is_dga[e.domain])
        if e.host in peak and not (nx or is_dga[e.domain]):
            continue  # status can only rise on a failed or DGA-like lookup
        s = tracker.stats(e.host, e.ts)
        status, reasons = tracker.classify(s)
        rank = (SEVERITY[status], s["nx_domains"], s["dga_domains"])
        if e.host not in peak or rank > peak[e.host][0]:
            peak[e.host] = (rank, status, reasons, s)

    summary = []
    for host, (_, status, reasons, s) in peak.items():
        mine = [e for e in events if e.host == host]
        doms = {e.domain for e in mine}
        dga = {d for d in doms if is_dga[d]}
        nx = {e.domain for e in mine if e.rcode == "NXDOMAIN"}
        answered = any(e.rcode for e in mine)
        fams = Counter(family[d] for d in dga).most_common(1)
        summary.append({
            "host": host, "queries": len(mine), "unique_domains": len(doms),
            "dga_domains": len(dga),
            "nx_domains": len(nx) if answered else None,
            "nx_share": round(len(nx) / len(doms), 3) if answered and doms else None,
            "peak_burst": s["burst"] if any(e.ts for e in mine) else None,
            "likely_family": fams[0][0] if fams else "",
            "status": status, "reasons": "; ".join(reasons),
        })
    summary = pd.DataFrame(summary)
    summary["_sev"] = summary.status.map(SEVERITY)
    summary = (summary.sort_values(["_sev", "dga_domains", "host"], ascending=[False, False, True])
               .drop(columns="_sev").reset_index(drop=True))
    return domains, summary

"""Read DNS queries from packet captures and log files, and summarise per host."""
from __future__ import annotations

from collections import Counter
from pathlib import Path

import pandas as pd

from .domain import IPV4_RE, clean, extract_domains

MIN_DGA_DOMAINS_FOR_ALERT = 3


def read_pcap(path: str | Path) -> list[tuple[str, str]]:
    """Return (client_ip, queried_domain) for every DNS query in a pcap/pcapng."""
    from scapy.all import DNS, DNSQR, IP, IPv6, PcapReader  # imported lazily: slow import

    out = []
    with PcapReader(str(path)) as reader:
        for pkt in reader:
            if not pkt.haslayer(DNS) or not pkt.haslayer(DNSQR) or pkt[DNS].qr != 0:
                continue
            qname = pkt[DNSQR].qname
            qname = qname.decode(errors="ignore") if isinstance(qname, bytes) else str(qname)
            host = pkt[IP].src if pkt.haslayer(IP) else pkt[IPv6].src if pkt.haslayer(IPv6) else "?"
            if qname.strip("."):
                out.append((host, clean(qname)))
    return out


def read_log(path: str | Path) -> list[tuple[str, str]]:
    """Return (client_ip, domain) from any text log; the first IPv4 on a line is
    taken as the client (works for BIND, dnsmasq, Pi-hole and plain lists)."""
    out = []
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            ip = IPV4_RE.search(line)
            for dom in dict.fromkeys(extract_domains(line)):  # de-duplicate within a line
                out.append((ip.group(0) if ip else "-", dom))
    return out


def read_any(path: str | Path) -> list[tuple[str, str]]:
    p = Path(path)
    if p.suffix.lower() in (".pcap", ".pcapng", ".cap"):
        return read_pcap(p)
    return read_log(p)


def analyse_records(detector, records: list[tuple[str, str]]):
    """Score every unique domain once; return (per-domain table, per-host summary)."""
    if not records:
        return pd.DataFrame(), pd.DataFrame()
    uniq = list(dict.fromkeys(d for _, d in records))
    by_domain = {r.domain: r for r in detector.analyse(uniq)}
    hosts_of: dict[str, set] = {}
    counts = Counter(d for _, d in records)
    for h, d in records:
        hosts_of.setdefault(d, set()).add(h)
    rows = []
    for d in uniq:
        r = by_domain[d]
        fam, fp = (r.families[0] if r.families else ("", 0.0))
        rows.append({"verdict": r.verdict, "score": r.score, "domain": d, "queries": counts[d],
                     "likely_family": fam if r.verdict == "DGA" else "",
                     "family_prob": fp if r.verdict == "DGA" else None,
                     "hosts": ", ".join(sorted(hosts_of[d])), "reasons": "; ".join(r.reasons)})
    domains = pd.DataFrame(rows).sort_values("score", ascending=False, ignore_index=True)

    verdict = {d: by_domain[d].verdict for d in uniq}
    family = {d: (by_domain[d].families[0][0] if by_domain[d].families else "") for d in uniq}
    summary = []
    for host in sorted({h for h, _ in records}):
        doms = {d for h, d in records if h == host}
        dga = [d for d in doms if verdict[d] == "DGA"]
        fams = Counter(family[d] for d in dga).most_common(1)
        summary.append({
            "host": host, "queries": sum(1 for h, _ in records if h == host),
            "unique_domains": len(doms), "dga_domains": len(dga),
            "dga_share": round(len(dga) / len(doms), 3) if doms else 0.0,
            "likely_family": fams[0][0] if fams else "",
            "status": "SUSPECTED INFECTION" if len(dga) >= MIN_DGA_DOMAINS_FOR_ALERT else "ok",
        })
    summary = pd.DataFrame(summary).sort_values(["dga_domains", "host"], ascending=[False, True],
                                                ignore_index=True)
    return domains, summary

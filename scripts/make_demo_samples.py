"""Build demo inputs in samples/ for the class demonstration.

A small office network of four machines, captured for one hour:
  192.168.1.10  laptop        - normal browsing, plus two typos (NXDOMAIN)
  192.168.1.15  phone         - normal browsing
  192.168.1.23  infected PC   - emotet bot (random-looking DGA) + normal browsing
  192.168.1.42  infected PC   - suppobox bot (dictionary-word DGA: invisible to the
                                name models, caught by its NXDOMAIN behaviour)

Each bot tries its list in a burst; every name fails (NXDOMAIN) except the one
domain the attacker registered, which resolves. DGA names come from the
held-out TEST split, so the models never saw them.

Outputs: demo_capture.pcap (queries + answers), dns_queries.log (dnsmasq /
Pi-hole format, queries + answers), domains.txt
"""
import random
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
OUT = ROOT / "samples"

NORMAL = ["google.com", "www.youtube.com", "facebook.com", "web.whatsapp.com", "www.wikipedia.org",
          "github.com", "stackoverflow.com", "www.daraz.pk", "www.dawn.com", "outlook.office365.com",
          "classroom.google.com", "docs.google.com", "www.instagram.com", "api.spotify.com",
          "www.bbc.co.uk", "cdn.jsdelivr.net", "fonts.gstatic.com", "www.linkedin.com",
          "www.amazon.com", "zoom.us", "teams.microsoft.com", "www.netflix.com", "x.com",
          "www.reddit.com", "update.microsoft.com", "www.nu.edu.pk", "mail.google.com",
          "www.geo.tv", "www.jazz.com.pk", "chat.openai.com", "www.kaggle.com", "pypi.org"]
TYPOS = ["gooogle.com", "wikipeida.org"]  # a human mistyping: NXDOMAIN, but only twice
RESOLVER = "192.168.1.1"


def main():
    from scapy.all import DNS, DNSQR, DNSRR, IP, UDP, Ether, wrpcap

    OUT.mkdir(exist_ok=True)
    rng = random.Random(7)
    df = pd.read_csv(ROOT / "data" / "processed" / "dataset.csv.gz", keep_default_na=False)
    test = df[(df.split == "test") & (df.is_dga == 1)]
    emotet = test[test.family == "emotet"].domain.sample(40, random_state=1).tolist()
    suppobox = test[test.family == "suppobox"].domain.sample(25, random_state=1).tolist()
    registered = {emotet[17], suppobox[11]}  # the attacker's C2 domain of the day resolves

    events = []  # (time, host, domain)
    t0 = datetime(2026, 11, 23, 9, 0, 0)

    def browse(host, n):
        for _ in range(n):
            events.append((t0 + timedelta(seconds=rng.uniform(0, 3600)), host, rng.choice(NORMAL)))

    browse("192.168.1.10", 120)
    browse("192.168.1.15", 80)
    browse("192.168.1.23", 40)
    browse("192.168.1.42", 30)
    events.append((t0 + timedelta(minutes=5), "192.168.1.10", TYPOS[0]))
    events.append((t0 + timedelta(minutes=44), "192.168.1.10", TYPOS[1]))
    # Bots try their domain list in bursts, a few seconds apart.
    for i, d in enumerate(emotet):
        events.append((t0 + timedelta(minutes=12, seconds=2 * i), "192.168.1.23", d))
    for i, d in enumerate(suppobox):
        events.append((t0 + timedelta(minutes=37, seconds=3 * i), "192.168.1.42", d))
    events.sort()

    def exists(dom):
        return dom in NORMAL or dom in registered

    pkts, log = [], []
    for ts, host, dom in events:
        qid, port = rng.randint(0, 65535), rng.randint(49152, 65535)
        q = (Ether() / IP(src=host, dst=RESOLVER) / UDP(sport=port, dport=53)
             / DNS(id=qid, rd=1, qd=DNSQR(qname=dom)))
        q.time = ts.timestamp()
        ip = f"{rng.randint(20, 220)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        if exists(dom):
            a = (Ether() / IP(src=RESOLVER, dst=host) / UDP(sport=53, dport=port)
                 / DNS(id=qid, qr=1, ra=1, rd=1, rcode=0, qd=DNSQR(qname=dom),
                       an=DNSRR(rrname=dom, ttl=300, rdata=ip)))
        else:
            a = (Ether() / IP(src=RESOLVER, dst=host) / UDP(sport=53, dport=port)
                 / DNS(id=qid, qr=1, ra=1, rd=1, rcode=3, qd=DNSQR(qname=dom)))
        a.time = ts.timestamp() + rng.uniform(0.005, 0.04)
        pkts += [q, a]
        stamp = ts.strftime("%b %d %H:%M:%S")
        log.append(f"{stamp} dnsmasq[812]: query[A] {dom} from {host}")
        log.append(f"{stamp} dnsmasq[812]: forwarded {dom} to 8.8.8.8")
        log.append(f"{stamp} dnsmasq[812]: reply {dom} is {ip if exists(dom) else 'NXDOMAIN'}")
    wrpcap(str(OUT / "demo_capture.pcap"), pkts)
    (OUT / "dns_queries.log").write_text("\n".join(log) + "\n")

    with open(OUT / "domains.txt", "w") as fh:
        picks = NORMAL[:8] + emotet[:4] + suppobox[:4] + test[test.family == "conficker"].domain.head(2).tolist()
        rng.shuffle(picks)
        fh.write("\n".join(picks) + "\n")
    print(f"wrote {len(events)} DNS queries ({len(pkts)} packets) to {OUT}")


if __name__ == "__main__":
    main()

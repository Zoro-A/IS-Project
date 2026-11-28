"""Build demo inputs in samples/ for the class demonstration.

A small office network of four machines:
  192.168.1.10  laptop        - normal browsing
  192.168.1.15  phone         - normal browsing
  192.168.1.23  infected PC   - emotet bot (random-looking DGA) + normal browsing
  192.168.1.42  infected PC   - suppobox bot (dictionary DGA: the hard case)

DGA domains come from the held-out TEST split, so the models never saw them.
Outputs: demo_capture.pcap, dns_queries.log (BIND-style), domains.txt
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


def main():
    from scapy.all import DNS, DNSQR, IP, UDP, Ether, wrpcap

    OUT.mkdir(exist_ok=True)
    rng = random.Random(7)
    df = pd.read_csv(ROOT / "data" / "processed" / "dataset.csv.gz", keep_default_na=False)
    test = df[(df.split == "test") & (df.is_dga == 1)]
    emotet = test[test.family == "emotet"].domain.sample(40, random_state=1).tolist()
    suppobox = test[test.family == "suppobox"].domain.sample(25, random_state=1).tolist()

    events = []  # (time, host, domain)
    t0 = datetime(2026, 11, 23, 9, 0, 0)

    def browse(host, n):
        for _ in range(n):
            events.append((t0 + timedelta(seconds=rng.uniform(0, 3600)), host, rng.choice(NORMAL)))

    browse("192.168.1.10", 120)
    browse("192.168.1.15", 80)
    browse("192.168.1.23", 40)
    browse("192.168.1.42", 30)
    # Bots try their domain list in bursts, a few seconds apart.
    for i, d in enumerate(emotet):
        events.append((t0 + timedelta(minutes=12, seconds=2 * i), "192.168.1.23", d))
    for i, d in enumerate(suppobox):
        events.append((t0 + timedelta(minutes=37, seconds=3 * i), "192.168.1.42", d))
    events.sort()

    pkts = []
    for ts, host, dom in events:
        p = (Ether() / IP(src=host, dst="192.168.1.1") / UDP(sport=rng.randint(49152, 65535), dport=53)
             / DNS(id=rng.randint(0, 65535), rd=1, qd=DNSQR(qname=dom)))
        p.time = ts.timestamp()
        pkts.append(p)
    wrpcap(str(OUT / "demo_capture.pcap"), pkts)

    with open(OUT / "dns_queries.log", "w") as fh:
        for ts, host, dom in events:
            stamp = ts.strftime("%d-%b-%Y %H:%M:%S.") + f"{ts.microsecond // 1000:03d}"
            port = rng.randint(49152, 65535)
            fh.write(f"{stamp} queries: info: client {host}#{port} ({dom}): "
                     f"query: {dom} IN A +E(0) (192.168.1.1)\n")

    with open(OUT / "domains.txt", "w") as fh:
        picks = NORMAL[:8] + emotet[:4] + suppobox[:4] + test[test.family == "conficker"].domain.head(2).tolist()
        rng.shuffle(picks)
        fh.write("\n".join(picks) + "\n")
    print(f"wrote {len(pkts)} DNS queries to {OUT}")


if __name__ == "__main__":
    main()

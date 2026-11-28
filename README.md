# DGA-Guard

Machine-learning detection of botnet domains created by **Domain Generation Algorithms (DGAs)**.
CS3002 Information Security, Fall 2026, term project.

Botnet malware uses a DGA to compute hundreds of random-looking domains per day
(e.g. `xjkq8vze2lpa.com`). The attacker registers one; infected machines try them all.
Blocklists can't keep up, so DGA-Guard judges each domain **by how it looks**:

* a **Random Forest** on 14 hand-crafted lexical features (entropy, consonant runs,
  n-gram likelihood under legitimate-name and DGA-name language models, ...);
* a **character-level CNN** that reads the raw name;
* an **ensemble** of the two decides *DGA vs legitimate*, and a family classifier names the
  most likely malware family (25 families, e.g. Conficker, Necurs, Cryptolocker);
* a **behavioural detector** that watches *how* each host uses DNS: bots get NXDOMAIN
  ("no such domain") again and again, in bursts, at a regular pace. This catches dictionary-word
  DGAs whose names look normal;
* a **live monitor** that captures DNS traffic as it happens (or replays a capture) and raises
  per-host alerts, with a **bot simulator** for safe demos;
* a **CLI scanner** and a **Streamlit dashboard** that read single domains, DNS logs or
  packet captures and point at the infected host.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design and
[docs/SECURITY_ANALYSIS.md](docs/SECURITY_ANALYSIS.md) for results, attacks against the model, and lessons.

## Quick start (Windows PowerShell or Linux shell)

Python 3.10+ is required. Training runs on a normal laptop CPU (about 15 min) and needs
roughly 2 GB of free memory; close other heavy apps if you hit `MemoryError`.

```
python -m venv .venv
.venv\Scripts\activate            # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

python scripts/download_data.py   # ~30 MB: DGA dataset + Tranco top-1M list
python scripts/prepare_data.py    # clean, de-duplicate, 70/15/15 split   (~2 min)
python scripts/train.py           # train + evaluate, writes models/ and reports/   (~10 min)
python scripts/experiments.py     # security experiments (optional, ~30 min)
python scripts/make_demo_samples.py   # demo pcap + DNS log in samples/
python -m pytest -q tests         # unit tests
```

`python scripts/train.py --eval-only` re-evaluates saved models; `python scripts/experiments.py
--figures-only` redraws the experiment charts from `reports/experiments.json`.

If `models/` is already included in the submission, you can skip straight to running the tool.

## Using the tool

**Dashboard**

```
streamlit run app.py
```

Tabs: *Check domains* · *Scan DNS traffic* (upload a pcap/log, or click "Use the demo office capture")
· *Live monitor* (start a demo replay or live capture and watch alerts appear) · *How DGAs work*
(live daily domain lists) · *Model report* (metrics and charts).

**Live monitor**

```
python monitor.py --replay samples/demo_capture.pcap --speed 30   # demo: no network, no admin rights
python monitor.py                                                  # live capture on the default interface
python monitor.py --list-ifaces                                    # pick one with --iface "Wi-Fi"
```

Live capture needs [Npcap](https://npcap.com) on Windows (libpcap on Linux/macOS) and usually an
Administrator / root terminal. Only DNS packets (UDP port 53) are read; nothing is sent.
Each host is shown with a status:

| Status | Meaning |
|---|---|
| `INFECTED` | DGA-like names **and** an NXDOMAIN storm: both detectors agree |
| `SUSPECTED: NXDOMAIN storm` | ≥ 10 distinct failed lookups in 10 min, ≥ 30% of the host's domains (catches word-based DGAs) |
| `SUSPECTED: DGA-like names` | ≥ 3 names the ML models flag (used when DNS answers are not visible) |
| `ok` | nothing unusual |

**Simulate an infected PC (safe).** With the monitor running, in a second terminal:

```
python scripts/simulate_bot.py --family suppobox   # dictionary-word bot: invisible to the name models
python scripts/simulate_bot.py --family emotet     # random-looking bot
```

The simulator only looks up names under `.test`, a top-level domain reserved by RFC 6761 that never
exists, so the DNS server answers NXDOMAIN exactly as for a real bot, but no real domain is contacted.
Tested on a real home network: the simulated suppobox bot raised an alert after 10 failed lookups
(about 10 seconds), although the name models flagged only 2 of its 20 names.

**Command line**

```
python scan.py google.com xjkq8vze2lpa.com --explain
python scan.py --file samples/dns_queries.log
python scan.py --pcap samples/demo_capture.pcap
python scan.py --pcap samples/demo_capture.pcap --json > report.json
```

Real output on the demo capture (full text in `reports/demo_scan_output.txt`):

```
DGA-Guard: 99 unique domains, 42 flagged as DGA

VERDICT   SCORE  DOMAIN                                   ANSWER    LIKELY FAMILY    HOSTS
DGA       1.000  qovjbhsqacnhjcqd.eu                      NXDOMAIN  emotet (44%)     192.168.1.23
DGA       1.000  uyqftvvfvtwgaoja.eu                      NXDOMAIN  emotet (45%)     192.168.1.23
...
HOST             QUERIES UNIQUE  DGA   NX  NX% BURST  FAMILY       STATUS
192.168.1.23          80     63   40   39  62%    32  emotet       INFECTED
                  - 40 DGA-like names
                  - 39 failed lookups (NXDOMAIN) in 10 min, 81% of its domains
                  - burst of 32 new domains in 60 s
                  - regular timing (one failure every ~2.0 s)
192.168.1.42          55     44    2   24  55%    22  suppobox     SUSPECTED: NXDOMAIN storm
                  - 24 failed lookups (NXDOMAIN) in 10 min, 83% of its domains
                  - burst of 22 new domains in 60 s
                  - regular timing (one failure every ~3.1 s)
192.168.1.10         122     33    0    2   6%     3               ok
192.168.1.15          80     30    0    0   0%     1               ok
```

* The emotet PC is `INFECTED`: the name models flag all 40 bot domains *and* they fail in a burst.
* The suppobox PC builds names from dictionary words, so the name models flag only 2 of its 25 domains.
  On names alone it would be missed; its **behaviour** (24 failed lookups at a steady ~3 s pace) gives it away.
* The laptop's two typos (`gooogle.com`, `wikipeida.org`) also fail, but stay far below the threshold.
  No normal domain was flagged.

The NX% column covers the whole capture; the reasons describe the host's worst 10-minute window.
`--file samples/dns_queries.log` (the same traffic as a dnsmasq / Pi-hole log) gives the same result.

## Results at a glance

| | Ensemble |
|---|---|
| Test accuracy | 92.6% |
| ROC-AUC | 0.976 |
| DGA detection rate | 88.4% (≥ 95% for 16 of 25 families) |
| False alarms, test legit names | 3.0% |
| False alarms, new Tranco sites | 3.3% (top 10k), 4.1% (random 50k) |
| Family attribution accuracy | 81.9% |
| Unseen random-looking family (necurs) | 97.3% still detected |
| Unseen dictionary family (matsnu) | 0% detected |
| "Smart" Markov-chain DGA (our attack) | 2.5% detected |

## Project layout

```
dgaguard/          core package
  domain.py        URL/domain cleaning, registered-name extraction (offline public-suffix list)
  features.py      14 lexical features, character n-gram models, leak-free (out-of-fold) training features
  charmodel.py     character-level CNN (binary head + family head), training and inference
  training.py      trains/scores/saves all models (shared by the scripts)
  detector.py      high-level Detector API: verdict, score, family, explanation
  sources.py       DNS events (time, host, name, answer) from pcaps and BIND/dnsmasq logs; per-host summary
  behaviour.py     sliding-window behavioural detector: NXDOMAIN storms, bursts, timing
  live.py          live monitor engine: capture or replay, batch scoring, alerts, dashboard state
  attack.py        classic DGA demo + "smart" Markov-chain DGA used to attack the model
  plotting.py      report figure style
scripts/           download, prepare, train, experiments, demo samples, bot simulator
scan.py            CLI scanner for files
monitor.py         CLI live monitor
app.py             Streamlit dashboard
models/            trained models (created by train.py)
reports/           metrics.json, experiments.json, figures/
samples/           demo pcap, DNS log, domain list
docs/              architecture and security analysis
```

## Data sources

* **DGA_domains_dataset**: A. Cucchiarelli, C. Morbidoni, L. Spalazzi, M. Baldi,
  "Algorithmically generated malicious domain names detection based on n-grams features",
  *Expert Systems with Applications* 170 (2021) 114551. 337,500 DGA domains (25 families, from the
  360 Netlab feed) + 337,398 Alexa domains. <https://github.com/chrmor/DGA_domains_dataset>
* **Tranco top-1M list** (current ranking of popular sites), used only for false-positive testing.
  <https://tranco-list.eu>

## Safety note

No malware is downloaded or executed. The dataset contains domain *names* only; the demo
capture is synthesised with Scapy. The "smart DGA" in `attack.py` only generates strings to
test the detector. The bot simulator only queries reserved `.test` names. The live monitor reads DNS
packets on your own machine and writes its state to `live_state/` (ignored by git): don't commit
captures of other people's traffic.

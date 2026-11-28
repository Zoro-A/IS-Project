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
· *How DGAs work* (live daily domain lists) · *Model report* (metrics and charts).

**Command line**

```
python scan.py google.com xjkq8vze2lpa.com --explain
python scan.py --file samples/dns_queries.log
python scan.py --pcap samples/demo_capture.pcap
python scan.py --pcap samples/demo_capture.pcap --json > report.json
```

Real output on the demo capture (full text in `reports/demo_scan_output.txt`):

```
DGA-Guard: 97 unique domains, 42 flagged as DGA

VERDICT   SCORE  DOMAIN                                   LIKELY FAMILY    HOSTS
DGA       1.000  qovjbhsqacnhjcqd.eu                      emotet (44%)     192.168.1.23
DGA       1.000  uyqftvvfvtwgaoja.eu                      emotet (45%)     192.168.1.23
...
Per-host summary
HOST             QUERIES UNIQUE   DGA  SHARE  FAMILY       STATUS
192.168.1.23          80     63    40    64%  emotet       SUSPECTED INFECTION
192.168.1.42          55     44     2     4%  suppobox     ok
192.168.1.10         120     31     0     0%               ok
192.168.1.15          80     30     0     0%               ok
```

The emotet-infected PC is caught (40/40 bot domains flagged). The suppobox-infected PC is **missed**:
suppobox builds domains from dictionary words, and only 2 of its 25 domains are flagged. This is the
main limitation of name-only detection, analysed in [docs/SECURITY_ANALYSIS.md](docs/SECURITY_ANALYSIS.md).
No normal browsing domain was flagged.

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
  sources.py       DNS-query extraction from pcap and log files, per-host summary
  attack.py        classic DGA demo + "smart" Markov-chain DGA used to attack the model
  plotting.py      report figure style
scripts/           download, prepare, train, experiments, demo-sample generation
scan.py            CLI scanner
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
test the detector.

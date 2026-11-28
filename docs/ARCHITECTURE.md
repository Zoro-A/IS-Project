# DGA-Guard architecture

## 1. Threat model

| | |
|---|---|
| **Attacker** | Malware operator running a botnet whose bots locate the command-and-control (C2) server through a DGA. |
| **Asset protected** | Hosts on a network (office, campus, ISP subscribers). |
| **Defender's vantage point** | DNS traffic: live packets, a resolver log or a packet capture. The defender sees *which names are looked up, by whom, when, and what the server answered*, not packet payloads. |
| **Goal** | Flag DGA lookups, name the likely malware family, and point at the infected host, **without** prior knowledge of the specific domains, ideally while it is happening. |
| **Out of scope** | DNS tunnelling / exfiltration, blocking at the resolver, malware that uses hard-coded IPs or peer-to-peer C2. |

## 2. Pipeline

Every host is judged by two independent detectors: **what** it looks up (the ML models on each name)
and **how** it looks things up (the behavioural detector on its traffic pattern).

```
 input                      per name (ML)                                   per host (window)          output
 ─────                      ─────────────                                   ─────────────────          ──────
 live packets ─┐                         ┌─> 14 features ─> Random Forest ─┐
 .pcap file   ─┼─> DnsEvent ─> registered ┤                                 ├─> ensemble ─> DGA-like? ─┐
 DNS log      ─┘  (time, host,   name     └─> character CNN ───────────────┘   + family               ├─> status ─> alerts, CLI,
                   name, answer)                                                                       │   per host   dashboard, JSON
                        └──────────────── answer = NXDOMAIN? ─> behaviour tracker ────────────────────┘
                                          (failed lookups, bursts, timing; 10-min window)
```

### 2.1 Input and extraction (`dgaguard/sources.py`)

Every source becomes a list of `DnsEvent(ts, host, domain, rcode)`: when a host asked for a name,
and what the server answered (`NOERROR`, `NXDOMAIN`, ... or unknown).

* **pcap / pcapng**: Scapy streams packets. Each query is matched to its answer by
  (client IP, DNS transaction id, name), which gives the answer code.
* **dnsmasq / Pi-hole logs** (`query[A] x from ip` + `reply x is NXDOMAIN`): times and answers.
* **BIND query logs** (`client ip#port (x): query: x`): times only (BIND logs no answers there).
* **Any other text**: every domain-like token on a line, the first IPv4 address as the client.
* Names a bot cannot use for C2 are skipped: single-label names (browser intranet probes such as
  Chrome's random lookups, which would otherwise look exactly like DGA names), reverse lookups
  (`.arpa`) and local suffixes (`.local`, `.lan`, ...).
* Each unique domain is scored once, then results are joined back to every host that queried it.

### 2.2 Normalisation (`dgaguard/domain.py`)

The model only sees the **registered name**, the label an attacker actually chooses:
`mail.xjkq8vze2l.co.uk` → `xjkq8vze2l`. Suffixes come from the Public Suffix List bundled with
`tldextract` (works offline). *Private* suffixes such as `ddns.net` are included, because some
families (e.g. Corebot) register sub-names under dynamic-DNS providers.

The top-level domain is deliberately **not** a model input. Some families favour exotic TLDs, so the
TLD would be an easy shortcut, but an attacker can change it freely, and it would teach the model a
dataset artefact rather than what a generated name looks like.

### 2.3 Feature model (`dgaguard/features.py`)

| Feature | Intuition |
|---|---|
| length | many DGAs use fixed or long lengths |
| Shannon entropy | random letters are high-entropy |
| vowel ratio, longest consonant run | human names are pronounceable |
| digit ratio, longest digit run, letter↔digit switches | `a8f3k2` patterns |
| hyphens, unique-character ratio | structural hints |
| bigram / trigram log-likelihood | how "English-like / domain-like" the letter sequences are, under a character n-gram language model trained on **legitimate training names only** (add-k smoothing) |
| share of unseen trigrams | sequences never seen in any legitimate name |
| DGA trigram log-likelihood, legit-vs-DGA log ratio | how much the name resembles *known* DGA output (a trigram model fitted on DGA training names) |

A **Random Forest** (100 trees, depth ≤ 16, ≥ 10 samples per leaf, 30% bootstrap) predicts DGA vs
legitimate; a second Random Forest, trained on DGA rows only, predicts the family.

**Leak-free training features (cross-fitting).** An n-gram model has, by construction, seen every
n-gram of the names it was fitted on. Scoring the training names with it makes legitimate training
names look *more* normal than any new name ever will (e.g. their share of unseen trigrams is always 0).
The forest then learns "any unseen trigram means DGA" and raises false alarms on real traffic.
Training features are therefore computed **out-of-fold**: the training set is split into 5 folds, and
each fold is scored by n-gram models fitted on the other four. At inference time, models fitted on
the full training set are used. This fix, together with the two DGA-model features and the final
forest settings, raised the Random Forest's test accuracy from 89.1% to 91.9% and cut its
false-positive rate from 6.5% to 4.6% (the changes were made together, not measured separately).

**Explanations.** For each scored name the detector computes where every feature value falls in the
distribution of legitimate training names (mid-rank percentile, stored as 101 quantiles). Features
beyond the 10th/90th percentile are ranked by percentile extremity × the forest's feature importance,
and the top three are shown, e.g. *"Trigrams never seen in legit names = 0.62: higher than 99% of
legitimate names"*.

### 2.4 Character CNN (`dgaguard/charmodel.py`)

```
name ─> char ids (≤ 40) ─> embedding 24-d ─> Conv1d k=2,3,4,5 (64 filters each) ─> global max-pool
     ─> dense 128 + dropout ─┬─> binary head (sigmoid): P(DGA)
                             └─> family head (softmax over 25 families), loss only on DGA rows
```

The CNN learns character patterns directly, without hand-made features. It is trained with
AdamW (batch 1024) and a one-cycle learning-rate schedule for 4 epochs; the epoch with the lowest
validation loss is kept. Loss = binary cross-entropy + family cross-entropy (family targets for
legitimate names are ignored). Training takes about 9 minutes on a laptop CPU (~135 s per epoch).

Engineering notes from building it on a 16 GB Windows laptop:

* Character ids are stored as `uint8` and cast per batch, keeping the encoded training set at ~18 MB.
* The CNN is trained before the Random Forests so it runs while memory is free.
* PyTorch's oneDNN CPU kernels crashed (access violation in the backward pass) on the full data set;
  they are disabled (`torch.backends.mkldnn.enabled = False`), which costs little for a network this small.

### 2.5 Ensemble and decision (`dgaguard/training.py`, `dgaguard/detector.py`)

* `P(DGA) = (P_RF + P_CNN) / 2`, verdict **DGA** if ≥ 0.5 (configurable with `--threshold`).
* Family = argmax of the averaged family probabilities of the two models; top three are reported.

### 2.6 Behavioural detector (`dgaguard/behaviour.py`)

The name models fail on dictionary-word DGAs and on the "smart DGA" attack (SECURITY_ANALYSIS §5–6).
Such a bot still has to *behave* like one: the attacker registers one or two names a day, so almost every
lookup the bot makes fails with **NXDOMAIN**, in a burst, often at a fixed pace. People mistyping
addresses produce a handful of failures, not dozens.

`BehaviourTracker` keeps, per host, a sliding **10-minute window** of every lookup, every NXDOMAIN
answer and every name the ML models flag. It computes:

| Signal | Definition |
|---|---|
| NXDOMAIN names | distinct names in the window answered NXDOMAIN |
| NXDOMAIN share | those as a share of the host's distinct names in the window |
| Burst | distinct new names in the last 60 s (supporting evidence only: browsers burst too) |
| Regular timing | coefficient of variation of the gaps between failures < 0.5 (supporting evidence) |
| DGA-like names | distinct names the ensemble flags |

Host status rules (`classify`), with configurable thresholds:

| Status | Rule |
|---|---|
| `INFECTED` | NXDOMAIN storm **and** DGA-like names |
| `SUSPECTED: NXDOMAIN storm` | ≥ 10 NXDOMAIN names **and** NXDOMAIN share ≥ 30% |
| `SUSPECTED: DGA-like names` | ≥ 3 DGA-like names (the only rule available when answers are not visible, e.g. BIND logs) |
| `ok` | otherwise |

Rules instead of a trained model: there is no labelled dataset of per-host DNS behaviour, and fixed
rules are transparent, explainable in an alert, and easy to tune per network. Files are replayed through
the same tracker in time order, and each host keeps its worst window.

### 2.7 Live monitor (`dgaguard/live.py`, `monitor.py`)

```
 capture thread (scapy AsyncSniffer, "udp port 53")         main loop (every 0.5 s)
 ───────────────────────────────────────────────            ───────────────────────────────────────────
 packet ─> parse_dns_packet ─> queue  ───────────────────>  drain queue ─> score NEW names in one batch
                                                             ─> match answers to queries ─> tracker
                                                             ─> re-classify touched hosts ─> alert if worse
                                                             ─> write live_state/state.json (+ alerts.jsonl)
 --replay file.pcap: same pipeline, packets paced by their timestamps / --speed
```

* The capture thread only parses packets. Scoring happens in batches, because the models cost ~57 ms
  for one name but ~0.7 ms per name in a batch, and names are cached so each is scored once.
* Answers are matched to queries by (client, DNS id, name); unanswered queries expire after 30 s.
* A host's status is **sticky**: it only rises. An infected machine does not become clean because
  its burst left the 10-minute window, and each rise prints and records one alert.
* The dashboard's *Live monitor* tab starts/stops a monitor process and re-reads `state.json` every 2 s.
* `scripts/simulate_bot.py` imitates an infected PC by looking up DGA-style names under the reserved
  `.test` TLD (RFC 6761), which always returns NXDOMAIN and never reaches a real domain.

## 3. Data and training

| Set | Source | Size | Used for |
|---|---|---|---|
| DGA domains | DGA_domains_dataset (360 Netlab feed), 25 families | 332k unique names | train / val / test |
| Legitimate | Alexa top sites (same dataset) | 325k unique names | train / val / test |
| Fresh legitimate | Tranco top-1M, names **not** in the dataset | 800k | false-positive test only |

`scripts/prepare_data.py` normalises every domain, drops names that appear under both classes,
de-duplicates on the registered name (so the same name never sits in both train and test), and makes a
70/15/15 split stratified by family.

## 4. Components and files

| Component | File | Notes |
|---|---|---|
| Domain cleaning | `dgaguard/domain.py` | offline public-suffix list |
| Features + n-gram LMs | `dgaguard/features.py` | pure Python, ~0.15 ms per name |
| Character CNN | `dgaguard/charmodel.py` | PyTorch, CPU |
| Training / scoring / persistence | `dgaguard/training.py` | `models/feature_models.joblib`, `models/char_cnn.pt` |
| Inference API | `dgaguard/detector.py` | `Detector().analyse([...])` → verdict, score, family, reasons |
| Traffic readers | `dgaguard/sources.py` | pcap + BIND/dnsmasq logs → `DnsEvent`s, per-host summary |
| Behavioural detector | `dgaguard/behaviour.py` | sliding window, NXDOMAIN / burst / timing rules |
| Live monitor | `dgaguard/live.py`, `monitor.py` | capture or replay, alerts, dashboard state |
| Bot simulator | `scripts/simulate_bot.py` | reserved `.test` names only |
| Attack generators | `dgaguard/attack.py` | classic DGA demo + Markov "smart" DGA |
| CLI | `scan.py` | table or JSON output |
| Dashboard | `app.py` | Streamlit, including the live tab |
| Evaluation | `scripts/train.py`, `scripts/experiments.py` | `reports/` |

## 5. Design decisions

* **Two different models.** The Random Forest is fast and explainable; the CNN catches patterns no
  hand-made feature describes. They make different mistakes, so averaging them reduces false alarms.
* **No external lookups.** No WHOIS, passive DNS or IP reputation is needed, so the tool works offline,
  on a single packet capture, and on domains that are not even registered yet. That is the point of a
  DGA defence: the attacker registers only one name per day, so most queried names do not exist, and
  that very fact (NXDOMAIN) is what the behavioural detector uses.
* **Two complementary views.** Names catch classic DGAs from the first few lookups, even when answers
  are not visible. Behaviour catches bots whose names look normal. Requiring both for `INFECTED` keeps
  the strongest alert for cases where the evidence agrees.
* **Honest evaluation.** De-duplication before splitting, a separate *fresh* legitimate set (Tranco),
  held-out families, and an adaptive attacker (see `SECURITY_ANALYSIS.md`).

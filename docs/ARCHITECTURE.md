# DGA-Guard architecture

## 1. Threat model

| | |
|---|---|
| **Attacker** | Malware operator running a botnet whose bots locate the command-and-control (C2) server through a DGA. |
| **Asset protected** | Hosts on a network (office, campus, ISP subscribers). |
| **Defender's vantage point** | DNS traffic: a resolver log or a packet capture. The defender sees *which names are looked up and by whom*, not packet payloads. |
| **Goal** | Flag DGA lookups, name the likely malware family, and point at the infected host, **without** prior knowledge of the specific domains. |
| **Out of scope** | DNS tunnelling / exfiltration, blocking at the resolver, malware that uses hard-coded IPs or peer-to-peer C2. |

## 2. Pipeline

```
 input                 normalise              score                         decide              report
 ─────                 ─────────              ─────                         ──────              ──────
 domain / URL  ─┐                        ┌─> 14 lexical features ─> Random Forest ─┐
 DNS log file  ─┼─> extract queries ─> registered name                              ├─> ensemble ─> DGA? ─┬─> family classifier
 .pcap capture ─┘   (sources.py)        (domain.py)   └─> character CNN ───────────┘   (mean)    (≥ 0.5) │   (RF + CNN heads)
                                                                                                          └─> per-host summary
                                                                                                              CLI table / dashboard / JSON
```

### 2.1 Input and extraction (`dgaguard/sources.py`)

* **pcap / pcapng**: Scapy streams packets; each DNS *query* (`qr = 0`) yields `(client IP, qname)`.
* **Text logs**: any log where a line contains a client IP and a domain (BIND, dnsmasq, Pi-hole, plain lists).
  Domain-like tokens are found by regex and kept only if their suffix is a real public suffix.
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
* **Host alert**: a host is *SUSPECTED INFECTION* when it looked up ≥ 3 distinct DGA domains.
  This host-level rule tolerates the occasional false positive on a single odd-looking legitimate domain,
  while a bot cycling through its daily list trips it almost immediately.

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
| Traffic readers | `dgaguard/sources.py` | pcap + logs, per-host summary |
| Attack generators | `dgaguard/attack.py` | classic DGA demo + Markov "smart" DGA |
| CLI | `scan.py` | table or JSON output |
| Dashboard | `app.py` | Streamlit |
| Evaluation | `scripts/train.py`, `scripts/experiments.py` | `reports/` |

## 5. Design decisions

* **Two different models.** The Random Forest is fast and explainable; the CNN catches patterns no
  hand-made feature describes. They make different mistakes, so averaging them reduces false alarms.
* **Name-only detection.** No WHOIS, passive DNS or IP reputation is needed, so the tool works offline,
  on a single packet capture, and on domains that are not even registered yet. That is the point of a
  DGA defence: the attacker registers only one name per day, so most queried names do not exist.
* **Honest evaluation.** De-duplication before splitting, a separate *fresh* legitimate set (Tranco),
  held-out families, and an adaptive attacker (see `SECURITY_ANALYSIS.md`).

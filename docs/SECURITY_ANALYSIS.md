# DGA-Guard security analysis

All numbers come from `reports/metrics.json` and `reports/experiments.json` (produced by
`scripts/train.py` and `scripts/experiments.py`). Charts are in `reports/figures/`.

## 1. Summary

* **Classic DGAs are caught reliably.** The ensemble detects 88.4% of DGA domains at a 3.0%
  false-positive rate (accuracy 92.6%, ROC-AUC 0.976). Detection is at least 95% for 16 of the 25 families,
  and random-looking families stay detectable even when the model has **never seen** them
  (necurs 97%, ranbyus 100%).
* **Word-based DGAs are the blind spot.** Families that glue dictionary words together are caught only
  when the model has memorised their word list. As unseen families, gozi, matsnu and suppobox drop
  to 0–3% detection.
* **An adaptive attacker wins.** Our own "smart DGA" (a Markov chain trained on legitimate domain names)
  evades the detector 97.5% of the time, and adversarial retraining only raises detection to 4.6%.
  Name-only detection has a hard ceiling.
* **Behaviour covers the gap.** The added behavioural detector watches failed (NXDOMAIN) lookups per
  host. It catches the dictionary-word bot that the name models miss: in the demo capture, and in a
  real live capture where a simulated bot was flagged after 10 failed lookups (Section 7).

## 2. How we evaluated

| Safeguard | Why it matters |
|---|---|
| De-duplicate on the registered name **before** splitting (70/15/15, stratified by family) | the same name can't appear in both training and test |
| Out-of-fold n-gram features for training | without this, legitimate training names look unrealistically "normal" (see ARCHITECTURE §2.3) |
| Fresh legitimate set: Tranco names that are not in the dataset | tests false alarms on real, current sites, not just the dataset's Alexa list |
| Held-out families (E1) | simulates a new malware family |
| Adaptive attacker (E2, E3) | tests the model against someone who knows how it works |

Test split: 98,572 names (48,754 legitimate, 49,818 DGA).

## 3. Detection performance

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | FPR | Recall @ 0.1% FPR |
|---|---|---|---|---|---|---|---|
| Random Forest (14 features) | 91.9% | 95.2% | 88.5% | 0.917 | 0.973 | 4.6% | 62.2% |
| Character CNN | 91.4% | 96.0% | 86.6% | 0.911 | 0.968 | 3.7% | 60.5% |
| **Ensemble (mean)** | **92.6%** | **96.8%** | **88.4%** | **0.924** | **0.976** | **3.0%** | **64.7%** |

![ROC](../reports/figures/roc.png)

* **The ensemble beats both members.** The two models make different mistakes, so averaging lowers the
  false-positive rate from 4.6% (RF) and 3.7% (CNN) to 3.0% at the same recall.
* **Most important features** (Random Forest, mean decrease in impurity): legit-vs-DGA trigram log
  ratio 0.33, legit trigram likelihood 0.20, legit bigram likelihood 0.13, length 0.09. The forest
  mostly asks *"do these letter sequences look like real domain names?"*.
* **Operating point.** A 3% false-positive rate is too noisy to block every flagged lookup on a
  network that resolves thousands of names an hour. Two choices in the tool deal with this:
  1. **Alert per host, not per lookup.** A host is reported only after ≥ 3 distinct DGA lookups. A bot
     cycling through its daily list trips this almost immediately. In the demo capture, the
     emotet-infected PC produced 40 flagged lookups, while normal machines produced 0.
  2. **Tunable threshold** (`--threshold`). Moving along the ROC curve trades detection for fewer
     false alarms; at a 0.1% false-positive rate the ensemble still catches 64.7% of DGA names.

### Per-family detection

![Per-family detection](../reports/figures/family_recall.png)

Vowel ratio (vowels / letters) helps explain the groups: legitimate names average 0.37.

| Group | Families | Detection | Why |
|---|---|---|---|
| Unusual letter sequences | rovnix, corebot, ramdo, murofet, ranbyus, emotet, qadars, padcrypt, cryptolocker, tinba, dircrypt, ramnit, necurs, fobber | 97.6–100% | most are near-uniform random letters (vowel ratio 0.17–0.25); ramdo and qadars have normal vowel ratios but letter sequences no real name uses |
| Pronounceable | pykspa 95%, vawtrak 94%, pushdo 85%, symmi 83%, simda 83% | 83–95% | vowel ratio 0.32–0.50, as high as real names, so some outputs look like brand names |
| Random but short | kraken 91%, conficker 68% | 68–91% | conficker names are 4–11 letters (median 7), and short random strings are hard to tell from short legitimate abbreviations |
| Dictionary-based | matsnu 95%, gozi 84%, suppobox 23%, nymaim 17% | 17–95% | made of real words; matsnu and gozi are caught only because their word lists were memorised (E1) |

### Family attribution

Ensemble family accuracy is **81.9%** (macro F1 0.78); RF 76.5%, CNN 73.1%. The confusion matrix
(`reports/figures/family_confusion.png`) shows one clear weakness. Families that draw letters
uniformly at random are confused with each other and with conficker. Correct attribution is only
2.8% for kraken, 5.1% for ramnit, 19.0% for necurs and 24.6% for dircrypt. This is expected. Two
uniform-random generators produce statistically identical strings, so the name alone cannot say
which algorithm made it. Family labels are reliable for families with a distinctive "style"
(corebot, emotet, padcrypt, ramdo, rovnix, simda, qadars all ≥ 95%), and only suggestive otherwise.
The tool reports the top three families with their probabilities for this reason.

## 4. False positives on real sites

On fresh Tranco names, the ensemble flags **3.3%** of the top-10k sites and **4.1%** of a random
50k sample. RF alone is 4.7% / 5.6%, and the CNN 3.9% / 4.7%. The highest-scoring "false positives"
in the top 10k fall into three groups:

| Pattern | Examples (Tranco rank) | Comment |
|---|---|---|
| Machine-generated infrastructure | `njtzzrvg0lwj3bsn.info` (4786), `x9fnzrtl4x8pynsf.com` (4699), `zwyr157wwiu6eior.com` (3684), `icpsuawn1zy5amys.com` (5695), `ewkdgcqce.cc` (6218) | random names used by ad, tracking or redirect networks. Tranco ranks by traffic, not trust, so some of these may be malicious themselves |
| Abbreviations / consonant clusters | `crwdcntrl.net` (784, an ad-tech company), `tcylgslb.com`, `rylkngdm.com` | vowels removed from words |
| Keyboard walks | `qrstuvwxyzab.com`, `vbnmhjlp.com`, `nnppffccddggdd.com` | human-chosen but not language-like |

So the measured Tranco rate is a **pessimistic upper bound**: some of these flags are arguably correct.
Practical mitigations: an allowlist of the organisation's top-N resolved domains, the host-level
threshold above, and the behavioural signals in Section 7.

## 5. Attack 1: unseen malware families (E1)

We retrained both models **without** six families and then tested on those families (test split).
False-positive rate on legitimate test names for this model: 1.9%.

![Unseen families](../reports/figures/unseen_families.png)

| Held-out family | Type | Detection when seen in training | Detection when never seen |
|---|---|---|---|
| necurs | random | 98.0% | **97.3%** |
| ranbyus | random | 99.9% | **99.8%** |
| pykspa | pronounceable | 95.2% | **80.4%** |
| gozi | dictionary | 84.4% | **2.9%** |
| matsnu | dictionary | 95.1% | **0.0%** |
| suppobox | dictionary | 23.3% | **0.1%** |

**Finding.** For random-looking DGAs the model has learned a general concept ("not language-like")
that transfers to new families. For dictionary DGAs it has only memorised specific word lists: once
those words are not in training, the domains (e.g. `forwardvalley.net`, `southfind.net` from the demo
list) are made of perfectly ordinary English and look legitimate. A new word-based family would go
undetected until labelled samples are added to training.

## 6. Attack 2: a smart DGA, and retraining against it (E2, E3)

**Attack.** `dgaguard/attack.py` implements a DGA that a malware author aware of lexical detection
might write. It is an order-3 character Markov chain trained on legitimate domain names and seeded by
the date like a real DGA (`domains_for_date`). It outputs random but pronounceable names, e.g.
`lehumarket`, `evecloudabker`, `campinformult-c`, `xgameliyu`.

**E2 result.** Of 4,992 smart-DGA names, the production ensemble detects **2.5%** (RF 3.8%, CNN 4.0%).
The attack succeeds: **97.5% evasion**.

**E3: adversarial retraining.** We generated about 15,000 further smart-DGA names from different
dates (12,749 for training, the rest for validation; none overlap the attack set) and retrained both
models with them as an extra DGA "family". The attack
set was then re-scored with the retrained models:

| Metric (ensemble) | Production model | After adversarial retraining |
|---|---|---|
| Smart-DGA names detected | 2.5% | **4.6%** (RF alone 10.8%) |
| Original 25 families detected | 88.4% | 88.5% |
| False positives, legitimate test names | 3.0% | 3.5% |
| False positives, Tranco top 10k | 3.3% | 3.7% |
| False positives, Tranco random 50k | 4.1% | 4.5% |

![Evasion attack](../reports/figures/evasion_attack.png)

**Finding.** Retraining barely helps and costs extra false alarms. This is not a tuning problem. The
smart DGA samples from (almost) the same character distribution as legitimate names, so no classifier
that looks only at the name can separate the two without flagging real sites. This is the fundamental
limit of lexical DGA detection. Against an attacker who imitates legitimate statistics, a defender
needs information that the attacker cannot imitate as cheaply.

## 7. Defence in depth: behavioural detection

Sections 5 and 6 show that names alone cannot catch a bot whose names look normal. DGA-Guard therefore
adds a second, independent detector (`dgaguard/behaviour.py`, ARCHITECTURE §2.6) that ignores what the
names look like and watches how each host uses DNS. The attacker registers only one or two names a day,
so a bot's lookups mostly fail with **NXDOMAIN**, in a burst, at a regular pace.

A host is `SUSPECTED: NXDOMAIN storm` after ≥ 10 distinct failed names that are ≥ 30% of its names in a
10-minute window, and `INFECTED` when the name models agree.

**Results**

| Test | Name models alone | With behaviour |
|---|---|---|
| Demo capture: emotet bot (random names, 40 lookups) | flagged (40/40 names) | `INFECTED`: both signals agree |
| Demo capture: suppobox bot (dictionary words, 25 lookups) | **missed** (2/25 names flagged, below the 3-name rule) | **caught**: 24 failed lookups, one every ~3.1 s |
| Demo capture: laptop with 2 typos (`gooogle.com`, `wikipeida.org`) | ok | ok (2 failures, far below 10) |
| Live demo replay at 30× (dashboard) | n/a | emotet PC `SUSPECTED` 16 s into its burst, `INFECTED` 34 s in; suppobox PC `SUSPECTED` 42 s in |
| **Real live capture**, home network, simulated suppobox bot (20 `.test` lookups, 1/s) | 2 of 20 names flagged: missed | **caught after 10 failures (~10 s)**, alongside the laptop's normal traffic (the bot ran on the capturing laptop, the only host visible) |

**Limits of the behavioural detector, and how an attacker could respond**

| Evasion | Effect | Countermeasure |
|---|---|---|
| Low and slow: < 10 failed lookups per 10 min | stays under the threshold | longer windows (hours) with a lower rate threshold; the trade-off is detection delay |
| Register more of the day's domains | fewer NXDOMAIN answers | raises the attacker's cost (every domain costs money and is a lead for takedown); domain-age / WHOIS checks |
| Resolver that never says NXDOMAIN (some ISPs redirect failures to an ad page) | storm becomes invisible | run DGA-Guard on the organisation's own resolver, or detect the redirect IP |
| DNS over HTTPS / TLS from the bot | a network sensor sees no DNS at all | block or inspect DoH endpoints; endpoint telemetry |
| Shared NAT address (many users behind one IP) | their failures add up | monitor inside the NAT, at the internal resolver |

False alarms are possible too: misconfigured software retrying a dead hostname, or a security
scanner, can produce an NXDOMAIN storm. The alert lists the evidence, so an analyst can dismiss these
quickly. Single-label lookups are ignored entirely, because browser intranet probes (Chrome looks up
random single-label names at startup) would otherwise look exactly like a small DGA.

## 8. Other evasions

| Evasion | Effect on DGA-Guard | Countermeasure |
|---|---|---|
| Change the TLD (`.com` → `.top`) | none: the TLD is deliberately not a feature | n/a |
| Dictionary or Markov DGA | evades the name models (§5, §6); caught by behaviour if most lookups fail (§7) | n/a |
| Fewer domains per day (≤ 2) | stays under both host thresholds | lower thresholds for high-confidence scores; longer time window |
| Subdomains of a dynamic-DNS provider | handled: private suffixes such as `ddns.net` are stripped | n/a |
| Hard-coded IPs or peer-to-peer C2 | not a DGA: out of scope | different detector |

**Further signals for future work:** domain age / WHOIS / passive DNS (C2 domains are typically
registered hours before use), and correlation across hosts (several hosts querying the same
never-before-seen names is a botnet signature).

## 9. Performance

| | |
|---|---|
| Training (laptop CPU, 4 PyTorch threads) | ~12 min total: CNN ~9 min (4 × ~135 s), out-of-fold features ~3 min, both forests < 30 s |
| Model size on disk | 24 MB (forests + n-gram models, compressed) + 0.24 MB (CNN) |
| Model load | ~2 s |
| Throughput | ~1,470 domains/s in batch (10k domains in 6.8 s); ~57 ms for a single domain |

Throughput comfortably covers a small or medium network. Each unique domain is scored once even if
queried many times. Feature extraction is pure Python and is the main cost; vectorising it would be
the first optimisation.

## 10. Lessons learned

1. **Leakage hides in features, not only in splits.** Our first Random Forest scored legitimate
   *training* names with an n-gram model fitted on those same names. It learned a rule that only holds
   on training data and produced 6.5% false alarms. Cross-fitting the features fixed it. Any feature
   that is itself "trained" (n-gram models, target encodings) needs this treatment.
2. **Accuracy on a benchmark is not robustness.** 92.6% on the test split coexists with 0% on an unseen
   dictionary family and 2.5% against a simple adaptive attacker. Reporting only the first number
   would badly overstate the security this tool provides.
3. **The attacker chooses the distribution.** Lexical detection works because classic DGAs are lazy
   (uniform random letters). Once the attacker imitates legitimate names, the defender must move to
   signals the attacker cannot cheaply control (NXDOMAIN, timing, registration data).
4. **Engineering limits are real constraints.** Training on a 16 GB laptop needed `uint8` encoding,
   careful ordering of model training, and a workaround for a crash in PyTorch's oneDNN kernels.
   Memory, not compute, was the bottleneck.

## 11. Ethics and safety

No malware was downloaded or executed. The dataset contains domain *names* only, and the demo traffic is
synthesised with Scapy. The smart-DGA generator outputs strings for testing the detector. It contains no
communication or malware code, and it is the kind of generator already described in academic work on
adversarial DGAs.

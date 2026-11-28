"""Hand-crafted lexical features for the classical (Random Forest) model.

Every feature is computed from the registered name alone, so the detector
needs no WHOIS, DNS answers or IP reputation: it judges a domain purely
"by how it looks".
"""
from __future__ import annotations

import math
from collections import Counter
from typing import Iterable

import numpy as np

VOWELS = frozenset("aeiou")
LETTERS = frozenset("abcdefghijklmnopqrstuvwxyz")
CONSONANTS = LETTERS - VOWELS
DIGITS = frozenset("0123456789")
# a-z, 0-9, '-', '_' plus the start/end markers used by the n-gram model
ALPHABET_SIZE = 40

FEATURE_NAMES = [
    "length",
    "entropy",
    "vowel_ratio",
    "digit_ratio",
    "hyphen_count",
    "max_consonant_run",
    "max_digit_run",
    "letter_digit_switches",
    "unique_char_ratio",
    "bigram_logprob",
    "trigram_logprob",
    "unseen_trigram_ratio",
    "dga_trigram_logprob",
    "trigram_log_ratio",
]

FEATURE_LABELS = {
    "length": "Length",
    "entropy": "Character entropy",
    "vowel_ratio": "Vowel ratio",
    "digit_ratio": "Digit ratio",
    "hyphen_count": "Hyphens",
    "max_consonant_run": "Longest consonant run",
    "max_digit_run": "Longest digit run",
    "letter_digit_switches": "Letter/digit switches",
    "unique_char_ratio": "Unique-character ratio",
    "bigram_logprob": "Bigram likelihood (vs legit)",
    "trigram_logprob": "Trigram likelihood (vs legit)",
    "unseen_trigram_ratio": "Trigrams never seen in legit names",
    "dga_trigram_logprob": "Trigram likelihood (vs known DGAs)",
    "trigram_log_ratio": "Legit-vs-DGA likelihood ratio",
}


class NgramModel:
    """Character n-gram language model of *legitimate* domain names.

    A legitimate name such as ``wikipedia`` is made of common letter
    sequences and scores a high (less negative) average log-probability;
    ``xjkq8vze2l`` is made of rare sequences and scores low.
    """

    def __init__(self, n: int, k: float = 0.1):
        self.n = n
        self.k = k
        self.counts: Counter = Counter()
        self.ctx: Counter = Counter()

    def _grams(self, label: str):
        s = "^" * (self.n - 1) + label + "$"
        for i in range(len(s) - self.n + 1):
            yield s[i : i + self.n]

    def fit(self, labels: Iterable[str]) -> "NgramModel":
        for lab in labels:
            for g in self._grams(lab):
                self.counts[g] += 1
                self.ctx[g[:-1]] += 1
        return self

    def score(self, label: str) -> tuple[float, float]:
        """Return (mean log-probability, fraction of unseen n-grams)."""
        total = 0.0
        unseen = 0
        m = 0
        kv = self.k * ALPHABET_SIZE
        for g in self._grams(label):
            c = self.counts.get(g, 0)
            total += math.log((c + self.k) / (self.ctx.get(g[:-1], 0) + kv))
            unseen += c == 0
            m += 1
        return total / m, unseen / m


def _max_run(label: str, charset: frozenset) -> int:
    best = cur = 0
    for ch in label:
        if ch in charset:
            cur += 1
            if cur > best:
                best = cur
        else:
            cur = 0
    return best


def extract(label: str, bigram: NgramModel, trigram: NgramModel,
            dga_trigram: NgramModel) -> list[float]:
    n = len(label)
    nn = n or 1
    cnt = Counter(label)
    entropy = -sum(c / nn * math.log2(c / nn) for c in cnt.values())
    letters = sum(cnt[c] for c in LETTERS if c in cnt)
    vowels = sum(cnt[c] for c in VOWELS if c in cnt)
    digits = sum(cnt[c] for c in DIGITS if c in cnt)
    switches = 0
    for a, b in zip(label, label[1:]):
        if (a in DIGITS and b in LETTERS) or (a in LETTERS and b in DIGITS):
            switches += 1
    bi_lp, _ = bigram.score(label)
    tri_lp, unseen = trigram.score(label)
    dga_lp, _ = dga_trigram.score(label)
    return [
        float(n),
        entropy,
        vowels / letters if letters else 0.0,
        digits / nn,
        float(cnt.get("-", 0)),
        float(_max_run(label, CONSONANTS)),
        float(_max_run(label, DIGITS)),
        switches / nn,
        len(cnt) / nn,
        bi_lp,
        tri_lp,
        unseen,
        dga_lp,
        tri_lp - dga_lp,
    ]


class NgramSet:
    """The three n-gram models the features need."""

    def __init__(self, benign_labels, dga_labels):
        self.bigram = NgramModel(2).fit(benign_labels)
        self.trigram = NgramModel(3).fit(benign_labels)
        self.dga_trigram = NgramModel(3).fit(dga_labels)


def featurise(labels: Iterable[str], ng: NgramSet) -> np.ndarray:
    return np.asarray([extract(l, ng.bigram, ng.trigram, ng.dga_trigram) for l in labels],
                      dtype=np.float32)


def featurise_out_of_fold(labels, is_dga, k: int = 5, seed: int = 0) -> np.ndarray:
    """Training features without leakage.

    An n-gram model has, by construction, seen every n-gram of the names it
    was fitted on, so scoring those same names makes them look more 'normal'
    than any new name ever will. Each fold is therefore scored with n-gram
    models fitted on the other k-1 folds (cross-fitting).
    """
    labels = np.asarray(list(labels), dtype=object)
    is_dga = np.asarray(is_dga)
    fold = np.random.default_rng(seed).integers(0, k, len(labels))
    X = np.empty((len(labels), len(FEATURE_NAMES)), dtype=np.float32)
    for f in range(k):
        m = fold == f
        ng = NgramSet(labels[~m & (is_dga == 0)], labels[~m & (is_dga == 1)])
        X[m] = featurise(labels[m], ng)
    return X

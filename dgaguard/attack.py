"""A benign-mimicking DGA, used to attack our own detector.

Classic DGAs pick characters uniformly at random, which is exactly what
the detector learns to spot. A smarter attacker can learn the letter
statistics of *legitimate* domains (a character Markov chain) and generate
names that are random but pronounceable, e.g. ``carlinefor`` or
``stamourest``.

Like a real DGA, the generator is deterministic per date: the malware and
the attacker both call ``domains_for_date`` with today's date and get the
same list, so the attacker knows which domain to register.
"""
from __future__ import annotations

import datetime as dt
import random
import string
from collections import Counter, defaultdict


def classic_dga(date: dt.date, n: int = 10, tld: str = "com") -> list[str]:
    """A textbook random-character DGA (in the style of early families such as
    Conficker.A): uniform random letters, seeded by the date. Used in the demo
    to show how a botnet's domain list changes every day."""
    rng = random.Random(date.toordinal())
    return ["".join(rng.choice(string.ascii_lowercase) for _ in range(rng.randint(8, 12)))
            + "." + tld for _ in range(n)]


class MarkovDGA:
    def __init__(self, order: int = 3):
        self.order = order
        self.table: dict[str, tuple[list[str], list[int]]] = {}

    def fit(self, labels) -> "MarkovDGA":
        trans: dict[str, Counter] = defaultdict(Counter)
        for lab in labels:
            s = "^" * self.order + lab + "$"
            for i in range(len(s) - self.order):
                trans[s[i : i + self.order]][s[i + self.order]] += 1
        self.table = {k: (list(c.keys()), list(c.values())) for k, c in trans.items()}
        return self

    def _one(self, rng: random.Random, min_len: int, max_len: int) -> str:
        for _ in range(100):
            ctx, out = "^" * self.order, ""
            while len(out) < max_len:
                chars, weights = self.table.get(ctx, (["$"], [1]))
                ch = rng.choices(chars, weights)[0]
                if ch == "$":
                    break
                out += ch
                ctx = (ctx + ch)[-self.order :]
            if min_len <= len(out) <= max_len and out.isascii():
                return out
        return out

    def generate(self, n: int, seed: int, min_len: int = 8, max_len: int = 15) -> list[str]:
        rng = random.Random(seed)
        return [self._one(rng, min_len, max_len) for _ in range(n)]

    def domains_for_date(self, date: dt.date, n: int = 10, tld: str = "com") -> list[str]:
        """Deterministic daily domain list, seeded by the date (like Conficker)."""
        seed = date.year * 10000 + date.month * 100 + date.day
        return [f"{lab}.{tld}" for lab in self.generate(n, seed)]

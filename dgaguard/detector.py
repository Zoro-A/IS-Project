"""High-level inference API used by the CLI scanner and the dashboard."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path

import numpy as np

from .domain import clean, normalise
from .features import FEATURE_LABELS, FEATURE_NAMES
from .training import load_models, score

DEFAULT_MODEL_DIR = Path(__file__).resolve().parent.parent / "models"


@dataclass
class Result:
    domain: str
    name: str
    verdict: str  # "DGA" or "legit"
    score: float  # ensemble probability of DGA
    rf_score: float
    cnn_score: float
    families: list = field(default_factory=list)  # [(family, prob), ...] top 3
    reasons: list = field(default_factory=list)  # human-readable explanations

    def to_dict(self) -> dict:
        return asdict(self)


class Detector:
    def __init__(self, model_dir: Path | str = DEFAULT_MODEL_DIR, threshold: float | None = None):
        self.models = load_models(Path(model_dir))
        self.threshold = threshold if threshold is not None else self.models["threshold"]
        self.families = self.models["families"]
        imp = self.models["rf"].feature_importances_
        self.importance = imp / imp.max()

    def analyse(self, domains: list[str]) -> list[Result]:
        domains = [clean(d) for d in domains]
        names = [normalise(d)[0] for d in domains]
        valid = [i for i, n in enumerate(names) if n]
        s = score(self.models, [names[i] for i in valid])
        results: list[Result] = [
            Result(domain=d, name="", verdict="invalid", score=0.0, rf_score=0.0, cnn_score=0.0,
                   reasons=["Not a valid domain name"]) for d in domains]
        for i, k in enumerate(valid):
            dom, name = domains[k], names[k]
            p = float(s["p"][i])
            fam = s["fam"][i]
            top = np.argsort(fam)[::-1][:3]
            results[k] = (Result(
                domain=dom, name=name,
                verdict="DGA" if p >= self.threshold else "legit",
                score=round(p, 4),
                rf_score=round(float(s["p_rf"][i]), 4),
                cnn_score=round(float(s["p_cnn"][i]), 4),
                families=[(self.families[j], round(float(fam[j]), 4)) for j in top],
                reasons=self._reasons(s["X"][i]),
            ))
        return results

    def _reasons(self, x: np.ndarray, top: int = 3) -> list[str]:
        """Explain a verdict: features where this name is unusual for a legit name."""
        q = self.models["benign_quantiles"]  # (101, n_features)
        scored = []
        for j, name in enumerate(FEATURE_NAMES):
            # Mid-rank percentile, so values shared by many legit names
            # (e.g. 0 hyphens) count as typical rather than extreme.
            lo = np.searchsorted(q[:, j], x[j], side="left")
            hi = np.searchsorted(q[:, j], x[j], side="right")
            pct = int(round(min(max((lo + hi) / 2, 0), 100)))
            unusual = abs(pct - 50) / 50  # 0 = typical, 1 = extreme
            if unusual >= 0.8:
                scored.append((unusual * self.importance[j], name, x[j], pct))
        scored.sort(reverse=True)
        out = []
        for _, name, val, pct in scored[:top]:
            label = FEATURE_LABELS[name]
            value = f"{val:.2f}" if abs(val - round(val)) > 1e-6 else f"{int(val)}"
            share = min(pct if pct >= 50 else 100 - pct, 99)
            word = "higher" if pct >= 50 else "lower"
            out.append(f"{label} = {value}: {word} than {share}% of legitimate names")
        return out

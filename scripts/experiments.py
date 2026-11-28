"""Security experiments: how does the detector hold up against attackers?

E1  Unseen families  - retrain WITHOUT six families (three random-looking,
                       three dictionary-based), then test on those families.
                       Simulates a brand-new malware family appearing.
E2  Evasion attack   - a "smart" DGA that mimics the letter statistics of
                       legitimate domains (Markov chain). How many slip past
                       the production models?
E3  Adversarial      - retrain with smart-DGA samples added, then re-run the
    retraining         attack (with fresh domains) and re-measure false alarms.

Requires scripts/train.py to have run first. Writes reports/experiments.json,
reports/figures/unseen_families.png, reports/figures/evasion_attack.png and
models/markov_dga.joblib (used by the dashboard demo).
"""
import datetime as dt
import gc
import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from dgaguard import plotting as P  # noqa: E402
from dgaguard.attack import MarkovDGA  # noqa: E402
from dgaguard.training import THRESHOLD, load_models, score, train_models  # noqa: E402

DATA, MODELS, REPORTS = ROOT / "data" / "processed", ROOT / "models", ROOT / "reports"
HELD_OUT = {"random-looking": ["necurs", "ranbyus", "pykspa"],
            "dictionary-based": ["gozi", "matsnu", "suppobox"]}
MODEL_KEYS = [("random_forest", "p_rf"), ("char_cnn", "p_cnn"), ("ensemble", "p")]


def rates(models, labels):
    s = score(models, labels)
    return {name: float((s[key] >= THRESHOLD).mean()) for name, key in MODEL_KEYS}


def smart_dga_names(gen: MarkovDGA, start: dt.date, days: int, per_day: int, exclude: set) -> list[str]:
    names = []
    for i in range(days):
        names += [d.split(".")[0] for d in gen.domains_for_date(start + dt.timedelta(days=i), per_day)]
    return list(dict.fromkeys(n for n in names if n not in exclude))


def main():
    # Kept lean: this runs on a laptop with only a couple of GB to spare.
    df = pd.read_csv(DATA / "dataset.csv.gz", keep_default_na=False,
                     usecols=["label", "family", "is_dga", "split"])
    tranco = pd.read_csv(DATA / "tranco_fresh.csv.gz", keep_default_na=False,
                         usecols=["rank", "label"])
    tranco_top = tranco.nsmallest(10_000, "rank").label.tolist()
    tranco_rand = tranco.sample(50_000, random_state=1).label.tolist()
    all_names = set(df.label) | set(tranco.label)
    del tranco
    gc.collect()
    families = sorted(f for f in df.family.unique() if f != "legit")
    train, val, test = (df[df.split == s] for s in ("train", "val", "test"))
    del df
    benign_test = test[test.is_dga == 0].label
    main_metrics = json.loads((REPORTS / "metrics.json").read_text())
    results = {}

    # ---------------- E1: unseen families -----------------------------------
    print("E1: retraining without", HELD_OUT)
    held = sum(HELD_OUT.values(), [])
    keep = [f for f in families if f not in held]
    t0 = time.time()
    m1 = train_models(train[~train.family.isin(held)], val[~val.family.isin(held)], keep,
                      with_family_rf=False, cnn_epochs=3)
    e1 = {"held_out": HELD_OUT, "seconds": round(time.time() - t0),
          "false_positive_rate_benign_test": rates(m1, benign_test), "families": {}}
    for kind, fams in HELD_OUT.items():
        for f in fams:
            r = rates(m1, test[test.family == f].label)
            e1["families"][f] = {"kind": kind, "unseen": r,
                                 "seen_in_training": main_metrics["per_family_recall"][f]}
            print(f"  {f:10} seen={e1['families'][f]['seen_in_training']:.3f} unseen={r}")
    results["E1_unseen_families"] = e1
    del m1
    gc.collect()

    # ---------------- E2: smart (benign-mimicking) DGA attack -----------------
    print("E2: evasion attack with a Markov-chain DGA")
    prod = load_models(MODELS)
    for m in ("rf", "family_rf"):
        prod[m].set_params(n_jobs=-1)
    gen = MarkovDGA(order=3).fit(train[train.is_dga == 0].label)
    joblib.dump(gen, MODELS / "markov_dga.joblib", compress=3)
    attack = smart_dga_names(gen, dt.date(2026, 12, 1), days=500, per_day=10, exclude=all_names)
    e2 = {"attack_domains": len(attack), "examples": attack[:12],
          "detection_rate_production": rates(prod, attack)}
    print("  detection rate:", e2["detection_rate_production"])
    results["E2_evasion_attack"] = e2

    # ---------------- E3: adversarial retraining -----------------------------
    print("E3: adversarial retraining")
    adv = smart_dga_names(gen, dt.date(2024, 1, 1), days=2000, per_day=10,
                          exclude=all_names | set(attack))
    adv = pd.DataFrame({"label": adv, "family": "smart_markov", "is_dga": 1})
    rng = np.random.default_rng(0)
    adv["split"] = rng.choice(["train", "val"], size=len(adv), p=[0.85, 0.15])
    # Score the production model first, then free it before retraining.
    orig_dga_test = test[test.is_dga == 1].label

    def e3_metrics(models):
        return {"attack_detection_rate": rates(models, attack),
                "original_families_detection_rate": rates(models, orig_dga_test),
                "false_positive_rate_benign_test": rates(models, benign_test),
                "false_positive_rate_tranco_top_10k": rates(models, tranco_top),
                "false_positive_rate_tranco_random_50k": rates(models, tranco_rand)}

    e3 = {"before": e3_metrics(prod)}
    del prod
    gc.collect()
    t0 = time.time()
    m3 = train_models(pd.concat([train, adv[adv.split == "train"]]),
                      pd.concat([val, adv[adv.split == "val"]]),
                      families + ["smart_markov"], with_family_rf=False, cnn_epochs=3)
    e3.update(adversarial_training_domains=int((adv.split == "train").sum()),
              seconds=round(time.time() - t0), after=e3_metrics(m3))
    for tag in ("before", "after"):
        print(f"  {tag}: {e3[tag]}")
    results["E3_adversarial_retraining"] = e3
    (REPORTS / "experiments.json").write_text(json.dumps(results, indent=2))
    draw_figures(results)
    print("done")


def draw_figures(results: dict) -> None:
    e1, e3 = results["E1_unseen_families"], results["E3_adversarial_retraining"]
    fams = sum(HELD_OUT.values(), [])
    seen = [e1["families"][f]["seen_in_training"] * 100 for f in fams]
    unseen = [e1["families"][f]["unseen"]["ensemble"] * 100 for f in fams]
    x = np.arange(len(fams))
    fig, ax = P.plt.subplots(figsize=(7.2, 4.2))
    ax.bar(x - 0.2, seen, 0.38, color=P.SERIES[0], label="Family seen in training")
    ax.bar(x + 0.2, unseen, 0.38, color=P.SERIES[1], label="Family never seen (held out)")
    for i in range(len(fams)):
        ax.text(x[i] - 0.2, seen[i] + 1.5, f"{seen[i]:.0f}", ha="center", fontsize=8, color=P.INK_2)
        ax.text(x[i] + 0.2, unseen[i] + 1.5, f"{unseen[i]:.0f}", ha="center", fontsize=8, color=P.INK_2)
    ax.set_xticks(x, [f"{f}\n({'dictionary' if f in HELD_OUT['dictionary-based'] else 'random'})"
                      for f in fams])
    ax.set_ylim(0, 125)
    ax.set_yticks(range(0, 101, 20))
    ax.set_ylabel("Detection rate (%)")
    ax.set_title("Unseen word-based families evade detection")
    ax.grid(axis="x", visible=False)
    ax.legend(loc="upper center", ncols=2)
    P.save(fig, REPORTS / "figures" / "unseen_families.png")

    labels = ["Random Forest", "Character CNN", "Ensemble"]
    keys = [k for k, _ in MODEL_KEYS]
    fig, axes = P.plt.subplots(1, 2, figsize=(9.6, 4.4))
    for ax, metric, title, unit in [
            (axes[0], "attack_detection_rate", "Smart-DGA domains caught", "Detection rate (%)"),
            (axes[1], "false_positive_rate_tranco_random_50k", "False alarms on fresh legit domains",
             "False-positive rate (%)")]:
        b = [e3["before"][metric][k] * 100 for k in keys]
        a = [e3["after"][metric][k] * 100 for k in keys]
        xx = np.arange(3)
        ax.bar(xx - 0.2, b, 0.38, color=P.SERIES[0], label="Production model")
        ax.bar(xx + 0.2, a, 0.38, color=P.SERIES[2], label="After adversarial retraining")
        top = max(b + a)
        for i in range(3):
            ax.text(xx[i] - 0.2, b[i] + top * 0.02, f"{b[i]:.1f}", ha="center", fontsize=8, color=P.INK_2)
            ax.text(xx[i] + 0.2, a[i] + top * 0.02, f"{a[i]:.1f}", ha="center", fontsize=8, color=P.INK_2)
        ax.set_xticks(xx, labels)
        ax.set_ylim(0, top * 1.15)
        ax.set_ylabel(unit)
        ax.set_title(title)
        ax.grid(axis="x", visible=False)
    handles, names = axes[0].get_legend_handles_labels()
    fig.legend(handles, names, loc="lower center", ncols=2)
    fig.tight_layout(rect=(0, 0.07, 1, 1))
    fig.savefig(REPORTS / "figures" / "evasion_attack.png", dpi=150)
    P.plt.close(fig)


if __name__ == "__main__":
    if "--figures-only" in sys.argv:
        draw_figures(json.loads((REPORTS / "experiments.json").read_text()))
    else:
        main()

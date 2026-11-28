"""Train the production models and evaluate them on the held-out test split.

Writes models/ (used by scan.py and app.py), reports/metrics.json and
reports/figures/*.png.
"""
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score, roc_curve)

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from dgaguard import plotting as P  # noqa: E402
from dgaguard.features import FEATURE_LABELS, FEATURE_NAMES  # noqa: E402
from dgaguard.training import (THRESHOLD, load_models, save_models, score,  # noqa: E402
                               train_models)

DATA, MODELS, REPORTS = ROOT / "data" / "processed", ROOT / "models", ROOT / "reports"
FIG = REPORTS / "figures"


def binary_metrics(y, p, thr=THRESHOLD) -> dict:
    pred = (p >= thr).astype(int)
    fpr, tpr, _ = roc_curve(y, p)
    return {
        "accuracy": accuracy_score(y, pred), "precision": precision_score(y, pred),
        "recall": recall_score(y, pred), "f1": f1_score(y, pred), "roc_auc": roc_auc_score(y, p),
        "false_positive_rate": float(((pred == 1) & (y == 0)).sum() / (y == 0).sum()),
        "recall_at_fpr_0.1pct": float(np.interp(0.001, fpr, tpr)),
    }


def main():
    FIG.mkdir(parents=True, exist_ok=True)
    df = pd.read_csv(DATA / "dataset.csv.gz", keep_default_na=False)
    families = sorted(f for f in df.family.unique() if f != "legit")
    train, val, test = (df[df.split == s] for s in ("train", "val", "test"))
    print(f"train {len(train):,} | val {len(val):,} | test {len(test):,} | {len(families)} families")

    if "--eval-only" in sys.argv:  # re-evaluate saved models, e.g. to redraw figures
        models = load_models(MODELS)
        for m in ("rf", "family_rf"):
            models[m].set_params(n_jobs=-1)
        old = REPORTS / "metrics.json"
        models["history"] = json.loads(old.read_text()).get("cnn_training_history", []) if old.exists() else []
    else:
        t0 = time.time()
        models = train_models(train, val, families)
        print(f"training finished in {time.time() - t0:.0f}s")
        save_models(models, MODELS)
    del train, val
    evaluate(models, test, families)


def evaluate(models, test, families):

    # ---- test-set evaluation -------------------------------------------------
    s = score(models, test.label)
    y = test.is_dga.to_numpy()
    metrics = {"binary": {name: binary_metrics(y, s[key]) for name, key in
                          [("random_forest", "p_rf"), ("char_cnn", "p_cnn"), ("ensemble", "p")]}}

    dga = y == 1
    fam_true = test.family[dga].map({f: i for i, f in enumerate(families)}).to_numpy()
    metrics["family"] = {}
    for name, key in [("random_forest", "fam_rf"), ("char_cnn", "fam_cnn"), ("ensemble", "fam")]:
        pred = s[key][dga].argmax(1)
        metrics["family"][name] = {"accuracy": accuracy_score(fam_true, pred),
                                   "macro_f1": f1_score(fam_true, pred, average="macro")}

    per_family = (pd.DataFrame({"family": test.family[dga].to_numpy(), "hit": s["p"][dga] >= THRESHOLD})
                  .groupby("family").hit.mean().sort_values())
    metrics["per_family_recall"] = per_family.round(4).to_dict()

    # ---- fresh legitimate domains (never seen in training) -------------------
    tr = pd.read_csv(DATA / "tranco_fresh.csv.gz", keep_default_na=False,
                     usecols=["rank", "domain", "label"])
    tranco_sets = {"tranco_top_10k": tr.nsmallest(10_000, "rank"),
                   "tranco_random_50k": tr.sample(50_000, random_state=1)}
    metrics["fresh_benign_false_positive_rate"] = {}
    for name, sub in tranco_sets.items():
        st = score(models, sub.label)
        metrics["fresh_benign_false_positive_rate"][name] = {
            k: float((st[key] >= THRESHOLD).mean()) for k, key in
            [("random_forest", "p_rf"), ("char_cnn", "p_cnn"), ("ensemble", "p")]}
        if name == "tranco_top_10k":
            top_fp = sub.assign(score=st["p"]).nlargest(15, "score")[["rank", "domain", "score"]]
            metrics["top_false_positives_tranco_top_10k"] = top_fp.round(4).to_dict("records")
    metrics["cnn_training_history"] = models["history"]
    (REPORTS / "metrics.json").write_text(json.dumps(metrics, indent=2, default=float))

    # ---- figures -------------------------------------------------------------
    fig, ax = P.plt.subplots(figsize=(6.4, 4.4))
    for (label, key), color in zip([("Random Forest", "p_rf"), ("Character CNN", "p_cnn"),
                                    ("Ensemble", "p")], P.SERIES):
        fpr, tpr, _ = roc_curve(y, s[key])
        ax.plot(fpr, tpr, color=color, label=f"{label} (AUC {roc_auc_score(y, s[key]):.4f})")
    ax.set_xscale("log")
    ax.set_xlim(1e-4, 1)
    ax.set_ylim(0.5, 1.005)
    ax.set_xlabel("False-positive rate (log scale)")
    ax.set_ylabel("Detection rate (true-positive rate)")
    ax.set_title("ROC curve on the test split")
    ax.legend(loc="lower right")
    P.save(fig, FIG / "roc.png")

    fig, ax = P.plt.subplots(figsize=(6.4, 6.2))
    colors = [P.CRIT if v < 0.8 else P.WARN if v < 0.95 else P.SERIES[0] for v in per_family.values]
    ax.barh(per_family.index, per_family.values * 100, color=colors, height=0.7)
    for i, v in enumerate(per_family.values):
        ax.text(v * 100 + 0.6, i, f"{v * 100:.1f}%", va="center", fontsize=8, color=P.INK_2)
    ax.set_xlim(0, 108)
    ax.set_xlabel("Detection rate on test split (%)")
    ax.set_title("Detection rate by DGA family (ensemble)")
    from matplotlib.patches import Patch
    ax.legend(handles=[Patch(color=P.SERIES[0], label="≥ 95%"), Patch(color=P.WARN, label="80–95%"),
                       Patch(color=P.CRIT, label="< 80%")], loc="lower right", title="Detection rate",
              title_fontsize=9)
    ax.grid(axis="y", visible=False)
    P.save(fig, FIG / "family_recall.png")

    cm = confusion_matrix(fam_true, s["fam"][dga].argmax(1), labels=range(len(families)),
                          normalize="true")
    fig, ax = P.plt.subplots(figsize=(8.5, 7.5))
    im = ax.imshow(cm, cmap="Blues", vmin=0, vmax=1)
    ax.set_xticks(range(len(families)), families, rotation=90)
    ax.set_yticks(range(len(families)), families)
    ax.set_xlabel("Predicted family")
    ax.set_ylabel("True family")
    ax.grid(False)
    ax.set_title("Family attribution confusion matrix (row-normalised)")
    fig.colorbar(im, ax=ax, fraction=0.04)
    P.save(fig, FIG / "family_confusion.png")

    imp = pd.Series(models["rf"].feature_importances_,
                    index=[FEATURE_LABELS[f] for f in FEATURE_NAMES]).sort_values()
    fig, ax = P.plt.subplots(figsize=(6.4, 4.4))
    ax.barh(imp.index, imp.values, color=P.SERIES[0], height=0.7)
    ax.set_xlabel("Mean decrease in impurity")
    ax.set_title("Random Forest feature importance")
    ax.grid(axis="y", visible=False)
    P.save(fig, FIG / "feature_importance.png")

    print(json.dumps({k: metrics[k] for k in ("binary", "family", "fresh_benign_false_positive_rate")},
                     indent=2, default=float))


if __name__ == "__main__":
    main()

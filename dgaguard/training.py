"""Training and scoring shared by scripts/train.py and scripts/experiments.py."""
from __future__ import annotations

import gc
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

from . import charmodel
from .features import NgramSet, featurise, featurise_out_of_fold

# Sized to train in well under 1 GB of RAM on a laptop.
RF_PARAMS = dict(n_estimators=100, max_depth=16, min_samples_leaf=10, max_samples=0.3,
                 n_jobs=-1, random_state=42)
THRESHOLD = 0.5


def train_models(train: pd.DataFrame, val: pd.DataFrame, families: list[str], *,
                 with_family_rf: bool = True, cnn_epochs: int = 4, log=print) -> dict:
    """Train the character CNN, n-gram models and Random Forests.

    ``train``/``val`` need columns ``label``, ``is_dga`` and ``family``.
    ``families`` lists the DGA families (the family head's classes).
    """
    fam_idx = {f: i for i, f in enumerate(families)}

    def fam_targets(df):
        return df.family.map(fam_idx).fillna(-100).astype(int).to_numpy()

    # The CNN goes first, while memory is free; its tensors are released after.
    log("  training character CNN ...")
    cnn, history = charmodel.train_char_model(
        train.label, train.is_dga, fam_targets(train),
        val.label, val.is_dga, fam_targets(val),
        n_families=len(families), epochs=cnn_epochs, log=log)
    gc.collect()

    t0 = time.time()
    # Out-of-fold features for training; the n-gram models used at inference
    # time are fitted on the whole training set.
    Xtr = featurise_out_of_fold(train.label, train.is_dga)
    ngrams = NgramSet(train.label[train.is_dga == 0], train.label[train.is_dga == 1])
    log(f"  out-of-fold features for {len(Xtr):,} names in {time.time() - t0:.0f}s")

    t0 = time.time()
    y = train.is_dga.to_numpy()
    rf = RandomForestClassifier(**RF_PARAMS).fit(Xtr, y)
    log(f"  binary Random Forest trained in {time.time() - t0:.0f}s")

    family_rf = None
    if with_family_rf:
        t0 = time.time()
        m = y == 1
        family_rf = RandomForestClassifier(**RF_PARAMS).fit(
            Xtr[m], train.family[m].map(fam_idx).to_numpy())
        log(f"  family Random Forest trained in {time.time() - t0:.0f}s")

    benign_quantiles = np.percentile(Xtr[y == 0], np.arange(101), axis=0)
    del Xtr
    gc.collect()
    return dict(
        ngrams=ngrams, rf=rf, family_rf=family_rf, cnn=cnn,
        families=list(families), history=history, threshold=THRESHOLD,
        benign_quantiles=benign_quantiles,
    )


def score(models: dict, labels) -> dict:
    """Score registered names with every model and the ensemble."""
    labels = list(labels)
    X = featurise(labels, models["ngrams"])
    p_rf = models["rf"].predict_proba(X)[:, 1] if len(labels) else np.zeros(0)
    p_cnn, fam_cnn = charmodel.predict(models["cnn"], labels)
    out = dict(X=X, p_rf=p_rf, p_cnn=p_cnn, p=(p_rf + p_cnn) / 2, fam_cnn=fam_cnn)
    if models.get("family_rf") is not None and len(labels):
        fam_rf = np.zeros_like(fam_cnn)
        fam_rf[:, models["family_rf"].classes_] = models["family_rf"].predict_proba(X)
        out["fam_rf"] = fam_rf
        out["fam"] = (fam_rf + fam_cnn) / 2
    else:
        out["fam"] = fam_cnn
    return out


def save_models(models: dict, model_dir: Path) -> None:
    model_dir = Path(model_dir)
    model_dir.mkdir(parents=True, exist_ok=True)
    bundle = {k: v for k, v in models.items() if k not in ("cnn", "history")}
    joblib.dump(bundle, model_dir / "feature_models.joblib", compress=3)
    charmodel.save(models["cnn"], model_dir / "char_cnn.pt")


def load_models(model_dir: Path) -> dict:
    model_dir = Path(model_dir)
    models = joblib.load(model_dir / "feature_models.joblib")
    models["cnn"] = charmodel.load(model_dir / "char_cnn.pt")
    models["rf"].set_params(n_jobs=1)  # fast single-domain inference
    if models.get("family_rf") is not None:
        models["family_rf"].set_params(n_jobs=1)
    return models

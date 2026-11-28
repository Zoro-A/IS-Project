"""Clean, de-duplicate and split the raw data into data/processed/.

Outputs
* dataset.csv.gz  - label, family, is_dga, split (train / val / test, 70/15/15
                    stratified by family)
* tranco_fresh.csv.gz - legitimate Tranco names that do NOT appear in the
                    training data, for an honest false-positive test
"""
import sys
import zipfile
from pathlib import Path

import pandas as pd
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from dgaguard.domain import normalise  # noqa: E402

RAW, OUT = ROOT / "data" / "raw", ROOT / "data" / "processed"


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    df = pd.read_csv(RAW / "dga_domains_full.csv", header=None, names=["cls", "family", "domain"])
    print(f"raw rows: {len(df):,}")
    df["label"] = [normalise(d)[0] for d in df.domain]
    df["is_dga"] = (df.cls == "dga").astype(int)
    df.loc[df.is_dga == 0, "family"] = "legit"
    df = df[df.label.str.len() > 0]

    # A name that appears under both classes is ambiguous: drop it.
    conflicted = df.groupby("label").is_dga.nunique()
    conflicted = set(conflicted[conflicted > 1].index)
    df = df[~df.label.isin(conflicted)]
    df = df.drop_duplicates("label")
    print(f"after cleaning: {len(df):,} unique names ({len(conflicted):,} ambiguous dropped)")
    print(df.family.value_counts().to_string())

    train, rest = train_test_split(df, test_size=0.30, stratify=df.family, random_state=42)
    val, test = train_test_split(rest, test_size=0.50, stratify=rest.family, random_state=42)
    df["split"] = "train"
    df.loc[val.index, "split"] = "val"
    df.loc[test.index, "split"] = "test"
    df[["domain", "label", "family", "is_dga", "split"]].to_csv(OUT / "dataset.csv.gz", index=False)
    print(df.split.value_counts().to_string())

    with zipfile.ZipFile(RAW / "tranco_top1m.csv.zip") as z:
        tr = pd.read_csv(z.open(z.namelist()[0]), header=None, names=["rank", "domain"])
    tr["label"] = [normalise(d)[0] for d in tr.domain]
    tr = tr[(tr.label.str.len() > 0) & ~tr.label.isin(set(df.label))]
    tr = tr.drop_duplicates("label")
    tr.to_csv(OUT / "tranco_fresh.csv.gz", index=False)
    print(f"fresh Tranco names (not in training data): {len(tr):,}")


if __name__ == "__main__":
    main()

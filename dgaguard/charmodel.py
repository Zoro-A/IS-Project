"""Character-level CNN that reads raw domain names.

One network, two heads:
* ``binary`` head  -> probability the name is DGA-generated
* ``family`` head  -> which DGA family produced it (trained on DGA rows only)
"""
from __future__ import annotations

import copy
import time

import numpy as np
import torch
from torch import nn

# The oneDNN (MKL-DNN) CPU kernels crashed with an access violation during
# backward on the full training set (Windows, torch 2.9). The plain ATen
# kernels are stable and fast enough for this small network.
torch.backends.mkldnn.enabled = False

ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789-_"
CHAR2IDX = {c: i + 1 for i, c in enumerate(ALPHABET)}  # 0 = padding
UNK = len(ALPHABET) + 1
VOCAB = len(ALPHABET) + 2
MAXLEN = 40  # covers 99.9% of registered names; longer names are truncated


def encode(labels) -> np.ndarray:
    """Character ids as uint8 (8x smaller than int64); cast to long per batch."""
    out = np.zeros((len(labels), MAXLEN), dtype=np.uint8)
    for i, lab in enumerate(labels):
        for j, ch in enumerate(lab[:MAXLEN]):
            out[i, j] = CHAR2IDX.get(ch, UNK)
    return out


class CharCNN(nn.Module):
    def __init__(self, n_families: int, emb: int = 24, filters: int = 64,
                 kernels=(2, 3, 4, 5), hidden: int = 128, dropout: float = 0.3):
        super().__init__()
        self.config = dict(n_families=n_families, emb=emb, filters=filters,
                           kernels=tuple(kernels), hidden=hidden, dropout=dropout)
        self.emb = nn.Embedding(VOCAB, emb, padding_idx=0)
        self.convs = nn.ModuleList(nn.Conv1d(emb, filters, k) for k in kernels)
        self.fc = nn.Linear(filters * len(kernels), hidden)
        self.drop = nn.Dropout(dropout)
        self.binary = nn.Linear(hidden, 1)
        self.family = nn.Linear(hidden, n_families)

    def forward(self, x):
        e = self.emb(x).transpose(1, 2)  # (B, emb, L)
        h = torch.cat([torch.relu(c(e)).max(dim=2).values for c in self.convs], dim=1)
        h = self.drop(torch.relu(self.fc(self.drop(h))))
        return self.binary(h).squeeze(-1), self.family(h)


def train_char_model(train_labels, train_is_dga, train_family, val_labels, val_is_dga,
                     val_family, n_families, epochs=4, batch_size=1024, lr=3e-3,
                     seed=42, log=print) -> tuple[CharCNN, list[dict]]:
    """``*_family`` holds a family index for DGA rows and -100 for legit rows."""
    torch.manual_seed(seed)
    rng = np.random.default_rng(seed)
    Xtr = torch.from_numpy(encode(list(train_labels)))
    ytr = torch.tensor(np.array(train_is_dga), dtype=torch.float32)
    ftr = torch.tensor(np.array(train_family), dtype=torch.long)
    Xva = torch.from_numpy(encode(list(val_labels)))
    yva = torch.tensor(np.array(val_is_dga), dtype=torch.float32)
    fva = torch.tensor(np.array(val_family), dtype=torch.long)

    model = CharCNN(n_families)
    opt = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)
    sched = torch.optim.lr_scheduler.OneCycleLR(
        opt, max_lr=lr, total_steps=epochs * ((len(Xtr) + batch_size - 1) // batch_size))
    bce = nn.BCEWithLogitsLoss()
    ce = nn.CrossEntropyLoss(ignore_index=-100)

    best, best_loss, history = None, float("inf"), []
    for epoch in range(1, epochs + 1):
        model.train()
        t0 = time.time()
        perm = torch.from_numpy(rng.permutation(len(Xtr)))
        running = 0.0
        for i in range(0, len(perm), batch_size):
            idx = perm[i : i + batch_size]
            lb, lf = model(Xtr[idx].long())
            loss = bce(lb, ytr[idx])
            if (ftr[idx] != -100).any():
                loss = loss + ce(lf, ftr[idx])
            opt.zero_grad()
            loss.backward()
            opt.step()
            sched.step()
            running += loss.item() * len(idx)
        val = _evaluate(model, Xva, yva, fva, bce, ce)
        val.update(epoch=epoch, train_loss=running / len(Xtr), seconds=round(time.time() - t0, 1))
        history.append(val)
        log(f"  epoch {epoch}: train_loss={val['train_loss']:.4f} val_loss={val['val_loss']:.4f} "
            f"val_acc={val['val_binary_acc']:.4f} val_family_acc={val['val_family_acc']:.4f} "
            f"({val['seconds']}s)")
        if val["val_loss"] < best_loss:
            best_loss, best = val["val_loss"], copy.deepcopy(model.state_dict())
    model.load_state_dict(best)
    model.eval()
    return model, history


@torch.no_grad()
def _evaluate(model, X, y, f, bce, ce, batch_size=4096):
    model.eval()
    lbs, lfs = [], []
    for i in range(0, len(X), batch_size):
        lb, lf = model(X[i : i + batch_size].long())
        lbs.append(lb)
        lfs.append(lf)
    lb, lf = torch.cat(lbs), torch.cat(lfs)
    mask = f != -100
    loss = bce(lb, y).item() + (ce(lf, f).item() if mask.any() else 0.0)
    acc = ((lb > 0).float() == y).float().mean().item()
    facc = (lf[mask].argmax(1) == f[mask]).float().mean().item() if mask.any() else float("nan")
    return {"val_loss": loss, "val_binary_acc": acc, "val_family_acc": facc}


@torch.no_grad()
def predict(model: CharCNN, labels, batch_size=4096) -> tuple[np.ndarray, np.ndarray]:
    """Return (P(DGA) per name, family-probability matrix)."""
    model.eval()
    X = torch.from_numpy(encode(list(labels)))
    pb, pf = [], []
    for i in range(0, len(X), batch_size):
        lb, lf = model(X[i : i + batch_size].long())
        pb.append(torch.sigmoid(lb))
        pf.append(torch.softmax(lf, dim=1))
    if not pb:
        return np.zeros(0), np.zeros((0, model.config["n_families"]))
    return torch.cat(pb).numpy(), torch.cat(pf).numpy()


def save(model: CharCNN, path) -> None:
    torch.save({"config": model.config, "state_dict": model.state_dict()}, path)


def load(path) -> CharCNN:
    ckpt = torch.load(path, map_location="cpu", weights_only=False)
    model = CharCNN(**ckpt["config"])
    model.load_state_dict(ckpt["state_dict"])
    model.eval()
    return model

"""Train the on-device phishing model (ML1): L2 logistic regression on hashed features, numpy only.

Input: JSON lines from benchmark/ml/extract.mjs ({label, idx, val, asks, sha, ...}).
Output: a model JSON {dim, bias, threshold, w: {index: weight}} for src/shared/features.js score().

  python -I benchmark/ml/train.py --train feats-train.jsonl --fpr 0.005 --out model.json
  python -I benchmark/ml/train.py --eval model.json --test feats-test.jsonl

The threshold is picked on held-out pages (never the test set): the lowest score at which at most
--fpr of benign pages THAT ASK FOR A SECRET would be flagged, because the extension only shows the
model's warning on such pages. Data: PhreshPhish (Dalton et al., OpenText, 2025, CC BY 4.0).
"""
import argparse
import json
import sys

import numpy as np

DIM = 1 << 15


def load(path, keep=None):
    idx, val, ptr, y, asks, meta = [], [], [0], [], [], []
    with open(path, encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if keep and not keep(r):
                continue
            idx.extend(r["idx"]); val.extend(r["val"]); ptr.append(len(idx))
            y.append(1.0 if r["label"] == "phish" else 0.0)
            asks.append(bool(r["asks"]))
            meta.append((r.get("sha", ""), r.get("host", ""), r.get("target", ""), r.get("date", "")))
    return {"idx": np.array(idx, dtype=np.int64), "val": np.array(val, dtype=np.float64),
            "ptr": np.array(ptr, dtype=np.int64), "y": np.array(y), "asks": np.array(asks), "meta": meta}


def rows_of(d):
    return np.repeat(np.arange(len(d["y"])), np.diff(d["ptr"]))


def scores(d, w, b):
    z = np.zeros(len(d["y"]))
    contrib = w[d["idx"]] * d["val"]
    np.add.at(z, rows_of(d), contrib)
    return 1.0 / (1.0 + np.exp(-(z + b)))


def fit(d, l2=1e-4, epochs=400, lr=0.05, seed=7):
    """Full-batch Adam on mean log-loss + l2/2 * |w|^2; classes weighted to balance."""
    rng = np.random.default_rng(seed)
    w = rng.normal(0, 1e-4, DIM); b = 0.0
    y = d["y"]; rows = rows_of(d); n = len(y)
    pos = y.sum(); cw = np.where(y == 1, n / (2 * pos), n / (2 * (n - pos)))
    m_w = np.zeros(DIM); v_w = np.zeros(DIM); m_b = v_b = 0.0
    b1, b2, eps = 0.9, 0.999, 1e-8
    for t in range(1, epochs + 1):
        p = scores(d, w, b)
        err = (p - y) * cw / n
        g_w = np.bincount(d["idx"], weights=d["val"] * err[rows], minlength=DIM) + l2 * w
        g_b = err.sum()
        m_w = b1 * m_w + (1 - b1) * g_w; v_w = b2 * v_w + (1 - b2) * g_w * g_w
        m_b = b1 * m_b + (1 - b1) * g_b; v_b = b2 * v_b + (1 - b2) * g_b * g_b
        w -= lr * (m_w / (1 - b1 ** t)) / (np.sqrt(v_w / (1 - b2 ** t)) + eps)
        b -= lr * (m_b / (1 - b1 ** t)) / (np.sqrt(v_b / (1 - b2 ** t)) + eps)
        if t % 100 == 0:
            loss = -np.mean(cw * (y * np.log(p + 1e-12) + (1 - y) * np.log(1 - p + 1e-12)))
            print(f"  epoch {t}: loss {loss:.4f}", file=sys.stderr)
    return w, b


def pick_threshold(s, y, asks, fpr):
    neg = np.sort(s[(y == 0) & asks])[::-1]
    if not len(neg):
        return 0.99
    k = int(np.floor(fpr * len(neg)))       # allow k false alarms
    return float(min(0.999, neg[k] + 1e-6)) if k < len(neg) else 0.5


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n; d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d; h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def report(name, d, s, thr):
    y, asks = d["y"], d["asks"]
    out = {}
    for sub, m in (("all pages", np.ones_like(asks)), ("pages asking a secret", asks)):
        P = (y == 1) & m; N = (y == 0) & m
        tp = int(((s >= thr) & P).sum()); fp = int(((s >= thr) & N).sum())
        out[sub] = {"phish": int(P.sum()), "detected": tp, "benign": int(N.sum()), "flagged": fp}
        lo, hi = wilson(fp, int(N.sum()))
        print(f"{name} / {sub}: detect {tp}/{int(P.sum())} ({100*tp/max(1,P.sum()):.1f}%), "
              f"benign flagged {fp}/{int(N.sum())} ({100*fp/max(1,N.sum()):.2f}%, 95% CI {100*lo:.2f}-{100*hi:.2f}%)")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--train")
    ap.add_argument("--fpr", type=float, default=0.005); ap.add_argument("--l2", type=float, default=1e-4)
    ap.add_argument("--epochs", type=int, default=400); ap.add_argument("--prune", type=float, default=1e-3)
    ap.add_argument("--out"); ap.add_argument("--eval"); ap.add_argument("--test", nargs="*", default=[])
    a = ap.parse_args()

    if a.train:
        full = load(a.train)
        print(f"train file: {len(full['y'])} pages, {int(full['y'].sum())} phishing", file=sys.stderr)
        # validation = a fixed 20% of pages, chosen by sha (same split on every run)
        def is_valid(r):
            return int(r["sha"][:8], 16) % 5 == 0
        tr = load(a.train, keep=lambda r: not is_valid(r))
        va = load(a.train, keep=is_valid)
        print(f"fit on {len(tr['y'])}, validate on {len(va['y'])}", file=sys.stderr)
        w, b = fit(tr, l2=a.l2, epochs=a.epochs)
        w[np.abs(w) < a.prune] = 0.0          # prune first: the threshold must fit the shipped weights
        sv = scores(va, w, b)
        thr = pick_threshold(sv, va["y"], va["asks"], a.fpr)
        print(f"threshold (valid, benign-asking FPR <= {a.fpr}): {thr:.4f}")
        report("valid", va, sv, thr)
        # ship the model the threshold was picked for (trained on the 80% part)
        w2, b2 = w, b
        keep = np.abs(w2) >= a.prune
        model = {"version": 1, "dim": DIM, "bias": round(float(b2), 5), "threshold": round(thr, 5),
                 "w": {str(int(i)): round(float(w2[i]), 5) for i in np.nonzero(keep)[0]},
                 "note": "Hamyra ML1, logistic regression on hashed page features (src/shared/features.js). "
                         "Trained on PhreshPhish train shards (Dalton et al., OpenText, 2025, CC BY 4.0)."}
        print(f"model: {int(keep.sum())} non-zero weights of {DIM}", file=sys.stderr)
        if a.out:
            with open(a.out, "w", encoding="utf-8") as f:
                json.dump(model, f, separators=(",", ":"))
        a.eval = a.eval or a.out

    if a.eval and a.test:
        model = json.load(open(a.eval, encoding="utf-8"))
        w = np.zeros(DIM)
        for k, v in model["w"].items():
            w[int(k)] = v
        for t in a.test:
            d = load(t)
            s = scores(d, w, model["bias"])
            report(t.replace("\\", "/").split("/")[-1], d, s, model["threshold"])


if __name__ == "__main__":
    main()

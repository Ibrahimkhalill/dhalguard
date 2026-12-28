"""Deterministic sample of PhreshPhish rows for benchmark/historical.mjs.

PhreshPhish (Dalton et al., OpenText, 2025; https://huggingface.co/datasets/phreshphish/phreshphish)
is released under CC BY 4.0 "for anti-phishing research". We only read it to TEST Hamyra; nothing
from it is shipped or committed. Rows go to stdout as JSON lines and are never written to disk as
HTML files.

  python -I benchmark/phreshphish_sample.py --phish 1000 --benign 1000 FILE.parquet [FILE.parquet ...]
"""
import argparse
import hashlib
import json
import sys

import pyarrow.parquet as pq

MAX_HTML = 3_000_000

ap = argparse.ArgumentParser()
ap.add_argument("--phish", type=int, default=1000)
ap.add_argument("--benign", type=int, default=1000)
ap.add_argument("--seed", default="hamyra-hist")
ap.add_argument("files", nargs="+")
a = ap.parse_args()

def key(sha):
    return hashlib.sha256((a.seed + sha).encode()).hexdigest()

# pass 1: pick rows by a seeded hash order (same sample on every run), without loading HTML
meta = []
for fi, f in enumerate(a.files):
    t = pq.read_table(f, columns=["sha256", "url", "label"]).to_pydict()
    for ri, (sha, url, label) in enumerate(zip(t["sha256"], t["url"], t["label"])):
        meta.append((key(sha), fi, ri, url, label))
meta.sort()
want = {"phish": a.phish, "benign": a.benign}
seen_url, chosen = set(), {}
for k, fi, ri, url, label in meta:
    if want.get(label, 0) <= 0 or url in seen_url:
        continue
    seen_url.add(url)
    want[label] -= 1
    chosen.setdefault(fi, set()).add(ri)

# pass 2: stream the chosen rows (with HTML) as JSON lines
out = sys.stdout
for fi, rows in chosen.items():
    # stream in small batches: one row group of HTML can be several GB once decoded (train-051)
    pf = pq.ParquetFile(a.files[fi])
    base = 0
    for batch in pf.iter_batches(batch_size=128, columns=["sha256", "url", "label", "target", "date", "lang", "html"]):
        n = batch.num_rows
        hit = [r - base for r in rows if base <= r < base + n]
        if hit:
            d = batch.to_pydict()
            for i in hit:
                html = d["html"][i] or ""
                if len(html) > MAX_HTML:
                    continue
                out.write(json.dumps({
                    "sha": d["sha256"][i], "url": d["url"][i], "label": d["label"][i],
                    "target": d["target"][i], "date": str(d["date"][i]), "lang": d["lang"][i], "html": html,
                }) + "\n")
        base += n
out.flush()

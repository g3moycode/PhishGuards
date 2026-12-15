"""Portable fit-on-training-only tabular encoding. No labels or URLs as inputs."""
from __future__ import annotations
import numpy as np
import pandas as pd


def fit_encoding(features: pd.DataFrame, max_tlds: int = 80) -> dict:
    counts = features["tld"].fillna("unknown").astype(str).value_counts()
    categories = sorted(counts[counts >= 20].head(max_tlds).index.tolist())
    numeric = [c for c in features if c != "tld"]
    return {"numeric": numeric, "tlds": categories,
            "feature_names": numeric + ["tld__" + str(i) for i in range(len(categories))] + ["tld__other"],
            "tld_meanings": {"tld__" + str(i): tld for i,tld in enumerate(categories)}}


def encode(features: pd.DataFrame, spec: dict) -> np.ndarray:
    numeric = features[spec["numeric"]].to_numpy(dtype=np.float32, copy=True)
    if not np.isfinite(numeric).all():
        raise ValueError("Fitur numerik mengandung nilai yang tidak valid.")
    tlds = features["tld"].fillna("unknown").astype(str).to_numpy()
    cats = spec["tlds"]
    indicators = np.zeros((len(features),len(cats)+1), dtype=np.float32)
    lookup = {c:i for i,c in enumerate(cats)}
    indices = np.fromiter((lookup.get(t,len(cats)) for t in tlds),dtype=np.int32,count=len(tlds))
    indicators[np.arange(len(tlds)),indices] = 1
    return np.concatenate([numeric, indicators],axis=1)


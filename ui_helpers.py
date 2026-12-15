"""Pure presentation helpers. These functions never make a prediction."""

from __future__ import annotations

import math
from collections.abc import Mapping
from html import escape
from typing import Any


def percent(value: Any, digits: int = 2) -> str:
    """Display recorded fractions without presenting rounded 100% as certainty."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return "—"
    if not math.isfinite(number):
        return "—"
    if 0 < number < 1 and round(number * 100, digits) == 100:
        return ">" + f"{100 - 10 ** -digits:.{digits}f}".replace(".", ",") + "%"
    if 0 < number and round(number * 100, digits) == 0:
        return "<" + f"{10 ** -digits:.{digits}f}".replace(".", ",") + "%"
    return f"{number * 100:.{digits}f}".replace(".", ",") + "%"


def number(value: Any, digits: int = 0) -> str:
    try:
        v = float(value)
        if not math.isfinite(v):
            return "—"
        return f"{v:,.{digits}f}".replace(",", "_").replace(".", ",").replace("_", ".")
    except (TypeError, ValueError):
        return "—"


def human_bytes(value: Any) -> str:
    try:
        n = float(value)
    except (TypeError, ValueError):
        return "—"
    if not math.isfinite(n) or n < 0:
        return "—"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{number(n, 1)} {unit}"
        n /= 1024
    return "—"


def safe_html(value: Any) -> str:
    return escape(str(value), quote=True)


def prediction_payload(result: Mapping[str, Any]) -> dict[str, Any]:
    """Reject invalid engine results instead of displaying invented defaults."""
    if not isinstance(result, Mapping):
        raise ValueError("Format hasil model tidak valid.")
    score = float(result["score_phishing"])
    threshold = float(result["threshold"])
    prediction = int(result["prediction"])
    if not math.isfinite(score) or not 0 <= score <= 1:
        raise ValueError("Skor model di luar rentang yang valid.")
    if not math.isfinite(threshold) or not 0 <= threshold <= 1:
        raise ValueError("Ambang keputusan model tidak valid.")
    if prediction not in (0, 1):
        raise ValueError("Label prediksi model tidak valid.")
    expected = 0 if score >= threshold else 1
    if prediction != expected:
        raise ValueError("Label dan skor model tidak konsisten. Periksa paket model.")
    output = dict(result)
    output.update(score_phishing=score, threshold=threshold, prediction=prediction)
    output["hostname"] = str(result.get("hostname", ""))
    output["normalized_url"] = str(result.get("normalized_url", ""))
    output["registrable_domain"] = str(result.get("registrable_domain", ""))
    output["model_name"] = str(result.get("model_name", "Model klasifikasi"))
    return output


def contribution_records(result: Mapping[str, Any], count: int = 5) -> list[dict[str, Any]]:
    """Keep only finite, nonzero, real contributions returned by the model."""
    records: list[dict[str, Any]] = []
    for item in result.get("contributions", []):
        if not isinstance(item, Mapping):
            continue
        try:
            contribution = float(item["contribution"])
        except (KeyError, TypeError, ValueError):
            continue
        if not math.isfinite(contribution) or abs(contribution) < 1e-12:
            continue
        records.append({
            "feature": str(item.get("feature", "")),
            "label": str(item.get("label") or item.get("feature") or "Fitur"),
            "value": item.get("value"),
            "contribution": contribution,
            "explanation": str(item.get("explanation", "")),
        })
    return sorted(records, key=lambda item: abs(item["contribution"]), reverse=True)[:count]


def display_feature_value(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "Ya" if value else "Tidak"
    if isinstance(value, (float, int)):
        return number(value, 4 if not float(value).is_integer() else 0)
    return str(value)


METRIC_ALIASES = {
    "Model": "model", "model_name": "model", "name": "model",
    "Accuracy": "accuracy", "Precision": "precision_phishing",
    "precision": "precision_phishing", "Recall": "recall_phishing",
    "recall": "recall_phishing", "F1": "f1_phishing", "F1-score": "f1_phishing",
    "f1": "f1_phishing", "ROC-AUC": "roc_auc", "auc": "roc_auc",
    "FPR": "fpr", "FNR": "fnr", "count": "n", "size_bytes": "model_size_bytes",
    "latency_ms": "inference_ms", "group_name": "group", "TLD": "tld",
}


METRIC_LABELS = {
    "model": "Metode", "split": "Bagian data", "n": "Jumlah URL",
    "accuracy": "Accuracy", "precision_phishing": "Precision phishing",
    "recall_phishing": "Recall phishing", "f1_phishing": "F1 phishing",
    "roc_auc": "ROC-AUC", "fpr": "False positive rate", "fnr": "False negative rate",
    "inference_ms": "Inferensi (ms/URL)", "model_size_bytes": "Ukuran model",
    "tn": "Sah → sah", "fp": "Sah → phishing", "fn": "Phishing → sah", "tp": "Phishing → phishing",
    "group": "Kelompok", "source": "Sumber", "tld": "TLD", "fold": "Fold",
    "group_by": "Pengelompokan", "value": "Nilai kelompok",
    "legitimate_n": "URL sah", "phishing_n": "URL phishing",
}


FRACTION_METRICS = {
    "accuracy", "precision_phishing", "recall_phishing", "f1_phishing", "fpr", "fnr",
}

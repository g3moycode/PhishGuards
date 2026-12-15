"""Offline inference using exactly the training extractor and saved encoder."""
from pathlib import Path
import json
import math
import time
import numpy as np
import pandas as pd
import xgboost as xgb
from encoding import encode
from url_features import parse_url, extract_features, FEATURE_LABELS


class PhishGuardEngine:
    def __init__(self, root: Path):
        self.root=Path(root)
        self.selection=json.loads((self.root/"models/selection.json").read_text(encoding="utf-8"))
        self.encoding=json.loads((self.root/"models/encoding.json").read_text(encoding="utf-8"))
        self.threshold=float(self.selection["threshold"])
        self.model_name=self.selection["model"]
        self.kind="xgboost" if self.selection["file"].endswith(".ubj") else "random_forest"
        if self.kind=="xgboost":
            self.model=xgb.Booster(params={"nthread":2})
            self.model.load_model(self.root/"models"/self.selection["file"])
        else:
            import joblib
            self.model=joblib.load(self.root/"models"/self.selection["file"])
        self.metadata={"model_name":self.model_name,"model_version":self.selection.get("model_version","3.1.0-source-repair-modern-support"),
            "feature_count":len(self.selection["feature_columns"]),
            "features":self.selection["feature_columns"],"threshold":self.threshold,
            "score_calibrated":False,"network_access":False}

    def _explain(self, matrix, raw_features):
        if self.kind=="xgboost":
            dm=xgb.DMatrix(matrix,feature_names=self.encoding["feature_names"])
            score=float(self.model.predict(dm)[0])
            contribution=self.model.predict(dm,pred_contribs=True)[0]
            base=float(contribution[-1]); shap_values=contribution[:-1]
            margin=float(self.model.predict(dm,output_margin=True)[0])
            error=abs(base+float(shap_values.sum())-margin)
            if error>2e-4:
                raise RuntimeError("Pemeriksaan konsistensi SHAP gagal.")
            units="phishing_log_odds"
        else:
            import shap
            score=float(self.model.predict_proba(matrix)[0,list(self.model.classes_).index(1)])
            explanation=shap.TreeExplainer(self.model,feature_perturbation="tree_path_dependent")
            values=explanation.shap_values(matrix,check_additivity=True)
            positive=list(self.model.classes_).index(1)
            shap_values=values[0,:,positive] if isinstance(values,np.ndarray) and values.ndim==3 else values[positive][0]
            base=float(np.asarray(explanation.expected_value)[positive]);margin=score
            units="probability"
        rows=[]; tld_sum=0.0
        for name,value in zip(self.encoding["feature_names"],shap_values):
            if name.startswith("tld__"):
                tld_sum+=float(value); continue
            label=FEATURE_LABELS.get(name,name.replace("_"," "))
            direction="meningkatkan" if value>0 else "menurunkan" if value<0 else "tidak mengubah"
            rows.append({"feature":name,"label":label,"value":float(raw_features[name]),
                "contribution":float(value),
                "explanation":f"{label} pada URL ini {direction} skor phishing berdasarkan pola yang dipelajari model."})
        direction="meningkatkan" if tld_sum>0 else "menurunkan" if tld_sum<0 else "tidak mengubah"
        rows.append({"feature":"tld","label":"Akhiran domain (TLD)","value":raw_features["tld"],
            "contribution":tld_sum,
            "explanation":f"Akhiran .{raw_features['tld']} {direction} skor pada model. Ini bukan penilaian keamanan semua situs dengan akhiran tersebut."})
        rows.sort(key=lambda row:abs(row["contribution"]),reverse=True)
        return score,rows,base,margin,units

    def predict_url(self, url: str) -> dict:
        start=time.perf_counter()
        parsed=parse_url(url,allow_schemeless=False)
        features=extract_features(parsed)
        matrix=encode(pd.DataFrame([features]),self.encoding)
        score,contributions,base,margin,units=self._explain(matrix,features)
        return {"normalized_url":parsed.normalized_url,"hostname":parsed.hostname,
            "registrable_domain":parsed.registrable_domain,"score_phishing":score,
            "threshold":self.threshold,"prediction":0 if score>=self.threshold else 1,
            "contributions":contributions,"explanation_base":base,
            "explanation_output":margin,"explanation_units":units,
            "model_name":self.model_name,"latency_ms":1000*(time.perf_counter()-start),
            "score_calibrated":False,"feature_count":len(features)}


def load_engine(root: Path | str | None = None):
    return PhishGuardEngine(Path(root) if root is not None else Path(__file__).resolve().parent)

import json
from pathlib import Path
from typing import Dict, Any, List, Tuple

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier, IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from config import MODEL_DIR

FEATURE_NAMES = [
    "Shannon Entropy",
    "Log File Size",
    "Printable ASCII Ratio",
    "PE Header Present",
    "Suspicious Ransom Extension",
    "Masquerading Double Extension",
    "Ransomware String Indicators",
    "Max Section Entropy",
]

BEHAVIORAL_FEATURES = [
    "Files Modified / Min",
    "Files Renamed / Min",
    "Entropy Delta",
    "Shadow Copy Tamper Flag",
    "Suspicious Process Tree Flag",
    "Sensitive Dir Access Count",
]


def _generate_static_dataset(n_samples: int = 1200, seed: int = 42) -> Tuple[np.ndarray, np.ndarray]:
    """
    Generates a reproducible benchmark dataset modeling EMBER-inspired static file features:
    benign documents/executables vs. packed/encrypted/ransomware-like samples.
    """
    rng = np.random.default_rng(seed)
    n_benign = n_samples // 2
    n_mal = n_samples - n_benign

    # Benign samples: moderate entropy, normal printable ratio, rare suspicious strings/extensions
    b_entropy = rng.normal(4.8, 1.1, n_benign).clip(0.5, 7.3)
    b_log_size = rng.normal(10.5, 2.0, n_benign).clip(3.0, 17.0)
    b_printable = rng.normal(0.68, 0.22, n_benign).clip(0.05, 1.0)
    b_is_pe = rng.binomial(1, 0.25, n_benign).astype(float)
    b_susp_ext = rng.binomial(1, 0.01, n_benign).astype(float)
    b_double_ext = rng.binomial(1, 0.005, n_benign).astype(float)
    b_strings = rng.poisson(0.08, n_benign).astype(float)
    b_max_sec = (b_entropy + rng.normal(0.2, 0.4, n_benign)).clip(0.5, 7.4)

    X_benign = np.column_stack([
        b_entropy, b_log_size, b_printable, b_is_pe, b_susp_ext, b_double_ext, b_strings, b_max_sec
    ])
    y_benign = np.zeros(n_benign, dtype=int)

    # Malicious / Ransomware-like samples: high entropy, suspicious extensions, packed PE, ransom strings
    m_entropy = rng.normal(7.35, 0.55, n_mal).clip(4.5, 8.0)
    m_log_size = rng.normal(11.8, 1.6, n_mal).clip(5.0, 17.0)
    m_printable = rng.normal(0.24, 0.16, n_mal).clip(0.01, 0.85)
    m_is_pe = rng.binomial(1, 0.65, n_mal).astype(float)
    m_susp_ext = rng.binomial(1, 0.48, n_mal).astype(float)
    m_double_ext = rng.binomial(1, 0.28, n_mal).astype(float)
    m_strings = (rng.poisson(1.8, n_mal) + rng.binomial(1, 0.6, n_mal)).astype(float)
    m_max_sec = (m_entropy + rng.normal(0.35, 0.25, n_mal)).clip(5.0, 8.0)

    X_mal = np.column_stack([
        m_entropy, m_log_size, m_printable, m_is_pe, m_susp_ext, m_double_ext, m_strings, m_max_sec
    ])
    y_mal = np.ones(n_mal, dtype=int)

    X = np.vstack([X_benign, X_mal])
    y = np.concatenate([y_benign, y_mal])
    return X, y


def _generate_behavioral_dataset(n_samples: int = 800, seed: int = 99) -> np.ndarray:
    """Normal endpoint baseline telemetry for IsolationForest anomaly detection."""
    rng = np.random.default_rng(seed)
    files_mod = rng.poisson(2.5, n_samples).astype(float)
    files_ren = rng.poisson(0.4, n_samples).astype(float)
    ent_delta = rng.normal(0.05, 0.18, n_samples).clip(-0.5, 0.8)
    shadow = np.zeros(n_samples, dtype=float)
    susp_proc = rng.binomial(1, 0.02, n_samples).astype(float)
    sens_dir = rng.poisson(0.5, n_samples).astype(float)
    return np.column_stack([files_mod, files_ren, ent_delta, shadow, susp_proc, sens_dir])


class CipherGuardMLPipeline:
    def __init__(self):
        self.static_model_path = MODEL_DIR / "static_rf_model.joblib"
        self.behavioral_model_path = MODEL_DIR / "behavioral_iforest.joblib"
        self.metrics_path = MODEL_DIR / "evaluation_metrics.json"
        self.rf_model = None
        self.iforest = None
        self.scaler = None
        self.feature_means = None
        self.feature_stds = None
        self.evaluation_report: Dict[str, Any] = {}
        self.load_or_train()

    def load_or_train(self):
        if self.static_model_path.exists() and self.behavioral_model_path.exists() and self.metrics_path.exists():
            bundle = joblib.load(self.static_model_path)
            self.rf_model = bundle["model"]
            self.feature_means = bundle["means"]
            self.feature_stds = bundle["stds"]
            beh_bundle = joblib.load(self.behavioral_model_path)
            self.iforest = beh_bundle["iforest"]
            self.scaler = beh_bundle["scaler"]
            self.evaluation_report = json.loads(self.metrics_path.read_text())
        else:
            self.train_and_evaluate()

    def train_and_evaluate(self) -> Dict[str, Any]:
        X, y = _generate_static_dataset(1200, seed=42)
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )

        self.feature_means = X_train.mean(axis=0)
        self.feature_stds = np.where(X_train.std(axis=0) > 1e-6, X_train.std(axis=0), 1.0)

        candidates = {
            "Random Forest": RandomForestClassifier(n_estimators=120, max_depth=8, random_state=42),
            "Gradient Boosting": GradientBoostingClassifier(n_estimators=100, learning_rate=0.08, random_state=42),
            "Logistic Regression (Baseline)": LogisticRegression(max_iter=500, random_state=42),
        }

        models_eval = []
        best_model = None
        best_f1 = -1.0

        for name, clf in candidates.items():
            if "Logistic" in name:
                sc = StandardScaler()
                X_tr = sc.fit_transform(X_train)
                X_te = sc.transform(X_test)
                clf.fit(X_tr, y_train)
                y_pred = clf.predict(X_te)
                y_prob = clf.predict_proba(X_te)[:, 1]
            else:
                clf.fit(X_train, y_train)
                y_pred = clf.predict(X_test)
                y_prob = clf.predict_proba(X_test)[:, 1]

            tn, fp, fn, tp = confusion_matrix(y_test, y_pred).ravel()
            fpr = round(float(fp / max(1, fp + tn)), 4)
            fnr = round(float(fn / max(1, fn + tp)), 4)
            f1 = round(float(f1_score(y_test, y_pred)), 4)

            eval_entry = {
                "algorithm": name,
                "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
                "precision": round(float(precision_score(y_test, y_pred)), 4),
                "recall": round(float(recall_score(y_test, y_pred)), 4),
                "f1_score": f1,
                "roc_auc": round(float(roc_auc_score(y_test, y_prob)), 4),
                "fpr": fpr,
                "fnr": fnr,
                "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
            }
            models_eval.append(eval_entry)
            if name == "Random Forest" or (f1 > best_f1 and "Logistic" not in name):
                if name == "Random Forest":
                    self.rf_model = clf
                if f1 > best_f1:
                    best_f1 = f1
                    best_model = name

        # Behavioral IsolationForest
        X_beh = _generate_behavioral_dataset(800, seed=99)
        self.scaler = StandardScaler()
        X_beh_scaled = self.scaler.fit_transform(X_beh)
        self.iforest = IsolationForest(n_estimators=100, contamination=0.03, random_state=42)
        self.iforest.fit(X_beh_scaled)

        joblib.dump(
            {"model": self.rf_model, "means": self.feature_means, "stds": self.feature_stds},
            self.static_model_path,
        )
        joblib.dump({"iforest": self.iforest, "scaler": self.scaler}, self.behavioral_model_path)

        importances = [
            {"feature": FEATURE_NAMES[i], "importance": round(float(imp), 4)}
            for i, imp in enumerate(self.rf_model.feature_importances_)
        ]
        importances.sort(key=lambda x: x["importance"], reverse=True)

        self.evaluation_report = {
            "dataset_note": (
                "Offline evaluation performed on a 1,200-sample synthetic EMBER-aligned static feature benchmark "
                "(80/20 stratified train/test split, zero leakage). Live endpoint telemetry is scored separately."
            ),
            "train_samples": int(len(X_train)),
            "test_samples": int(len(X_test)),
            "active_model": "Random Forest (CipherGuard-Static-RF v2.1)",
            "best_performing": best_model,
            "models": models_eval,
            "global_feature_importance": importances,
        }
        self.metrics_path.write_text(json.dumps(self.evaluation_report, indent=2))
        return self.evaluation_report

    def classify_file(self, features: List[float]) -> Dict[str, Any]:
        arr = np.array(features, dtype=float).reshape(1, -1)
        prob_mal = float(self.rf_model.predict_proba(arr)[0][1])

        if prob_mal >= 0.72:
            classification = "Malicious"
        elif prob_mal >= 0.38:
            classification = "Suspicious"
        else:
            classification = "Safe"

        confidence = round(max(prob_mal, 1.0 - prob_mal) * 100, 1)
        risk_score = round(prob_mal * 100, 1)

        # Compute genuine per-sample feature contributions (model importance * standardized deviation)
        z_scores = (arr[0] - self.feature_means) / self.feature_stds
        importances = self.rf_model.feature_importances_
        contributions = []
        for i, name in enumerate(FEATURE_NAMES):
            # Directional impact: positive pushes toward suspicious/malicious
            # For Printable ASCII Ratio (index 2), lower values are more suspicious
            sign = -1.0 if i == 2 else 1.0
            impact = round(float(importances[i] * z_scores[i] * sign), 4)
            contributions.append({
                "feature": name,
                "value": round(float(arr[0][i]), 4),
                "model_importance": round(float(importances[i]), 4),
                "contribution_score": impact,
                "direction": "increases_risk" if impact > 0.02 else ("reduces_risk" if impact < -0.02 else "neutral"),
            })
        contributions.sort(key=lambda x: abs(x["contribution_score"]), reverse=True)

        return {
            "classification": classification,
            "confidence": confidence,
            "risk_score": risk_score,
            "malicious_probability": round(prob_mal, 4),
            "feature_contributions": contributions,
        }

    def score_behavior(
        self,
        files_modified: int,
        files_renamed: int,
        entropy_delta: float,
        shadow_tamper: bool,
        suspicious_process: bool,
        sensitive_dirs: int = 1,
    ) -> Dict[str, Any]:
        vec = np.array([[
            float(files_modified),
            float(files_renamed),
            float(entropy_delta),
            1.0 if shadow_tamper else 0.0,
            1.0 if suspicious_process else 0.0,
            float(sensitive_dirs),
        ]])
        scaled = self.scaler.transform(vec)
        # decision_function: negative = anomaly, positive = normal
        raw_df = float(self.iforest.decision_function(scaled)[0])
        anomaly_score = round(float(np.clip((0.2 - raw_df) * 140.0, 5.0, 99.0)), 1)

        # Combine with deterministic rule signals for calibrated risk
        rule_boost = 0.0
        if shadow_tamper:
            rule_boost += 30.0
        if files_modified >= 25:
            rule_boost += 18.0
        if files_renamed >= 15:
            rule_boost += 15.0
        if entropy_delta >= 1.5:
            rule_boost += 18.0
        if suspicious_process:
            rule_boost += 12.0

        combined_risk = round(min(99.0, max(anomaly_score, anomaly_score * 0.55 + rule_boost)), 1)
        if combined_risk >= 85:
            level = "Critical"
        elif combined_risk >= 65:
            level = "High"
        elif combined_risk >= 40:
            level = "Medium"
        elif combined_risk >= 20:
            level = "Low"
        else:
            level = "Safe"

        return {
            "anomaly_score": anomaly_score,
            "risk_score": combined_risk,
            "risk_level": level,
            "confidence": round(min(96.0, 55.0 + combined_risk * 0.4), 1),
        }


ml_pipeline = CipherGuardMLPipeline()

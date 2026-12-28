"""Verified machine learning model loader and phishing text predictor.

Verifies the SHA-256 integrity hash of the serialized model before calling
``joblib.load`` so untrusted or tampered model artifacts are rejected.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from src.preprocessing import clean_email_text, combine_subject_and_body

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MODELS_DIR = PROJECT_ROOT / "models"
MODEL_FILENAME = "phishguard_model.joblib"
CHECKSUM_FILENAME = "phishguard_model.sha256"
METRICS_FILENAME = "model_metrics.json"


class ModelIntegrityError(RuntimeError):
    """Raised when a model file fails integrity verification or is missing."""


@dataclass
class MLPrediction:
    """Structured machine learning prediction for a single email."""

    predicted_label: str
    phishing_probability: float
    legitimate_probability: float
    model_confidence: float
    model_name: str
    top_phishing_contributors: list[dict[str, Any]]
    top_legitimate_contributors: list[dict[str, Any]]
    cleaned_token_count: int
    available: bool = True
    note: str = ""


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


class PhishingPredictor:
    """Loads the verified TF-IDF + classifier pipeline and runs inference."""

    def __init__(self, models_dir: Path = DEFAULT_MODELS_DIR) -> None:
        self.models_dir = Path(models_dir)
        self.model_path = self.models_dir / MODEL_FILENAME
        self.checksum_path = self.models_dir / CHECKSUM_FILENAME
        self.metrics_path = self.models_dir / METRICS_FILENAME
        self.pipeline = None
        self.metrics: dict[str, Any] = {}
        self.model_name: str = "Unavailable"
        self._load_verified_model()

    def _load_verified_model(self) -> None:
        if not self.model_path.exists():
            raise ModelIntegrityError(
                f"Trained model not found at {self.model_path}. "
                "Run `python -m src.train_model` to train the model first."
            )
        if not self.checksum_path.exists():
            raise ModelIntegrityError(
                f"Model integrity checksum file missing at {self.checksum_path}. "
                "Refusing to deserialize an unverified Joblib artifact."
            )

        expected_line = self.checksum_path.read_text(encoding="utf-8").strip()
        expected_hash = expected_line.split()[0].lower() if expected_line else ""
        actual_hash = _sha256_file(self.model_path).lower()

        if not expected_hash or actual_hash != expected_hash:
            raise ModelIntegrityError(
                "Model artifact SHA-256 checksum verification failed. "
                "The model file may have been modified or corrupted."
            )

        self.pipeline = joblib.load(self.model_path)

        if self.metrics_path.exists():
            self.metrics = json.loads(self.metrics_path.read_text(encoding="utf-8"))
            self.model_name = self.metrics.get("selected_model", "Trained Classifier")
        else:
            self.model_name = type(self.pipeline.named_steps["clf"]).__name__

    def _explain_instance(self, cleaned_text: str, top_k: int = 6) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        if self.pipeline is None or not cleaned_text:
            return [], []

        vectorizer = self.pipeline.named_steps["tfidf"]
        clf = self.pipeline.named_steps["clf"]
        vec = vectorizer.transform([cleaned_text])
        nonzero_indices = vec.nonzero()[1]
        if len(nonzero_indices) == 0:
            return [], []

        feature_names = vectorizer.get_feature_names_out()
        if hasattr(clf, "coef_"):
            weights = clf.coef_[0]
        elif hasattr(clf, "feature_log_prob_"):
            weights = clf.feature_log_prob_[1] - clf.feature_log_prob_[0]
        else:
            return [], []

        contributions = []
        for idx in nonzero_indices:
            tfidf_val = float(vec[0, idx])
            score = tfidf_val * float(weights[idx])
            contributions.append((str(feature_names[idx]), score))

        phishing_terms = sorted(
            [c for c in contributions if c[1] > 0], key=lambda item: item[1], reverse=True
        )[:top_k]
        legit_terms = sorted(
            [c for c in contributions if c[1] < 0], key=lambda item: item[1]
        )[:top_k]

        return (
            [{"term": t, "contribution": round(s, 4)} for t, s in phishing_terms],
            [{"term": t, "contribution": round(s, 4)} for t, s in legit_terms],
        )

    def predict(self, subject: str = "", body: str = "") -> MLPrediction:
        combined = combine_subject_and_body(subject, body)
        cleaned = clean_email_text(combined)
        tokens = cleaned.split()

        if not cleaned or len(tokens) < 2:
            return MLPrediction(
                predicted_label="Insufficient Text",
                phishing_probability=0.0,
                legitimate_probability=0.0,
                model_confidence=0.0,
                model_name=self.model_name,
                top_phishing_contributors=[],
                top_legitimate_contributors=[],
                cleaned_token_count=len(tokens),
                available=False,
                note=(
                    "Email text is too short for reliable NLP classification. "
                    "Review rule-based heuristics and headers carefully."
                ),
            )

        probs = self.pipeline.predict_proba([cleaned])[0]
        classes = list(self.pipeline.classes_)
        phish_idx = classes.index(1)
        legit_idx = classes.index(0)

        phish_prob = float(np.clip(probs[phish_idx], 0.0, 1.0))
        legit_prob = float(np.clip(probs[legit_idx], 0.0, 1.0))
        predicted = "Phishing" if phish_prob >= 0.5 else "Legitimate"
        confidence = max(phish_prob, legit_prob)

        top_phish, top_legit = self._explain_instance(cleaned)

        return MLPrediction(
            predicted_label=predicted,
            phishing_probability=round(phish_prob, 4),
            legitimate_probability=round(legit_prob, 4),
            model_confidence=round(confidence, 4),
            model_name=self.model_name,
            top_phishing_contributors=top_phish,
            top_legitimate_contributors=top_legit,
            cleaned_token_count=len(tokens),
            available=True,
            note=(
                "Statistical probability estimated from text patterns learned during "
                "training. It is not a guarantee of safety or malicious intent."
            ),
        )


def load_model_metrics(models_dir: Path = DEFAULT_MODELS_DIR) -> dict[str, Any] | None:
    metrics_path = Path(models_dir) / METRICS_FILENAME
    if not metrics_path.exists():
        return None
    return json.loads(metrics_path.read_text(encoding="utf-8"))

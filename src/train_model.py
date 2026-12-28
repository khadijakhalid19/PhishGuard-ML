"""End-to-end machine learning training and evaluation pipeline for PhishGuard.

Loads a labelled phishing email CSV dataset, removes missing values and
duplicates prior to splitting (preventing train/test leakage), normalizes text,
trains Logistic Regression and Multinomial Naive Bayes pipelines with TF-IDF
fitted exclusively on training data, compares them via stratified cross-
validation, evaluates on an untouched test split, and persists the winning
model alongside its SHA-256 integrity hash and detailed evaluation metrics.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import StratifiedKFold, cross_validate, train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline

from src.preprocessing import clean_email_text

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATASET_PATH = PROJECT_ROOT / "data" / "Phishing_Email.csv"
DEFAULT_MODELS_DIR = PROJECT_ROOT / "models"
MODEL_FILENAME = "phishguard_model.joblib"
CHECKSUM_FILENAME = "phishguard_model.sha256"
METRICS_FILENAME = "model_metrics.json"

RANDOM_SEED = 42

DATASET_METADATA = {
    "name": "Phishing Email Dataset (zefang-liu/phishing-email-dataset)",
    "source_url": "https://huggingface.co/datasets/zefang-liu/phishing-email-dataset",
    "license": "GNU Lesser General Public License v3.0 (LGPL-3.0)",
    "description": (
        "Publicly available corpus of labelled legitimate ('Safe Email') and "
        "phishing ('Phishing Email') email texts aggregated for phishing detection research."
    ),
}

_POSITIVE_LABELS = {"phishing email", "phishing", "spam", "1", "true", "malicious"}
_NEGATIVE_LABELS = {"safe email", "safe", "ham", "legitimate", "0", "false", "benign"}


def compute_sha256(file_path: Path) -> str:
    """Return hex SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with file_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _detect_columns(df: pd.DataFrame) -> tuple[str, str]:
    """Identify the email text column and label column in a CSV dataframe."""
    lower_map = {col.strip().lower(): col for col in df.columns}
    text_candidates = ["email text", "text", "body", "email", "content", "message"]
    label_candidates = ["email type", "label", "class", "type", "target", "is_phishing"]

    text_col = next((lower_map[c] for c in text_candidates if c in lower_map), None)
    label_col = next((lower_map[c] for c in label_candidates if c in lower_map), None)

    if not text_col or not label_col:
        raise ValueError(
            f"Could not detect text and label columns. Found columns: {list(df.columns)}"
        )
    return text_col, label_col


def _encode_label(value: Any) -> int | None:
    """Encode raw dataset label into 1 (Phishing) or 0 (Legitimate)."""
    if pd.isna(value):
        return None
    normalized = str(value).strip().lower()
    if normalized in _POSITIVE_LABELS:
        return 1
    if normalized in _NEGATIVE_LABELS:
        return 0
    return None


def load_and_prepare_dataset(dataset_path: Path) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Load, inspect, clean, deduplicate, and label-encode the dataset."""
    if not dataset_path.exists():
        raise FileNotFoundError(
            f"Dataset not found at {dataset_path}. Download Phishing_Email.csv from "
            f"{DATASET_METADATA['source_url']} and place it in PhishGuard/data/."
        )

    raw_df = pd.read_csv(dataset_path)
    raw_rows = int(len(raw_df))
    text_col, label_col = _detect_columns(raw_df)

    df = raw_df[[text_col, label_col]].copy()
    df.columns = ["raw_text", "raw_label"]

    df["raw_text"] = df["raw_text"].astype("string")
    df = df.dropna(subset=["raw_text", "raw_label"])
    df = df[df["raw_text"].str.strip().str.lower() != "empty"]
    df = df[df["raw_text"].str.strip().str.len() > 0]
    after_missing_rows = int(len(df))
    missing_dropped = raw_rows - after_missing_rows

    df["label"] = df["raw_label"].map(_encode_label)
    df = df.dropna(subset=["label"])
    df["label"] = df["label"].astype(int)

    df["clean_text"] = df["raw_text"].map(clean_email_text)
    df = df[df["clean_text"].str.len() >= 10]

    before_dedup = int(len(df))
    df = df.drop_duplicates(subset=["clean_text"], keep="first").reset_index(drop=True)
    duplicates_removed = before_dedup - int(len(df))

    phishing_count = int((df["label"] == 1).sum())
    legitimate_count = int((df["label"] == 0).sum())

    stats = {
        "raw_rows": raw_rows,
        "missing_or_empty_dropped": missing_dropped,
        "duplicates_removed": duplicates_removed,
        "final_rows": int(len(df)),
        "legitimate_count": legitimate_count,
        "phishing_count": phishing_count,
        "phishing_ratio": round(phishing_count / max(len(df), 1), 4),
        "text_column_detected": text_col,
        "label_column_detected": label_col,
    }
    logger.info(
        "Dataset prepared: %d raw -> %d final (%d legitimate, %d phishing; %d missing/empty, %d duplicates removed).",
        raw_rows,
        stats["final_rows"],
        legitimate_count,
        phishing_count,
        missing_dropped,
        duplicates_removed,
    )
    return df[["clean_text", "label"]], stats


def build_candidate_pipelines(max_features: int = 20000) -> dict[str, Pipeline]:
    """Build candidate TF-IDF + classifier pipelines without data leakage."""
    tfidf_params = {
        "max_features": max_features,
        "ngram_range": (1, 2),
        "min_df": 2,
        "max_df": 0.95,
        "sublinear_tf": True,
        "stop_words": "english",
    }

    return {
        "Logistic Regression": Pipeline(
            [
                ("tfidf", TfidfVectorizer(**tfidf_params)),
                (
                    "clf",
                    LogisticRegression(
                        C=2.0,
                        class_weight="balanced",
                        max_iter=1000,
                        random_state=RANDOM_SEED,
                    ),
                ),
            ]
        ),
        "Multinomial Naive Bayes": Pipeline(
            [
                ("tfidf", TfidfVectorizer(**tfidf_params)),
                ("clf", MultinomialNB(alpha=0.25)),
            ]
        ),
    }


def _downsample_roc(
    fpr: np.ndarray, tpr: np.ndarray, max_points: int = 120
) -> tuple[list[float], list[float]]:
    if len(fpr) <= max_points:
        return [round(float(x), 5) for x in fpr], [round(float(y), 5) for y in tpr]
    indices = np.linspace(0, len(fpr) - 1, max_points, dtype=int)
    return (
        [round(float(fpr[i]), 5) for i in indices],
        [round(float(tpr[i]), 5) for i in indices],
    )


def _extract_top_features(pipeline: Pipeline, top_n: int = 20) -> dict[str, list[dict[str, Any]]]:
    vectorizer: TfidfVectorizer = pipeline.named_steps["tfidf"]
    classifier = pipeline.named_steps["clf"]
    feature_names = vectorizer.get_feature_names_out()

    if hasattr(classifier, "coef_"):
        weights = classifier.coef_[0]
        phishing_idx = np.argsort(weights)[-top_n:][::-1]
        legit_idx = np.argsort(weights)[:top_n]
        return {
            "method": "Logistic Regression Coefficients (log-odds weights)",
            "top_phishing_terms": [
                {"term": str(feature_names[i]), "weight": round(float(weights[i]), 4)}
                for i in phishing_idx
            ],
            "top_legitimate_terms": [
                {"term": str(feature_names[i]), "weight": round(float(weights[i]), 4)}
                for i in legit_idx
            ],
        }

    if hasattr(classifier, "feature_log_prob_"):
        log_odds = classifier.feature_log_prob_[1] - classifier.feature_log_prob_[0]
        phishing_idx = np.argsort(log_odds)[-top_n:][::-1]
        legit_idx = np.argsort(log_odds)[:top_n]
        return {
            "method": "Multinomial Naive Bayes Log-Probability Ratio",
            "top_phishing_terms": [
                {"term": str(feature_names[i]), "weight": round(float(log_odds[i]), 4)}
                for i in phishing_idx
            ],
            "top_legitimate_terms": [
                {"term": str(feature_names[i]), "weight": round(float(log_odds[i]), 4)}
                for i in legit_idx
            ],
        }

    return {"method": "Unavailable", "top_phishing_terms": [], "top_legitimate_terms": []}


def train_and_evaluate(
    dataset_path: Path = DEFAULT_DATASET_PATH,
    models_dir: Path = DEFAULT_MODELS_DIR,
    test_size: float = 0.2,
    cv_folds: int = 5,
    max_features: int = 20000,
    is_synthetic: bool = False,
) -> dict[str, Any]:
    """Run the full training, CV comparison, untouched test evaluation, and artifact saving."""
    df, dataset_stats = load_and_prepare_dataset(dataset_path)

    X = df["clean_text"].values
    y = df["label"].values

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=test_size,
        stratify=y,
        random_state=RANDOM_SEED,
    )
    logger.info(
        "Split complete: %d training samples, %d untouched test samples.",
        len(X_train),
        len(X_test),
    )

    pipelines = build_candidate_pipelines(max_features=max_features)
    cv = StratifiedKFold(n_splits=cv_folds, shuffle=True, random_state=RANDOM_SEED)
    scoring = ["accuracy", "precision", "recall", "f1", "roc_auc"]

    cv_results: dict[str, dict[str, float]] = {}
    test_results: dict[str, dict[str, Any]] = {}
    fitted_models: dict[str, Pipeline] = {}

    for model_name, pipeline in pipelines.items():
        logger.info("Running %d-fold stratified CV for %s...", cv_folds, model_name)
        scores = cross_validate(
            pipeline,
            X_train,
            y_train,
            cv=cv,
            scoring=scoring,
            n_jobs=-1,
        )
        cv_summary = {
            "accuracy": round(float(np.mean(scores["test_accuracy"])), 4),
            "precision": round(float(np.mean(scores["test_precision"])), 4),
            "recall": round(float(np.mean(scores["test_recall"])), 4),
            "f1_score": round(float(np.mean(scores["test_f1"])), 4),
            "roc_auc": round(float(np.mean(scores["test_roc_auc"])), 4),
            "recall_std": round(float(np.std(scores["test_recall"])), 4),
            "f1_std": round(float(np.std(scores["test_f1"])), 4),
        }
        cv_results[model_name] = cv_summary
        logger.info("CV %s -> %s", model_name, cv_summary)

        pipeline.fit(X_train, y_train)
        fitted_models[model_name] = pipeline

        y_pred = pipeline.predict(X_test)
        y_prob = pipeline.predict_proba(X_test)[:, 1]
        cm = confusion_matrix(y_test, y_pred, labels=[0, 1])
        fpr, tpr, _ = roc_curve(y_test, y_prob)
        fpr_ds, tpr_ds = _downsample_roc(fpr, tpr)

        test_summary = {
            "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
            "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
            "roc_auc": round(float(roc_auc_score(y_test, y_prob)), 4),
            "confusion_matrix": cm.tolist(),
            "tn": int(cm[0, 0]),
            "fp": int(cm[0, 1]),
            "fn": int(cm[1, 0]),
            "tp": int(cm[1, 1]),
            "roc_curve": {"fpr": fpr_ds, "tpr": tpr_ds},
        }
        test_results[model_name] = test_summary
        logger.info(
            "Test %s -> Acc=%.4f Prec=%.4f Rec=%.4f F1=%.4f AUC=%.4f",
            model_name,
            test_summary["accuracy"],
            test_summary["precision"],
            test_summary["recall"],
            test_summary["f1_score"],
            test_summary["roc_auc"],
        )

    def _selection_score(name: str) -> float:
        m = cv_results[name]
        return 0.55 * m["recall"] + 0.45 * m["f1_score"]

    selected_model_name = max(cv_results.keys(), key=_selection_score)
    selected_pipeline = fitted_models[selected_model_name]
    top_features = _extract_top_features(selected_pipeline, top_n=20)

    models_dir.mkdir(parents=True, exist_ok=True)
    model_path = models_dir / MODEL_FILENAME
    checksum_path = models_dir / CHECKSUM_FILENAME
    metrics_path = models_dir / METRICS_FILENAME

    joblib.dump(selected_pipeline, model_path, compress=3)
    model_sha256 = compute_sha256(model_path)
    checksum_path.write_text(f"{model_sha256}  {MODEL_FILENAME}\n", encoding="utf-8")

    metrics_payload = {
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "random_seed": RANDOM_SEED,
        "is_synthetic_dataset": is_synthetic,
        "dataset_metadata": DATASET_METADATA
        if not is_synthetic
        else {
            "name": "Synthetic Testing Dataset (Not for Production)",
            "source_url": "Local synthetic generator",
            "license": "MIT",
            "description": "Small synthetic dataset for automated testing only.",
        },
        "dataset_stats": {
            **dataset_stats,
            "train_size": int(len(X_train)),
            "test_size": int(len(X_test)),
            "train_legitimate": int((y_train == 0).sum()),
            "train_phishing": int((y_train == 1).sum()),
            "test_legitimate": int((y_test == 0).sum()),
            "test_phishing": int((y_test == 1).sum()),
            "test_split_ratio": test_size,
            "cv_folds": cv_folds,
        },
        "selection_criterion": (
            "Selected using 5-fold stratified cross-validation on the training split "
            "(composite score: 55% phishing recall + 45% F1-score) to prioritize "
            "catching phishing emails while keeping false positives controlled."
        ),
        "selected_model": selected_model_name,
        "model_artifact": MODEL_FILENAME,
        "model_sha256": model_sha256,
        "vocabulary_size": int(len(selected_pipeline.named_steps["tfidf"].vocabulary_)),
        "cv_comparison": cv_results,
        "test_evaluation": test_results,
        "selected_test_metrics": test_results[selected_model_name],
        "top_features": top_features,
    }

    metrics_path.write_text(json.dumps(metrics_payload, indent=2), encoding="utf-8")
    logger.info("Saved selected model (%s) to %s", selected_model_name, model_path)
    return metrics_payload


def main() -> None:
    parser = argparse.ArgumentParser(description="Train PhishGuard phishing detection models.")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET_PATH)
    parser.add_argument("--models-dir", type=Path, default=DEFAULT_MODELS_DIR)
    parser.add_argument("--max-features", type=int, default=20000)
    args = parser.parse_args()
    train_and_evaluate(
        dataset_path=args.dataset,
        models_dir=args.models_dir,
        max_features=args.max_features,
    )


if __name__ == "__main__":
    main()

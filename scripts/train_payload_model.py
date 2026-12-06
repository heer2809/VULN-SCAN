"""Train HTTP parameter payload classifiers from the checked-in dataset."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, f1_score
from sklearn.pipeline import Pipeline


ROOT = Path(__file__).resolve().parents[1]
DATASET_DIR = ROOT / "dataset" / "HttpParamsDataset-master"
MODEL_PATH = ROOT / "backend" / "models" / "http_payload_classifier.joblib"


def load_rows(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def build_binary_model():
    return Pipeline(
        [
            (
                "tfidf",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    min_df=2,
                    max_features=100_000,
                    sublinear_tf=True,
                ),
            ),
            (
                "classifier",
                LogisticRegression(
                    max_iter=500,
                    class_weight="balanced",
                    C=2.0,
                    random_state=42,
                ),
            ),
        ]
    )


def main() -> None:
    train_rows = load_rows(DATASET_DIR / "payload_train.csv")
    test_rows = load_rows(DATASET_DIR / "payload_test.csv")

    train_payloads = [row["payload"] for row in train_rows]
    test_payloads = [row["payload"] for row in test_rows]
    train_labels = [1 if row["label"] == "anom" else 0 for row in train_rows]
    test_labels = [1 if row["label"] == "anom" else 0 for row in test_rows]

    binary_model = build_binary_model()
    binary_model.fit(train_payloads, train_labels)
    binary_predictions = binary_model.predict(test_payloads)

    family_train = [row for row in train_rows if row["attack_type"] != "norm"]
    family_test = [row for row in test_rows if row["attack_type"] != "norm"]
    family_model = build_binary_model()
    family_model.fit(
        [row["payload"] for row in family_train],
        [row["attack_type"] for row in family_train],
    )
    family_predictions = family_model.predict([row["payload"] for row in family_test])

    binary_report = classification_report(
        test_labels,
        binary_predictions,
        target_names=["benign", "anomaly"],
        output_dict=True,
        zero_division=0,
    )
    family_report = classification_report(
        [row["attack_type"] for row in family_test],
        family_predictions,
        output_dict=True,
        zero_division=0,
    )

    metadata = {
        "dataset": "HttpParamsDataset-master",
        "algorithm": "Character n-gram TF-IDF + Logistic Regression",
        "train_rows": len(train_rows),
        "test_rows": len(test_rows),
        "binary_accuracy": round(accuracy_score(test_labels, binary_predictions), 4),
        "binary_macro_f1": round(f1_score(test_labels, binary_predictions, average="macro"), 4),
        "family_accuracy": round(
            accuracy_score(
                [row["attack_type"] for row in family_test],
                family_predictions,
            ),
            4,
        ),
        "binary_report": binary_report,
        "family_report": family_report,
    }

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "binary_model": binary_model,
            "family_model": family_model,
            "metadata": metadata,
        },
        MODEL_PATH,
        compress=3,
    )

    print(json.dumps(metadata, indent=2))
    print(f"Saved model to {MODEL_PATH}")


if __name__ == "__main__":
    main()

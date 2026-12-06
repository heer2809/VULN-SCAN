"""HTTP payload anomaly and attack-family classifier."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import joblib

MODEL_PATH = Path(__file__).resolve().parent / "models" / "http_payload_classifier.joblib"


class PayloadClassifier:
    def __init__(self) -> None:
        self.model: dict[str, Any] | None = None

    def load(self) -> dict[str, Any]:
        if self.model is None:
            if not MODEL_PATH.is_file():
                raise FileNotFoundError(
                    "Payload ML model is not trained. Run `python scripts/train_payload_model.py`."
                )
            self.model = joblib.load(MODEL_PATH)
        return self.model

    def predict(self, payload: str) -> dict[str, Any]:
        payload = payload.strip()
        if not payload:
            raise ValueError("Payload must not be empty.")
        if len(payload) > 20_000:
            raise ValueError("Payload must be 20,000 characters or fewer.")

        bundle = self.load()
        binary_model = bundle["binary_model"]
        binary_probability = float(binary_model.predict_proba([payload])[0][1])

        attack_type = "norm"
        attack_probability = 0.0
        family_probabilities: dict[str, float] = {}
        if binary_probability >= 0.5:
            family_model = bundle["family_model"]
            probabilities = family_model.predict_proba([payload])[0]
            classes = list(family_model.classes_)
            family_probabilities = {
                str(label): round(float(probability), 4)
                for label, probability in zip(classes, probabilities)
            }
            attack_type = str(family_model.predict([payload])[0])
            attack_probability = family_probabilities.get(attack_type, 0.0)
        else:
            family_probabilities = {"norm": 1.0 - binary_probability}

        risk = "low"
        if binary_probability >= 0.85:
            risk = "critical"
        elif binary_probability >= 0.65:
            risk = "high"
        elif binary_probability >= 0.5:
            risk = "medium"

        return {
            "payload_preview": payload[:500],
            "classification": "anomaly" if binary_probability >= 0.5 else "benign",
            "anomaly_probability": round(binary_probability, 4),
            "attack_type": attack_type,
            "attack_probability": round(attack_probability, 4),
            "risk_level": risk,
            "family_probabilities": family_probabilities,
            "model": bundle["metadata"],
        }

    def status(self) -> dict[str, Any]:
        if not MODEL_PATH.is_file():
            return {
                "available": False,
                "message": "Payload model is not trained.",
                "model_path": str(MODEL_PATH),
            }
        bundle = self.load()
        return {
            "available": True,
            "message": "HTTP payload anomaly classifier ready.",
            "model_path": str(MODEL_PATH),
            "metadata": bundle["metadata"],
        }


payload_classifier = PayloadClassifier()

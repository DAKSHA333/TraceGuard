from pathlib import Path
from typing import Any

import joblib
import pandas as pd

from app.schemas.response import Decision, FeatureVector, MLPrediction


PROJECT_ROOT = Path(__file__).resolve().parents[2]
MODEL_FILE = PROJECT_ROOT / "models" / "random_forest.pkl"

_MODEL_ARTIFACT: dict[str, Any] | None = None
_MODEL_LOAD_ERROR: str | None = None


def load_ml_model() -> None:
    global _MODEL_ARTIFACT, _MODEL_LOAD_ERROR

    if _MODEL_ARTIFACT is not None or _MODEL_LOAD_ERROR is not None:
        return

    try:
        artifact = joblib.load(MODEL_FILE)
    except Exception as error:
        _MODEL_LOAD_ERROR = str(error)
        return

    if not isinstance(artifact, dict):
        _MODEL_LOAD_ERROR = "Model artifact is not a dictionary."
        return

    required_keys = {"model", "label_encoder", "feature_columns"}
    if not required_keys.issubset(artifact):
        _MODEL_LOAD_ERROR = "Model artifact is missing required keys."
        return

    _MODEL_ARTIFACT = artifact


def predict_decision(feature_vector: FeatureVector) -> MLPrediction:
    load_ml_model()

    if _MODEL_ARTIFACT is None:
        return MLPrediction(predicted_class="unavailable", confidence=0.0)

    model = _MODEL_ARTIFACT["model"]
    label_encoder = _MODEL_ARTIFACT["label_encoder"]
    feature_columns = _MODEL_ARTIFACT["feature_columns"]
    input_frame = _feature_frame(feature_vector, feature_columns)

    try:
        predicted_label = model.predict(input_frame)[0]
        predicted_class = str(label_encoder.inverse_transform([predicted_label])[0])
        confidence = _prediction_confidence(model, input_frame, predicted_label)
    except Exception:
        return MLPrediction(predicted_class="unavailable", confidence=0.0)

    if predicted_class not in {"allow", "restrict", "block"}:
        return MLPrediction(predicted_class="unavailable", confidence=0.0)

    return MLPrediction(
        predicted_class=predicted_class,
        confidence=round(confidence, 4),
    )


def hybrid_decision(
    rule_based_decision: Decision,
    ml_prediction: MLPrediction,
) -> Decision:
    if (
        rule_based_decision == "block"
        or ml_prediction.predicted_class == "block"
        and ml_prediction.confidence > 0.85
    ):
        return "block"

    if (
        rule_based_decision == "restrict"
        or ml_prediction.predicted_class == "restrict"
        and ml_prediction.confidence > 0.70
    ):
        return "restrict"

    return "allow"


def _feature_frame(feature_vector: FeatureVector, feature_columns: list[str]) -> pd.DataFrame:
    features = feature_vector.model_dump()

    # Older exported datasets included risk_score as a separate feature column.
    features.setdefault("risk_score", features.get("final_risk_score", 0))

    row = {column: float(features.get(column, 0)) for column in feature_columns}
    return pd.DataFrame([row], columns=feature_columns)


def _prediction_confidence(model: Any, input_frame: pd.DataFrame, predicted_label: int) -> float:
    if not hasattr(model, "predict_proba"):
        return 0.0

    probabilities = model.predict_proba(input_frame)[0]
    class_labels = list(model.classes_)
    predicted_index = class_labels.index(predicted_label)
    return float(probabilities[predicted_index])

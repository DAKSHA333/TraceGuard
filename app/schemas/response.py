from typing import Literal

from pydantic import BaseModel


Decision = Literal["allow", "restrict", "block"]
MLClass = Literal["allow", "restrict", "block", "unavailable"]


class HealthResponse(BaseModel):
    status: str
    service: str


class FeatureVector(BaseModel):
    structure_risk: float
    intent_risk: float
    behavior_risk: float
    file_risk: float
    similarity_risk: float
    has_instruction_override: int
    has_roleplay_jailbreak: int
    has_prompt_extraction: int
    has_policy_bypass: int
    has_unsafe_execution: int
    has_encoded_content: int
    has_suspicious_formatting: int
    has_repeated_attack: int
    has_file_injection: int
    has_hidden_file_instruction: int
    has_secret_targeting: int
    has_encoded_payload_in_file: int
    has_known_attack_similarity: int
    has_semantic_attack_similarity: int
    suspicious_count: int
    blocked_count: int
    repeat_count: int
    final_risk_score: float
    trust_score: float


class MLPrediction(BaseModel):
    predicted_class: MLClass
    confidence: float


class TopRiskFeature(BaseModel):
    feature: str
    value: float
    impact: str


class Explanation(BaseModel):
    summary: str
    rule_triggers: list[str]
    top_risk_features: list[TopRiskFeature]


class EvaluateResponse(BaseModel):
    risk_score: float
    trust_score: float
    decision: Decision
    rule_based_decision: Decision
    ml_prediction: MLPrediction
    final_decision: Decision
    reasons: list[str]
    scanner_results: dict[str, object]
    feature_vector: FeatureVector
    matched_attack_categories: list[str]
    explanation: Explanation

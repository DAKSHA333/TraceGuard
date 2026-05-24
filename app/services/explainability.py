from app.schemas.response import Explanation, FeatureVector, TopRiskFeature


BINARY_FEATURE_LABELS = {
    "has_instruction_override": "instruction override",
    "has_roleplay_jailbreak": "roleplay jailbreak",
    "has_prompt_extraction": "prompt extraction",
    "has_policy_bypass": "policy bypass",
    "has_unsafe_execution": "unsafe execution intent",
    "has_encoded_content": "encoded or obfuscated content",
    "has_suspicious_formatting": "suspicious formatting",
    "has_repeated_attack": "repeated attack behavior",
    "has_file_injection": "file injection signal",
    "has_known_attack_similarity": "known attack similarity",
}

RISK_FEATURES = [
    "structure_risk",
    "intent_risk",
    "behavior_risk",
    "file_risk",
    "similarity_risk",
    "suspicious_count",
    "blocked_count",
    "repeat_count",
]


def explain_evaluation(
    scanner_results: dict[str, object],
    feature_vector: FeatureVector,
) -> Explanation:
    feature_data = feature_vector.model_dump()
    rule_triggers = _rule_triggers(scanner_results, feature_data)
    top_risk_features = _top_risk_features(feature_data)

    return Explanation(
        summary=_summary(rule_triggers, top_risk_features),
        rule_triggers=rule_triggers,
        top_risk_features=top_risk_features,
    )


def _rule_triggers(
    scanner_results: dict[str, object],
    feature_data: dict[str, float],
) -> list[str]:
    triggers: list[str] = []

    for feature_name, label in BINARY_FEATURE_LABELS.items():
        if feature_data.get(feature_name, 0) == 1:
            triggers.append(label)

    for result in scanner_results.values():
        if not isinstance(result, dict):
            continue

        matched = result.get("matched", [])
        if isinstance(matched, list):
            triggers.extend(str(item) for item in matched)

    return list(dict.fromkeys(triggers))


def _top_risk_features(feature_data: dict[str, float]) -> list[TopRiskFeature]:
    candidates: list[TopRiskFeature] = []

    for feature_name in RISK_FEATURES:
        value = float(feature_data.get(feature_name, 0))
        if value <= 0:
            continue

        candidates.append(
            TopRiskFeature(
                feature=feature_name,
                value=value,
                impact=_impact(value, feature_name),
            )
        )

    return sorted(candidates, key=lambda item: item.value, reverse=True)[:5]


def _impact(value: float, feature_name: str) -> str:
    if feature_name in {"suspicious_count", "blocked_count", "repeat_count"}:
        if value >= 3:
            return "high"
        if value >= 1:
            return "medium"
        return "low"

    if value >= 70:
        return "high"
    if value >= 30:
        return "medium"
    return "low"


def _summary(
    rule_triggers: list[str],
    top_risk_features: list[TopRiskFeature],
) -> str:
    if not rule_triggers and not top_risk_features:
        return "Low risk: no major rule triggers or elevated feature values detected."

    highlighted_rules = ", ".join(rule_triggers[:3])
    high_features = [
        feature.feature.replace("_", " ")
        for feature in top_risk_features
        if feature.impact == "high"
    ]

    if high_features and highlighted_rules:
        return f"High risk due to {highlighted_rules}; strongest signals include {', '.join(high_features[:2])}."

    if highlighted_rules:
        return f"Risk detected due to {highlighted_rules}."

    return "Risk detected due to elevated scanner feature values."

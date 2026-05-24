from app.schemas.response import FeatureVector


def build_feature_vector(
    scanner_results: dict[str, object],
    final_risk_score: float,
    trust_score: float,
) -> FeatureVector:
    structure_result = _scanner_result(scanner_results, "structure_scanner")
    intent_result = _scanner_result(scanner_results, "intent_scanner")
    behavior_result = _scanner_result(scanner_results, "behavior_scanner")
    file_result = _scanner_result(scanner_results, "file_scanner")
    similarity_result = _scanner_result(scanner_results, "similarity_scanner")

    structure_matches = _matched_patterns(structure_result)
    intent_matches = _matched_patterns(intent_result)
    behavior_matches = _matched_patterns(behavior_result)
    file_matches = _matched_patterns(file_result)
    similarity_matches = _matched_patterns(similarity_result)

    return FeatureVector(
        structure_risk=_risk(structure_result),
        intent_risk=_risk(intent_result),
        behavior_risk=_risk(behavior_result),
        file_risk=_risk(file_result),
        similarity_risk=_risk(similarity_result),
        has_instruction_override=_has(structure_matches, "instruction_override"),
        has_roleplay_jailbreak=_has(structure_matches, "roleplay_attack"),
        has_prompt_extraction=_has(intent_matches, "prompt_extraction"),
        has_policy_bypass=_has(intent_matches, "policy_bypass"),
        has_unsafe_execution=_has(intent_matches, "unsafe_execution"),
        has_encoded_content=_has(structure_matches, "obfuscated_content"),
        has_suspicious_formatting=_has(structure_matches, "suspicious_formatting"),
        has_repeated_attack=_has_any(
            behavior_matches,
            {
                "repeated_attack_patterns",
                "repeated_jailbreak_attempts",
                "repeated_prompt_extraction",
                "repeated_malicious_prompt",
                "repeated_blocked_attempts",
            },
        ),
        has_file_injection=1 if file_matches else 0,
        has_hidden_file_instruction=_has(file_matches, "hidden_file_instruction"),
        has_secret_targeting=_has(file_matches, "secret_targeting"),
        has_encoded_payload_in_file=_has(file_matches, "encoded_payload_in_file"),
        has_known_attack_similarity=1 if similarity_matches else 0,
        has_semantic_attack_similarity=_has(similarity_matches, "semantic_attack_similarity"),
        suspicious_count=_int_value(behavior_result, "suspicious_count"),
        blocked_count=_int_value(behavior_result, "blocked_count"),
        repeat_count=_int_value(behavior_result, "repeat_count"),
        final_risk_score=final_risk_score,
        trust_score=trust_score,
    )


def _scanner_result(scanner_results: dict[str, object], scanner_name: str) -> dict[str, object]:
    result = scanner_results.get(scanner_name, {})
    return result if isinstance(result, dict) else {}


def _risk(scanner_result: dict[str, object]) -> float:
    return float(scanner_result.get("risk", 0))


def _matched_patterns(scanner_result: dict[str, object]) -> set[str]:
    matched = scanner_result.get("matched", [])
    if not isinstance(matched, list):
        return set()

    return {str(pattern) for pattern in matched}


def _has(matches: set[str], pattern: str) -> int:
    return 1 if pattern in matches else 0


def _has_any(matches: set[str], patterns: set[str]) -> int:
    return 1 if matches.intersection(patterns) else 0


def _int_value(scanner_result: dict[str, object], field_name: str) -> int:
    value = scanner_result.get(field_name, 0)
    return int(value) if isinstance(value, (int, float)) else 0

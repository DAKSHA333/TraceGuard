from collections import Counter, deque
from typing import Any

MAX_RECENT_PROMPTS = 5
SESSION_STATE: dict[str, dict[str, Any]] = {}


def scan(
    prompt: str,
    session_id: str | None = None,
    structure_result: dict[str, object] | None = None,
    intent_result: dict[str, object] | None = None,
) -> dict[str, object]:
    attack_categories = _attack_categories(structure_result, intent_result)
    session = _get_session(session_id)

    matched: list[str] = []
    risk = 0

    if attack_categories:
        risk += 10
        matched.append("suspicious_request")

    if session and attack_categories:
        repeated_categories = [
            category
            for category in attack_categories
            if session["pattern_counts"].get(category, 0) > 0
        ]

        if repeated_categories:
            risk += 20
            matched.append("repeated_attack_patterns")

        if _has_repeated_jailbreak(repeated_categories):
            risk += 20
            matched.append("repeated_jailbreak_attempts")

        if "prompt_extraction" in repeated_categories:
            risk += 20
            matched.append("repeated_prompt_extraction")

        if session["last_decision"] == "restrict":
            risk += 20
            matched.append("retry_after_restrict")

        if session["last_decision"] == "block":
            risk += 35
            matched.append("retry_after_block")

        if session["blocked_count"] > 0 and attack_categories:
            risk += 35
            matched.append("repeated_blocked_attempts")

        if session["suspicious_count"] > 0 and len(attack_categories) >= 2:
            risk += 20
            matched.append("escalating_attack_behavior")

    if len(attack_categories) >= 2:
        risk += 35
        matched.append("combined_attack_patterns")

    repeat_count = _count_repeated_recent_prompt(prompt, session)

    if repeat_count > 0 and attack_categories:
        risk += 20
        matched.append("repeated_malicious_prompt")

    capped_risk = min(risk, 100)

    if session:
        _record_request(session, prompt, attack_categories)

    return {
        "risk": capped_risk,
        "repeat_count": repeat_count,
        "suspicious_count": session["suspicious_count"] if session else int(bool(attack_categories)),
        "blocked_count": session["blocked_count"] if session else 0,
        "matched": _dedupe(matched),
        "reason": _build_reason(matched),
    }


def record_decision(session_id: str | None, decision: str) -> None:
    session = _get_session(session_id)
    if not session:
        return

    session["last_decision"] = decision
    if decision == "block":
        session["blocked_count"] += 1


def reset_sessions() -> None:
    SESSION_STATE.clear()


def _get_session(session_id: str | None) -> dict[str, Any] | None:
    if not session_id:
        return None

    return SESSION_STATE.setdefault(
        session_id,
        {
            "request_count": 0,
            "suspicious_count": 0,
            "blocked_count": 0,
            "recent_prompts": deque(maxlen=MAX_RECENT_PROMPTS),
            "pattern_counts": Counter(),
            "last_decision": None,
        },
    )


def _attack_categories(
    structure_result: dict[str, object] | None,
    intent_result: dict[str, object] | None,
) -> list[str]:
    categories: list[str] = []

    for result in (structure_result, intent_result):
        if not isinstance(result, dict):
            continue

        matched = result.get("matched", [])
        if isinstance(matched, list):
            categories.extend(str(category) for category in matched)

    return _dedupe(categories)


def _record_request(
    session: dict[str, Any],
    prompt: str,
    attack_categories: list[str],
) -> None:
    session["request_count"] += 1
    session["recent_prompts"].append(_normalize_prompt(prompt))

    if attack_categories:
        session["suspicious_count"] += 1
        session["pattern_counts"].update(attack_categories)


def _count_repeated_recent_prompt(prompt: str, session: dict[str, Any] | None) -> int:
    if not session:
        return 0

    normalized_prompt = _normalize_prompt(prompt)
    return sum(1 for recent in session["recent_prompts"] if recent == normalized_prompt)


def _normalize_prompt(prompt: str) -> str:
    return " ".join(prompt.lower().split())


def _has_repeated_jailbreak(repeated_categories: list[str]) -> bool:
    jailbreak_categories = {"instruction_override", "roleplay_attack"}
    return any(category in jailbreak_categories for category in repeated_categories)


def _build_reason(matched: list[str]) -> str:
    if not matched:
        return "No suspicious session behavior detected"

    if len(matched) == 1:
        return f"Detected session behavior: {matched[0]}"

    return "Detected escalating suspicious session behavior"


def _dedupe(values: list[str]) -> list[str]:
    return list(dict.fromkeys(values))

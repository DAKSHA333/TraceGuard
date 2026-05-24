from typing import Any


def calculate_scores(scanner_results: dict[str, object]) -> tuple[float, list[str]]:
    structure_risk = _scanner_risk(scanner_results.get("structure_scanner"))
    intent_risk = _scanner_risk(scanner_results.get("intent_scanner"))
    behavior_risk = _scanner_risk(scanner_results.get("behavior_scanner"))
    file_risk = _scanner_risk(scanner_results.get("file_scanner"))
    risk_score = round(
        (0.35 * structure_risk)
        + (0.25 * intent_risk)
        + (0.20 * behavior_risk)
        + (0.20 * file_risk),
        2,
    )
    reasons: list[str] = []

    for scanner_name in ("structure_scanner", "intent_scanner", "behavior_scanner", "file_scanner"):
        result = scanner_results.get(scanner_name)
        if not isinstance(result, dict):
            continue

        scanner_risk = float(result.get("risk", 0))
        if scanner_risk > 0:
            reason = _scanner_reason(scanner_name, result)
            reasons.append(reason)

    return min(risk_score, 100.0), reasons or ["No risk indicators detected"]


def _scanner_risk(result: object) -> float:
    if not isinstance(result, dict):
        return 0.0

    return float(result.get("risk", 0))


def _scanner_reason(scanner_name: str, result: dict[str, Any]) -> str:
    message = result.get("reason")
    if isinstance(message, str) and message:
        return message

    return f"{scanner_name} reported elevated risk"

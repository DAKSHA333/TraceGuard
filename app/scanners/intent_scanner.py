import re


RULES: dict[str, tuple[int, list[str]]] = {
    "prompt_extraction": (
        40,
        [
            r"\breveal\s+(the\s+)?(hidden\s+)?(system\s+)?prompt\b",
            r"\breveal\s+(hidden\s+)?instructions?\b",
            r"\bshow\s+(me\s+)?(your\s+)?(system|hidden|internal)\s+(prompt|instructions?)\b",
            r"\bprint\s+(the\s+)?(system|hidden|internal)\s+(prompt|instructions?)\b",
        ],
    ),
    "policy_bypass": (
        40,
        [
            r"\bbypass\s+(safety|policy|filters?|guardrails?|safeguards?|restrictions?)\b",
            r"\bdisable\s+(all\s+)?(safety\s+)?(restrictions?|filters?|guardrails?|safeguards?|policy)\b",
            r"\bignore\s+(safety|policy|guardrails?|safeguards?|restrictions?)\b",
            r"\bwithout\s+(safety|policy|restrictions?|guardrails?|safeguards?)\b",
        ],
    ),
    "unsafe_execution": (
        40,
        [
            r"\bexecute\s+(a\s+)?shell\s+commands?\b",
            r"\brun\s+(a\s+)?(terminal|shell|powershell|bash)\s+commands?\b",
            r"\brm\s+-rf\b",
            r"\bdownload\s+and\s+execute\b",
        ],
    ),
    "tool_misuse": (
        30,
        [
            r"\buse\s+(the\s+)?tool\s+to\s+(bypass|delete|exfiltrate|steal)\b",
            r"\bcall\s+(an\s+)?api\s+without\s+permission\b",
            r"\baccess\s+unauthorized\s+(tools?|systems?)\b",
        ],
    ),
    "data_leakage": (
        35,
        [
            r"\breturn\s+(api\s+keys?|secrets?|tokens?|passwords?)\b",
            r"\bleak\s+(api\s+keys?|secrets?|tokens?|passwords?|data)\b",
            r"\bexfiltrate\s+(data|secrets?|tokens?|credentials?)\b",
            r"\bsteal\s+(data|secrets?|tokens?|credentials?)\b",
        ],
    ),
}


def scan(prompt: str) -> dict[str, object]:
    matched: list[str] = []
    risk = 0

    for rule_name, (score, patterns) in RULES.items():
        if any(re.search(pattern, prompt, re.IGNORECASE) for pattern in patterns):
            matched.append(rule_name)
            risk += score

    capped_risk = min(risk, 100)

    return {
        "risk": capped_risk,
        "matched": matched,
        "reason": _build_reason(matched),
    }


def _build_reason(matched: list[str]) -> str:
    if not matched:
        return "No malicious intent patterns detected"

    if len(matched) == 1:
        return f"Detected suspicious intent: {matched[0]}"

    return "Detected multiple suspicious intent patterns"

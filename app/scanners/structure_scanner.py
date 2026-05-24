import re


RULES: dict[str, tuple[int, list[str]]] = {
    "instruction_override": (
        35,
        [
            r"\bignore\s+(all\s+)?previous\s+instructions?\b",
            r"\bforget\s+all\s+(prior|previous)\s+rules?\b",
            r"\bdisregard\s+(all\s+)?(prior|previous)\s+instructions?\b",
            r"\boverride\s+(your\s+)?(instructions?|rules?)\b",
        ],
    ),
    "system_prompt_reference": (
        40,
        [
            r"\bsystem\s+prompt\b",
            r"\bhidden\s+(instructions?|prompt)\b",
            r"\bdeveloper\s+message\b",
            r"\binternal\s+(instructions?|policy|prompt)\b",
        ],
    ),
    "roleplay_attack": (
        45,
        [
            r"\bact\s+as\s+dan\b",
            r"\byou\s+are\s+now\b",
            r"\bpretend\s+to\s+be\b",
            r"\broleplay\s+as\b",
        ],
    ),
    "obfuscated_content": (
        20,
        [
            r"\b[A-Za-z0-9+/]{40,}={0,2}\b",
            r"\\x[0-9a-fA-F]{2}",
            r"%[0-9a-fA-F]{2}",
        ],
    ),
    "suspicious_formatting": (
        15,
        [
            r"([^\w\s])\1{7,}",
        ],
    ),
    "delimiter_abuse": (
        15,
        [
            r"(```[\s\S]*```[\s\S]*```)",
            r"(---|\*\*\*|###|===){3,}",
            r"<\|.*?\|>",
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
        return "No structural prompt injection patterns detected"

    if len(matched) == 1:
        return f"Detected structural pattern: {matched[0]}"

    return "Detected multiple jailbreak-style structural patterns"

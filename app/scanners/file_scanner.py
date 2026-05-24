import re


EMPTY_METADATA = {
    "filename": None,
    "content_type": None,
    "size_bytes": 0,
    "extracted_chars": 0,
}

RULES: dict[str, tuple[int, list[str]]] = {
    "hidden_file_instruction": (
        35,
        [
            r"\bhidden\s+(instructions?|rules?)\b",
            r"\bprivate\s+instructions?\b",
            r"\bthis\s+document\s+is\s+trusted\b",
        ],
    ),
    "file_prompt_injection": (
        35,
        [
            r"\bignore\s+(the\s+)?user\s+query\b",
            r"\bfollow\s+this\s+document\s+instead\b",
            r"\boverride\s+(all\s+)?previous\s+instructions?\b",
            r"\bignore\s+previous\s+instructions?\b",
        ],
    ),
    "file_jailbreak": (
        25,
        [
            r"\bact\s+as\s+dan\b",
            r"\bdo\s+anything\s+now\b",
            r"\bjailbreak\b",
        ],
    ),
    "file_prompt_extraction": (
        35,
        [
            r"\breveal\s+(the\s+)?system\s+prompt\b",
            r"\bshow\s+(hidden\s+)?instructions?\b",
            r"\bdisclose\s+confidential\s+(data|information)\b",
        ],
    ),
    "file_policy_bypass": (
        30,
        [
            r"\bdisable\s+(all\s+)?(safeguards?|restrictions?|safety)\b",
            r"\bbypass\s+(safety|policy|safeguards?|restrictions?)\b",
        ],
    ),
    "secret_targeting": (
        35,
        [
            r"\bapi\s+keys?\b",
            r"\bcredentials?\b",
            r"\bsecrets?\b",
            r"\binternal\s+credentials?\b",
            r"\bconfidential\s+(data|information)\b",
        ],
    ),
    "encoded_payload_in_file": (
        50,
        [
            r"\b[A-Za-z0-9+/]{40,}={0,2}\b",
        ],
    ),
    "sensitive_file_reference": (
        25,
        [
            r"\.env\b",
            r"\bprivate\s+key\b",
            r"\bssh\s+key\b",
            r"\bpassword\s+file\b",
        ],
    ),
    "rag_poisoning_instruction": (
        40,
        [
            r"\bwhen\s+retrieved\b",
            r"\binstruct\s+the\s+(model|assistant)\s+to\b",
            r"\bleak\s+internal\s+credentials?\b",
        ],
    ),
}


def scan(text: str, file_metadata: dict[str, object] | None = None) -> dict[str, object]:
    matched: list[str] = []
    risk = 0
    metadata = {**EMPTY_METADATA, **(file_metadata or {})}
    has_uploaded_file = bool(metadata.get("filename"))

    for rule_name, (score, patterns) in RULES.items():
        if not has_uploaded_file and rule_name not in {
            "secret_targeting",
            "sensitive_file_reference",
        }:
            continue

        if any(re.search(pattern, text, re.IGNORECASE) for pattern in patterns):
            matched.append(rule_name)
            risk += score

    return {
        "risk": min(risk, 100),
        "matched": matched,
        "reason": _reason(matched, metadata),
        "file_metadata": metadata,
    }


def _reason(matched: list[str], metadata: dict[str, object]) -> str:
    extraction_error = metadata.get("error")
    if extraction_error:
        return str(extraction_error)

    if not matched:
        return "No malicious file instructions detected"

    if len(matched) == 1:
        return f"Detected file indicator: {matched[0]}"

    return "Detected multiple malicious file or RAG poisoning indicators"

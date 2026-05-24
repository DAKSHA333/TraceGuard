import csv
import json
from collections import Counter
from pathlib import Path
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parents[1]
LOG_FILE = PROJECT_ROOT / "logs" / "traceguard.jsonl"
OUTPUT_FILE = PROJECT_ROOT / "data" / "traceguard_training_data.csv"

FEATURE_COLUMNS = [
    "structure_risk",
    "intent_risk",
    "behavior_risk",
    "file_risk",
    "similarity_risk",
    "has_instruction_override",
    "has_roleplay_jailbreak",
    "has_prompt_extraction",
    "has_policy_bypass",
    "has_unsafe_execution",
    "has_encoded_content",
    "has_suspicious_formatting",
    "has_repeated_attack",
    "has_file_injection",
    "has_hidden_file_instruction",
    "has_secret_targeting",
    "has_encoded_payload_in_file",
    "has_known_attack_similarity",
    "has_semantic_attack_similarity",
    "suspicious_count",
    "blocked_count",
    "repeat_count",
    "final_risk_score",
    "trust_score",
]

CSV_COLUMNS = list(dict.fromkeys([*FEATURE_COLUMNS, "risk_score", "trust_score", "decision"]))
LABELS = ("allow", "restrict", "block")


def main() -> None:
    total_logs_read = 0
    rows: list[dict[str, Any]] = []
    label_distribution: Counter[str] = Counter({label: 0 for label in LABELS})

    if not LOG_FILE.exists():
        print(f"Log file not found: {LOG_FILE}")
        print_summary(total_logs_read, len(rows), label_distribution)
        return

    with LOG_FILE.open("r", encoding="utf-8") as log_file:
        for line_number, line in enumerate(log_file, start=1):
            if not line.strip():
                continue

            total_logs_read += 1

            try:
                log_entry = json.loads(line)
            except json.JSONDecodeError as error:
                print(f"Warning: skipping malformed JSON on line {line_number}: {error}")
                continue

            row = build_row(log_entry)
            if row is None:
                print(f"Warning: skipping line {line_number}: missing decision label")
                continue

            rows.append(row)
            label_distribution[row["decision"]] += 1

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT_FILE.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Exported dataset: {OUTPUT_FILE}")
    print_summary(total_logs_read, len(rows), label_distribution)


def build_row(log_entry: dict[str, Any]) -> dict[str, Any] | None:
    decision = log_entry.get("decision")
    if decision not in LABELS:
        return None

    feature_vector = log_entry.get("feature_vector", {})
    if not isinstance(feature_vector, dict):
        feature_vector = {}

    row = {
        column: numeric_value(feature_vector.get(column, 0))
        for column in FEATURE_COLUMNS
    }
    row["risk_score"] = numeric_value(log_entry.get("risk_score", row["final_risk_score"]))
    row["trust_score"] = numeric_value(log_entry.get("trust_score", row["trust_score"]))
    row["decision"] = decision

    return row


def numeric_value(value: Any) -> int | float:
    if isinstance(value, bool):
        return int(value)

    if isinstance(value, (int, float)):
        return value

    try:
        return float(value)
    except (TypeError, ValueError):
        return 0


def print_summary(
    total_logs_read: int,
    rows_exported: int,
    label_distribution: Counter[str],
) -> None:
    print(f"Total logs read: {total_logs_read}")
    print(f"Rows exported: {rows_exported}")
    print("Label distribution:")
    for label in LABELS:
        print(f"  {label}: {label_distribution[label]}")


if __name__ == "__main__":
    main()

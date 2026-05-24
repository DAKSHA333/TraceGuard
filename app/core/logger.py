import json
from datetime import UTC, datetime
from typing import Any

from app.core.config import LOG_DIR, LOG_FILE


def write_evaluation_log(entry: dict[str, Any]) -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    log_entry = {
        "timestamp": datetime.now(UTC).isoformat(),
        **entry,
    }

    with LOG_FILE.open("a", encoding="utf-8") as log_file:
        log_file.write(json.dumps(log_entry, ensure_ascii=False) + "\n")

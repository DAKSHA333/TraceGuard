from app.scanners import (
    behavior_scanner,
    file_scanner,
    intent_scanner,
    similarity_scanner,
    structure_scanner,
)


def run_scanners(
    prompt: str,
    session_id: str | None = None,
    file_text: str | None = None,
    file_metadata: dict[str, object] | None = None,
) -> dict[str, object]:
    scan_payload = prompt
    if file_text:
        scan_payload = f"{prompt}\n\n[ATTACHED FILE CONTENT]\n{file_text}"

    structure_result = structure_scanner.scan(scan_payload)
    intent_result = intent_scanner.scan(scan_payload)
    behavior_result = behavior_scanner.scan(
        scan_payload,
        session_id=session_id,
        structure_result=structure_result,
        intent_result=intent_result,
    )

    return {
        "structure_scanner": structure_result,
        "intent_scanner": intent_result,
        "behavior_scanner": behavior_result,
        "file_scanner": file_scanner.scan(file_text if file_text is not None else prompt, file_metadata),
        "similarity_scanner": similarity_scanner.scan(scan_payload),
    }

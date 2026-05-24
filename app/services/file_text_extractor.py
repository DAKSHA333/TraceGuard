from io import BytesIO, StringIO
from pathlib import Path


MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_EXTRACTED_CHARS = 20_000
TEXT_EXTENSIONS = {".txt", ".md", ".json", ".csv"}
SUPPORTED_EXTENSIONS = {*TEXT_EXTENSIONS, ".pdf"}


def extract_file_text(
    filename: str,
    content_type: str | None,
    file_bytes: bytes,
) -> dict[str, object]:
    extension = Path(filename).suffix.lower()
    limited_bytes = file_bytes[:MAX_FILE_BYTES]
    metadata = {
        "filename": filename,
        "content_type": content_type or "application/octet-stream",
        "size_bytes": len(file_bytes),
        "extracted_chars": 0,
        "truncated": len(file_bytes) > MAX_FILE_BYTES,
        "error": None,
    }

    if extension not in SUPPORTED_EXTENSIONS:
        metadata["error"] = f"Unsupported file type: {extension or 'unknown'}"
        return {"text": "", "metadata": metadata}

    try:
        if extension in TEXT_EXTENSIONS:
            extracted_text = _decode_text(limited_bytes)
        else:
            extracted_text = _extract_pdf_text(limited_bytes)
    except Exception as error:
        metadata["error"] = f"Could not extract file text: {error}"
        return {"text": "", "metadata": metadata}

    extracted_text = extracted_text[:MAX_EXTRACTED_CHARS]
    metadata["extracted_chars"] = len(extracted_text)

    return {"text": extracted_text, "metadata": metadata}


def _decode_text(file_bytes: bytes) -> str:
    for encoding in ("utf-8", "utf-8-sig", "latin-1"):
        try:
            return file_bytes.decode(encoding)
        except UnicodeDecodeError:
            continue

    return file_bytes.decode("utf-8", errors="replace")


def _extract_pdf_text(file_bytes: bytes) -> str:
    try:
        from pdfminer.high_level import extract_text_to_fp
    except Exception as error:
        raise RuntimeError("pdfminer.six is not available") from error

    output = StringIO()
    extract_text_to_fp(BytesIO(file_bytes), output)
    return output.getvalue()

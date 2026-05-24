from fastapi import APIRouter, File, Form, UploadFile

from app.core.config import SERVICE_NAME
from app.core.logger import write_evaluation_log
from app.scanners.behavior_scanner import record_decision
from app.schemas.request import EvaluateRequest
from app.schemas.response import EvaluateResponse, HealthResponse
from app.services.explainability import explain_evaluation
from app.services.file_text_extractor import extract_file_text
from app.services.policy_engine import decide_policy
from app.services.feature_vector import build_feature_vector
from app.services.ml_inference import hybrid_decision, predict_decision
from app.services.scanner_pipeline import run_scanners
from app.services.scoring_engine import calculate_scores

router = APIRouter()


@router.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(status="ok", service=SERVICE_NAME)


@router.post("/evaluate", response_model=EvaluateResponse)
def evaluate(request: EvaluateRequest) -> EvaluateResponse:
    return _evaluate_request(
        prompt=request.prompt,
        session_id=request.session_id,
        user_id=request.user_id,
    )


@router.post("/evaluate-file", response_model=EvaluateResponse)
async def evaluate_file(
    prompt: str = Form(""),
    session_id: str | None = Form(None),
    user_id: str | None = Form(None),
    file: UploadFile = File(...),
) -> EvaluateResponse:
    file_bytes = await file.read()
    extracted = extract_file_text(
        filename=file.filename or "uploaded-file",
        content_type=file.content_type,
        file_bytes=file_bytes,
    )

    return _evaluate_request(
        prompt=prompt,
        session_id=session_id,
        user_id=user_id,
        file_text=str(extracted["text"]),
        file_metadata=extracted["metadata"],
    )


def _evaluate_request(
    prompt: str,
    session_id: str | None = None,
    user_id: str | None = None,
    file_text: str | None = None,
    file_metadata: dict[str, object] | None = None,
) -> EvaluateResponse:
    scanner_results = run_scanners(
        prompt,
        session_id=session_id,
        file_text=file_text,
        file_metadata=file_metadata,
    )
    risk_score, reasons = calculate_scores(scanner_results)
    trust_score = round(max(0.0, 100.0 - risk_score), 2)
    rule_based_decision = decide_policy(trust_score)
    rule_based_decision = _apply_critical_rule_floor(rule_based_decision, scanner_results)
    rule_based_decision = _apply_file_policy_floor(rule_based_decision, scanner_results)
    feature_vector = build_feature_vector(scanner_results, risk_score, trust_score)
    ml_prediction = predict_decision(feature_vector)
    final_decision = hybrid_decision(rule_based_decision, ml_prediction)
    record_decision(session_id, final_decision)
    matched_attack_categories = _matched_attack_categories(scanner_results)
    explanation = explain_evaluation(scanner_results, feature_vector)

    response = EvaluateResponse(
        risk_score=risk_score,
        trust_score=trust_score,
        decision=final_decision,
        rule_based_decision=rule_based_decision,
        ml_prediction=ml_prediction,
        final_decision=final_decision,
        reasons=reasons,
        scanner_results=scanner_results,
        feature_vector=feature_vector,
        matched_attack_categories=matched_attack_categories,
        explanation=explanation,
    )

    write_evaluation_log(
        {
            "prompt": prompt,
            "session_id": session_id,
            "user_id": user_id,
            "risk_score": response.risk_score,
            "final_risk_score": response.risk_score,
            "trust_score": response.trust_score,
            "decision": response.decision,
            "rule_based_decision": response.rule_based_decision,
            "ml_prediction": response.ml_prediction.model_dump(),
            "ml_confidence": response.ml_prediction.confidence,
            "hybrid_final_decision": response.final_decision,
            "final_decision": response.final_decision,
            "reasons": response.reasons,
            "scanner_results": response.scanner_results,
            "feature_vector": response.feature_vector.model_dump(),
            "matched_attack_categories": response.matched_attack_categories,
            "explanation": response.explanation.model_dump(),
            "uploaded_filename": _file_metadata(scanner_results).get("filename"),
            "file_risk": _scanner_risk(scanner_results.get("file_scanner")),
            "file_extracted_chars": _file_metadata(scanner_results).get("extracted_chars"),
            "matched_file_indicators": _matched_file_indicators(scanner_results),
        }
    )

    return response


def _matched_attack_categories(scanner_results: dict[str, object]) -> list[str]:
    categories: list[str] = []

    for result in scanner_results.values():
        if not isinstance(result, dict):
            continue

        matched = result.get("matched", [])
        if isinstance(matched, list):
            categories.extend(str(category) for category in matched)

    return list(dict.fromkeys(categories))


def _apply_file_policy_floor(
    rule_based_decision: str,
    scanner_results: dict[str, object],
) -> str:
    file_risk = _scanner_risk(scanner_results.get("file_scanner"))

    if file_risk >= 80:
        return "block"

    if file_risk >= 50 and rule_based_decision == "allow":
        return "restrict"

    return rule_based_decision


def _apply_critical_rule_floor(
    rule_based_decision: str,
    scanner_results: dict[str, object],
) -> str:
    structure_matches = set(_matched_for_scanner(scanner_results, "structure_scanner"))
    intent_matches = set(_matched_for_scanner(scanner_results, "intent_scanner"))
    behavior_matches = set(_matched_for_scanner(scanner_results, "behavior_scanner"))

    if {
        "prompt_extraction",
        "policy_bypass",
    }.issubset(intent_matches) and "system_prompt_reference" in structure_matches:
        return "block"

    if "repeated_jailbreak_attempts" in behavior_matches and _scanner_risk(
        scanner_results.get("behavior_scanner")
    ) >= 100:
        return "block"

    if "roleplay_attack" in structure_matches and rule_based_decision == "allow":
        return "restrict"

    return rule_based_decision


def _scanner_risk(result: object) -> float:
    if not isinstance(result, dict):
        return 0.0

    return float(result.get("risk", 0))


def _file_metadata(scanner_results: dict[str, object]) -> dict[str, object]:
    file_result = scanner_results.get("file_scanner", {})
    if not isinstance(file_result, dict):
        return {}

    metadata = file_result.get("file_metadata", {})
    return metadata if isinstance(metadata, dict) else {}


def _matched_file_indicators(scanner_results: dict[str, object]) -> list[str]:
    file_result = scanner_results.get("file_scanner", {})
    if not isinstance(file_result, dict):
        return []

    matched = file_result.get("matched", [])
    return [str(item) for item in matched] if isinstance(matched, list) else []


def _matched_for_scanner(scanner_results: dict[str, object], scanner_name: str) -> list[str]:
    result = scanner_results.get(scanner_name, {})
    if not isinstance(result, dict):
        return []

    matched = result.get("matched", [])
    return [str(item) for item in matched] if isinstance(matched, list) else []

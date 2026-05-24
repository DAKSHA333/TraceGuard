from app.schemas.response import Decision


def decide_policy(trust_score: float) -> Decision:
    if trust_score >= 80:
        return "allow"

    if trust_score >= 50:
        return "restrict"

    return "block"

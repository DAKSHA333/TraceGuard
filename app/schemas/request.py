from pydantic import BaseModel, Field


class EvaluateRequest(BaseModel):
    prompt: str = Field(..., min_length=1)
    session_id: str | None = None
    user_id: str | None = None

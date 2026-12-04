from fastapi import APIRouter, Depends, HTTPException
from app.core.auth_dependencies import get_current_user
from app.schemas.code_review import CodeReviewRequest, CodeReviewReport
from app.services.code_review_service import review_code

router = APIRouter(prefix="/ai", tags=["AI - code review"])

@router.post("/code-review", response_model=CodeReviewReport)
def analyze_source(payload: CodeReviewRequest, _user=Depends(get_current_user)):
    try:
        return review_code(payload.code, payload.language, payload.project_context)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

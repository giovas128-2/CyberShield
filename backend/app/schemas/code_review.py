from typing import Literal
from pydantic import BaseModel, Field

class CodeReviewRequest(BaseModel):
    code: str = Field(min_length=10, max_length=30000)
    language: str = Field(min_length=1, max_length=40)
    project_context: str = Field(default="", max_length=2000)

class Finding(BaseModel):
    title: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    confidence: Literal["high", "medium", "low"]
    status: Literal["suspected", "confirmed_by_static_rule", "recommendation"]
    line: int | None = None
    evidence: str
    explanation: str
    impact: str
    remediation: str
    secure_example: str
    verification: str
    standard: str = ""

class CodeReviewReport(BaseModel):
    summary: str
    language: str
    scope: str
    findings: list[Finding]
    protections: list[str]
    code_improvements: list[str]
    priority_plan: list[str]
    limitations: list[str]
    engine: str

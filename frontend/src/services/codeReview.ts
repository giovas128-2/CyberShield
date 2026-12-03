import { api } from "../api/client";
import type { CodeReviewReport, CodeReviewRequest } from "../types/codeReview";

export function analyzeCode(payload: CodeReviewRequest, signal?: AbortSignal) {
  return api<CodeReviewReport>("/ai/code-review", "POST", payload, signal);
}

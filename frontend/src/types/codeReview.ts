export type ReviewSeverity = "critical" | "high" | "medium" | "low" | "info";
export type ReviewConfidence = "high" | "medium" | "low";
export type ReviewFindingStatus = "suspected" | "confirmed_by_static_rule" | "recommendation";

export interface CodeReviewRequest {
  code: string;
  language: string;
  project_context: string;
}

export interface CodeReviewFinding {
  title: string;
  severity: ReviewSeverity;
  confidence: ReviewConfidence;
  status: ReviewFindingStatus;
  line: number | null;
  evidence: string;
  explanation: string;
  impact: string;
  remediation: string;
  secure_example: string;
  verification: string;
  standard: string;
}

export interface CodeReviewReport {
  summary: string;
  language: string;
  scope: string;
  findings: CodeReviewFinding[];
  protections: string[];
  code_improvements: string[];
  priority_plan: string[];
  limitations: string[];
  engine: string;
}

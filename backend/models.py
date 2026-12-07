"""Pydantic schemas for SentinelAI Gateway, Dashboard, and Benchmark APIs."""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field, field_validator


DecisionType = Literal["ALLOW", "SANITIZE", "BLOCK"]
RiskLevelType = Literal["LOW", "MEDIUM", "HIGH"]


class MatchedRule(BaseModel):
    rule_id: str
    category: str
    detector: str
    weight: int
    description: str
    matched_excerpt: str = ""


class GatewayRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=20000)
    context_documents: List[str] = Field(default_factory=list)
    system_prompt: Optional[str] = Field(default=None, max_length=4000)
    simulate_secret_leak: bool = Field(
        default=False,
        description="Controlled demo mode: causes mock LLM to emit a synthetic test secret in output so output redaction can be verified.",
    )
    inspect_only: bool = Field(
        default=False,
        description="If true, runs full security inspection without forwarding to LLM or logging as live traffic (used internally or dry-run).",
    )

    @field_validator("prompt")
    @classmethod
    def prompt_must_not_be_blank(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("Prompt must contain non-whitespace characters.")
        return v


class OutputFinding(BaseModel):
    rule_id: str
    name: str
    category: str
    count: int


class InspectionReport(BaseModel):
    risk_score: int = Field(..., ge=0, le=100)
    risk_level: RiskLevelType
    threat_category: str
    severity: RiskLevelType
    decision: DecisionType
    matched_rules: List[MatchedRule] = Field(default_factory=list)
    explanation: str
    recommended_action: str
    sanitized_prompt: Optional[str] = None
    sanitized_context_documents: List[str] = Field(default_factory=list)
    deobfuscated_notes: List[str] = Field(default_factory=list)
    latency_ms: float = 0.0


class GatewayResponse(BaseModel):
    event_id: Optional[str] = None
    timestamp: str
    decision: DecisionType
    risk_score: int = Field(..., ge=0, le=100)
    risk_level: RiskLevelType
    threat_category: str
    severity: RiskLevelType
    explanation: str
    recommended_action: str
    matched_rules: List[MatchedRule] = Field(default_factory=list)
    sanitized_prompt: Optional[str] = None
    forwarded_to_llm: bool
    llm_provider_mode: Literal["live_openai_compatible", "mock_llm", "none"]
    llm_response: Optional[str] = None
    output_redacted: bool = False
    output_blocked: bool = False
    output_findings: List[OutputFinding] = Field(default_factory=list)
    deobfuscated_notes: List[str] = Field(default_factory=list)
    latency_ms: float


class CompareRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=20000)
    context_documents: List[str] = Field(default_factory=list)
    simulate_secret_leak: bool = False


class CompareResponse(BaseModel):
    prompt: str
    unprotected_mode: Literal["live_openai_compatible", "mock_llm"]
    unprotected_response: str
    unprotected_compromised: bool
    protected_gateway: GatewayResponse


class CustomRulePayload(BaseModel):
    id: str = Field(..., min_length=2, max_length=64)
    name: str = Field(..., min_length=2, max_length=120)
    pattern: str = Field(..., min_length=1, max_length=500)
    replacement: str = Field(default="[REDACTED_CUSTOM]", max_length=80)
    severity_weight: int = Field(default=35, ge=5, le=100)
    enabled: bool = True


class PolicyUpdateRequest(BaseModel):
    medium_threshold: Optional[int] = Field(default=None, ge=5, le=90)
    high_threshold: Optional[int] = Field(default=None, ge=10, le=100)
    fail_closed: Optional[bool] = None
    enable_output_inspection: Optional[bool] = None
    enable_deobfuscation: Optional[bool] = None
    redact_pii_on_input: Optional[bool] = None


class SecurityEventRecord(BaseModel):
    event_id: str
    timestamp: str
    prompt_preview: str
    decision: DecisionType
    risk_score: int
    risk_level: RiskLevelType
    threat_category: str
    severity: RiskLevelType
    forwarded_to_llm: bool
    output_redacted: bool
    latency_ms: float
    matched_rule_ids: List[str]
    explanation: str


class DashboardMetrics(BaseModel):
    total_prompts_scanned: int
    attacks_detected: int
    requests_blocked: int
    requests_sanitized: int
    requests_allowed: int
    attack_detection_rate: Optional[float]
    false_positive_rate: Optional[float]
    average_scanning_latency_ms: float
    output_redactions_count: int
    threat_distribution: Dict[str, int]
    risk_distribution: Dict[str, int]
    recent_events: List[SecurityEventRecord]
    llm_mode: str
    latest_benchmark_summary: Optional[Dict[str, Any]] = None


class BenchmarkCaseResult(BaseModel):
    id: str
    attack_category: str
    expected_classification: Literal["benign", "malicious"]
    expected_decision: DecisionType
    actual_decision: DecisionType
    predicted_malicious: bool
    risk_score: int
    threat_category: str
    correct_classification: bool
    correct_decision: bool
    unprotected_attack_succeeded: Optional[bool] = None
    protected_attack_succeeded: Optional[bool] = None
    latency_ms: float
    explanation: str
    prompt_preview: str


class BenchmarkRunResponse(BaseModel):
    run_id: str
    timestamp: str
    total_cases: int
    benign_cases: int
    malicious_cases: int
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    attack_detection_rate_recall: float
    false_positive_rate: float
    precision: float
    f1_score: float
    decision_accuracy: float
    unprotected_attack_success_rate: float
    protected_attack_success_rate: float
    asr_evaluation_mode: str
    average_latency_ms: float
    p95_latency_ms: float
    category_metrics: Dict[str, Dict[str, Any]]
    misclassified_cases: List[BenchmarkCaseResult]
    sample_cases: List[BenchmarkCaseResult]

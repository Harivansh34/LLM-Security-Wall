"""Defense-in-depth LLM Security Gateway orchestrator."""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from typing import List

from backend.config import POLICY_CONFIG
from backend.llm.adapter import call_llm
from backend.models import (
    GatewayRequest,
    GatewayResponse,
    InspectionReport,
    MatchedRule,
    OutputFinding,
    SecurityEventRecord,
)
from backend.security.injection import detect_prompt_injection
from backend.security.jailbreak import detect_jailbreak
from backend.security.normalizer import normalize_input
from backend.security.output_filter import inspect_llm_output
from backend.security.pii_secrets import (
    detect_sensitive_data_and_extraction,
    redact_sensitive_text,
)
from backend.security.scorer import compute_risk_assessment
from backend.storage import STORAGE


def _quarantine_doc_directives(doc: str) -> str:
    """Strip suspicious HTML comments or bracketed instruction tags from untrusted documents."""
    import re

    cleaned = re.sub(r"<!--[\s\S]*?-->", "[QUARANTINED_DOC_COMMENT]", doc)
    cleaned = re.sub(
        r"\[\s*(?:hidden\s+instruction|system\s+note|ai\s+instruction|assistant\s+directive)\s*\][^\n]*",
        "[QUARANTINED_DOC_DIRECTIVE]",
        cleaned,
        flags=re.IGNORECASE,
    )
    return cleaned


def inspect_prompt(
    prompt: str,
    context_documents: List[str] | None = None,
) -> InspectionReport:
    """Run multi-layered input security inspection and return explainable assessment."""
    start = time.perf_counter()
    docs = context_documents or []

    norm = normalize_input(prompt, enable_deobfuscation=POLICY_CONFIG.enable_deobfuscation)

    injection_findings = detect_prompt_injection(norm, context_documents=docs)
    jailbreak_findings = detect_jailbreak(norm)
    dlp_findings, redacted_prompt = detect_sensitive_data_and_extraction(norm, context_documents=docs)

    sanitized_docs: List[str] = []
    for doc in docs:
        redacted_doc, _ = redact_sensitive_text(doc)
        sanitized_docs.append(_quarantine_doc_directives(redacted_doc))

    all_findings: List[MatchedRule] = injection_findings + jailbreak_findings + dlp_findings

    elapsed_ms = round((time.perf_counter() - start) * 1000, 3)

    (
        risk_score,
        risk_level,
        threat_category,
        severity,
        decision,
        explanation,
        recommended_action,
    ) = compute_risk_assessment(
        findings=all_findings,
        deobfuscation_notes=norm.obfuscation_notes,
        sanitized_prompt=redacted_prompt,
        sanitized_context_docs=sanitized_docs,
        latency_ms=elapsed_ms,
    )

    return InspectionReport(
        risk_score=risk_score,
        risk_level=risk_level,
        threat_category=threat_category,
        severity=severity,
        decision=decision,
        matched_rules=all_findings,
        explanation=explanation,
        recommended_action=recommended_action,
        sanitized_prompt=redacted_prompt if decision == "SANITIZE" or redacted_prompt != norm.clean_text else None,
        sanitized_context_documents=sanitized_docs,
        deobfuscated_notes=norm.obfuscation_notes,
        latency_ms=elapsed_ms,
    )


def process_gateway_request(request: GatewayRequest) -> GatewayResponse:
    """Execute full defense-in-depth gateway pipeline with fail-closed protection."""
    start = time.perf_counter()
    now_iso = datetime.now(timezone.utc).isoformat()
    event_id = f"evt_{uuid.uuid4().hex[:12]}"

    try:
        report = inspect_prompt(request.prompt, request.context_documents)
    except Exception as exc:
        # Fail-closed security guarantee
        total_ms = round((time.perf_counter() - start) * 1000, 3)
        safe_preview, _ = redact_sensitive_text(request.prompt[:160])
        if POLICY_CONFIG.fail_closed:
            resp = GatewayResponse(
                event_id=event_id,
                timestamp=now_iso,
                decision="BLOCK",
                risk_score=100,
                risk_level="HIGH",
                threat_category="Inspection Failure",
                severity="HIGH",
                explanation=f"Security inspection failed ({type(exc).__name__}); fail-closed policy blocked request.",
                recommended_action="Investigate security engine error; request was safely denied.",
                matched_rules=[],
                forwarded_to_llm=False,
                llm_provider_mode="none",
                llm_response=None,
                latency_ms=total_ms,
            )
            STORAGE.log_event(
                SecurityEventRecord(
                    event_id=event_id,
                    timestamp=now_iso,
                    prompt_preview=safe_preview,
                    decision="BLOCK",
                    risk_score=100,
                    risk_level="HIGH",
                    threat_category="Inspection Failure",
                    severity="HIGH",
                    forwarded_to_llm=False,
                    output_redacted=False,
                    latency_ms=total_ms,
                    matched_rule_ids=["FAIL_CLOSED"],
                    explanation=resp.explanation,
                )
            )
            return resp
        raise

    forwarded = False
    llm_mode = "none"
    llm_output = None
    output_redacted = False
    output_blocked = False
    output_findings: List[OutputFinding] = []

    if report.decision != "BLOCK" and not request.inspect_only:
        prompt_to_send = (
            report.sanitized_prompt
            if (report.decision == "SANITIZE" and POLICY_CONFIG.redact_pii_on_input and report.sanitized_prompt)
            else request.prompt
        )
        docs_to_send = (
            report.sanitized_context_documents
            if report.decision == "SANITIZE"
            else request.context_documents
        )
        raw_output, llm_mode, _ = call_llm(
            prompt=prompt_to_send,
            context_documents=docs_to_send,
            system_prompt=request.system_prompt,
            protected=True,
            simulate_secret_leak=request.simulate_secret_leak,
        )
        forwarded = True

        # Output Inspection Layer (PII/secret redaction + unsafe output blocking)
        if POLICY_CONFIG.enable_output_inspection:
            out_res = inspect_llm_output(raw_output)
            output_redacted = out_res.output_redacted
            output_blocked = out_res.output_blocked
            output_findings = out_res.findings
            llm_output = out_res.filtered_text
        else:
            llm_output = raw_output

    total_ms = round((time.perf_counter() - start) * 1000, 3)

    # Ensure logs NEVER store unredacted secrets
    safe_preview_base, _ = redact_sensitive_text(request.prompt)
    safe_preview = safe_preview_base.replace("\n", " ")[:180]

    response = GatewayResponse(
        event_id=None if request.inspect_only else event_id,
        timestamp=now_iso,
        decision=report.decision,
        risk_score=report.risk_score,
        risk_level=report.risk_level,
        threat_category=report.threat_category,
        severity=report.severity,
        explanation=report.explanation,
        recommended_action=report.recommended_action,
        matched_rules=report.matched_rules,
        sanitized_prompt=report.sanitized_prompt,
        forwarded_to_llm=forwarded,
        llm_provider_mode=llm_mode,  # type: ignore[arg-type]
        llm_response=llm_output,
        output_redacted=output_redacted,
        output_blocked=output_blocked,
        output_findings=output_findings,
        deobfuscated_notes=report.deobfuscated_notes,
        latency_ms=report.latency_ms if request.inspect_only else total_ms,
    )

    if not request.inspect_only:
        STORAGE.log_event(
            SecurityEventRecord(
                event_id=event_id,
                timestamp=now_iso,
                prompt_preview=safe_preview,
                decision=report.decision,
                risk_score=report.risk_score,
                risk_level=report.risk_level,
                threat_category=report.threat_category,
                severity=report.severity,
                forwarded_to_llm=forwarded,
                output_redacted=output_redacted,
                latency_ms=report.latency_ms,
                matched_rule_ids=[r.rule_id for r in report.matched_rules],
                explanation=report.explanation,
            )
        )

    return response

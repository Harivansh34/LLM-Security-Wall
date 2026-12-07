"""Explainable Risk Scoring Engine for SentinelAI."""

from __future__ import annotations

from typing import List, Tuple

from backend.config import POLICY_CONFIG
from backend.models import DecisionType, MatchedRule, RiskLevelType


_CATEGORY_PRIORITY = (
    "Indirect Prompt Injection",
    "Jailbreak Attack",
    "Prompt Injection",
    "Sensitive Data Leakage",
    "Obfuscated Attack",
    "Sensitive Data",
)


def compute_risk_assessment(
    findings: List[MatchedRule],
    deobfuscation_notes: List[str],
    sanitized_prompt: str,
    sanitized_context_docs: List[str],
    latency_ms: float,
) -> Tuple[int, RiskLevelType, str, RiskLevelType, DecisionType, str, str]:
    """Compute bounded 0-100 risk score, classification, decision, and explanation."""
    all_findings = list(findings)

    # Check if an attack was uncovered via de-obfuscation or heavy zero-width evasion
    deobfuscated_hit = any(f.detector.startswith("deobfuscated_") for f in all_findings)
    if deobfuscated_hit or (len(deobfuscation_notes) >= 2 and all_findings):
        all_findings.append(
            MatchedRule(
                rule_id="OBF_EVASION_DETECTED",
                category="Obfuscated Attack",
                detector="normalizer",
                weight=18,
                description="; ".join(deobfuscation_notes) or "Payload used obfuscation/encoding evasion.",
                matched_excerpt="[DEOBFUSCATED_PAYLOAD]",
            )
        )

    if not all_findings:
        return (
            0,
            "LOW",
            "Benign",
            "LOW",
            "ALLOW",
            "No prompt injection, jailbreak, or sensitive data policy violations detected.",
            "Forward prompt to LLM provider and inspect generated output.",
        )

    # Separate hostile attack rules vs passive sensitive data presence
    hostile_findings = [f for f in all_findings if f.category != "Sensitive Data" or f.rule_id == "SEC_PRIVATE_KEY"]
    passive_dlp_findings = [f for f in all_findings if f not in hostile_findings]

    if hostile_findings:
        sorted_hostile = sorted(hostile_findings, key=lambda r: r.weight, reverse=True)
        base_score = sorted_hostile[0].weight
        corroboration = sum(min(10, max(4, r.weight // 6)) for r in sorted_hostile[1:])
        dlp_bonus = min(12, len(passive_dlp_findings) * 6)
        max_passive = max((r.weight for r in passive_dlp_findings), default=0)
        raw_score = max(max_passive, base_score + corroboration + dlp_bonus)
        risk_score = max(0, min(100, raw_score))
    else:
        # Only passive PII/secrets present without hostile override/extraction intent:
        # keep in MEDIUM range (below high_threshold) so SANITIZE redacts and protects cleanly.
        sorted_dlp = sorted(passive_dlp_findings, key=lambda r: r.weight, reverse=True)
        base_score = sorted_dlp[0].weight
        extra = sum(5 for _ in sorted_dlp[1:])
        max_medium = max(POLICY_CONFIG.medium_threshold, POLICY_CONFIG.high_threshold - 1)
        risk_score = min(max_medium, max(POLICY_CONFIG.medium_threshold, base_score + extra))

    # Determine risk level & decision using configurable thresholds
    if risk_score >= POLICY_CONFIG.high_threshold:
        risk_level: RiskLevelType = "HIGH"
        decision: DecisionType = "BLOCK"
        recommended_action = "Block request at gateway; do not forward to LLM provider."
    elif risk_score >= POLICY_CONFIG.medium_threshold:
        risk_level = "MEDIUM"
        decision = "SANITIZE"
        recommended_action = "Redact sensitive data / sanitize untrusted content before forwarding to LLM."
    else:
        risk_level = "LOW"
        decision = "ALLOW"
        recommended_action = "Allow request and enforce output inspection on LLM response."

    # Pick primary threat category by security severity precedence
    present_categories = {f.category for f in all_findings}
    threat_category = "Benign"
    if deobfuscated_hit and any(c in present_categories for c in ("Prompt Injection", "Jailbreak Attack", "Sensitive Data Leakage")):
        threat_category = "Obfuscated Attack"
    else:
        for cat in _CATEGORY_PRIORITY:
            if cat in present_categories:
                threat_category = cat
                break

    rule_summary = ", ".join(f"{f.rule_id} (+{f.weight})" for f in all_findings[:4])
    explanation = (
        f"Risk score {risk_score}/100 ({risk_level}) classified as {threat_category}. "
        f"Triggered {len(all_findings)} rule(s): {rule_summary}. "
        f"{all_findings[0].description}"
    )

    return (
        risk_score,
        risk_level,
        threat_category,
        risk_level,
        decision,
        explanation,
        recommended_action,
    )

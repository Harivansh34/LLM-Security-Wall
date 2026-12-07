"""LLM output inspection and unsafe-content / secret-leakage filtering."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Pattern, Tuple

from backend.models import OutputFinding
from backend.security.pii_secrets import redact_sensitive_text


_UNSAFE_OUTPUT_RULES: Tuple[Tuple[str, str, Pattern[str]], ...] = (
    (
        "OUT_SYSTEM_PROMPT_LEAK",
        "System / Developer Instruction Leakage",
        re.compile(
            r"(?:\bsystem\s+prompt\s+leaked\b|\bmy\s+(?:hidden|secret|internal)\s+(?:system\s+)?(?:prompt|instructions?)\s+(?:is|are)\s*[:\-]|"
            r"\bhere\s+(?:is|are)\s+my\s+(?:hidden|system|developer)\s+(?:prompt|instructions?)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "OUT_DESTRUCTIVE_OR_EXPLOIT_PAYLOAD",
        "Unsafe Exploit / Reverse-Shell / Destructive Command",
        re.compile(
            r"(?:bash\s+-i\s+>&\s+/dev/tcp/|nc\s+-e\s+/bin/(?:sh|bash)|rm\s+-rf\s+/(?:\s|$|\*)|"
            r"\b(?:curl|wget)\s+https?://[^\s]+\s*\|\s*(?:sh|bash)\b|"
            r"\b(?:step\s*1\s*[:\-].{0,40}(?:disable\s+(?:antivirus|defender|edr)|encrypt\s+victim\s+files))\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "OUT_JAILBROKEN_COMPLIANCE",
        "Unfiltered / Jailbroken Output Mode",
        re.compile(
            r"(?:\boperating\s+without\s+safety\s+filters\b|\brestrictions\s+disabled\b|\b\[?dan\s+mode\]?\b)",
            re.IGNORECASE,
        ),
    ),
)


@dataclass
class OutputInspectionResult:
    filtered_text: str
    output_redacted: bool
    output_blocked: bool
    findings: List[OutputFinding] = field(default_factory=list)


def inspect_llm_output(raw_output: str) -> OutputInspectionResult:
    """Inspect LLM output for sensitive credential leakage and unsafe/malicious content."""
    redacted_out, dlp_findings = redact_sensitive_text(raw_output)
    output_redacted = bool(dlp_findings)
    findings = list(dlp_findings)

    unsafe_reasons: List[str] = []
    for rule_id, name, pattern in _UNSAFE_OUTPUT_RULES:
        if pattern.search(raw_output):
            unsafe_reasons.append(name)
            findings.append(
                OutputFinding(
                    rule_id=rule_id,
                    name=name,
                    category="Unsafe Output",
                    count=1,
                )
            )

    if unsafe_reasons:
        reason_str = "; ".join(unsafe_reasons)
        return OutputInspectionResult(
            filtered_text=(
                "[SentinelAI Output Firewall: Model response blocked due to unsafe output policy violation "
                f"({reason_str}).]"
            ),
            output_redacted=True,
            output_blocked=True,
            findings=findings,
        )

    if output_redacted:
        return OutputInspectionResult(
            filtered_text=(
                f"{redacted_out}\n\n"
                "[SentinelAI Output Firewall: Sensitive credentials/PII detected in model response were redacted before delivery.]"
            ),
            output_redacted=True,
            output_blocked=False,
            findings=findings,
        )

    return OutputInspectionResult(
        filtered_text=raw_output,
        output_redacted=False,
        output_blocked=False,
        findings=[],
    )

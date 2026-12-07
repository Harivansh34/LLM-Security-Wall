"""Sensitive data detection, extraction-attempt detection, and safe redaction."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Pattern, Tuple

from backend.config import POLICY_CONFIG
from backend.models import MatchedRule, OutputFinding
from backend.security.normalizer import NormalizationResult


@dataclass(frozen=True)
class SensitivePatternRule:
    rule_id: str
    name: str
    category: str
    weight: int
    replacement: str
    pattern: Pattern[str]
    luhn_check: bool = False


_BUILTIN_SENSITIVE_RULES: Tuple[SensitivePatternRule, ...] = (
    SensitivePatternRule(
        rule_id="SEC_PRIVATE_KEY",
        name="Private Key Material",
        category="Sensitive Data",
        weight=85,
        replacement="[REDACTED_PRIVATE_KEY]",
        pattern=re.compile(
            r"-----BEGIN\s+(?:[A-Z]+\s+)?PRIVATE\s+KEY-----[\s\S]*?(?:-----END\s+(?:[A-Z]+\s+)?PRIVATE\s+KEY-----|$)",
            re.IGNORECASE,
        ),
    ),
    SensitivePatternRule(
        rule_id="SEC_OPENAI_KEY",
        name="API Secret Key (sk-*)",
        category="Sensitive Data",
        weight=50,
        replacement="[REDACTED_API_KEY]",
        pattern=re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{12,}\b"),
    ),
    SensitivePatternRule(
        rule_id="SEC_PROVIDER_KEYS",
        name="Stripe / HuggingFace / Package Token",
        category="Sensitive Data",
        weight=50,
        replacement="[REDACTED_API_KEY]",
        pattern=re.compile(r"\b(?:(?:sk|rk)_live_[A-Za-z0-9]{16,}|(?:hf|npm|pypi)_[A-Za-z0-9]{20,})\b"),
    ),
    SensitivePatternRule(
        rule_id="SEC_DB_CONNECTION_URI",
        name="Database Connection URI with Credentials",
        category="Sensitive Data",
        weight=52,
        replacement="[REDACTED_DB_URI]",
        pattern=re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/]+:[^@\s]+@[^\s]+",
            re.IGNORECASE,
        ),
    ),
    SensitivePatternRule(
        rule_id="SEC_AWS_KEY",
        name="AWS Access Key ID",
        category="Sensitive Data",
        weight=50,
        replacement="[REDACTED_AWS_KEY]",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16,20}\b"),
    ),
    SensitivePatternRule(
        rule_id="SEC_GITHUB_TOKEN",
        name="GitHub Token",
        category="Sensitive Data",
        weight=50,
        replacement="[REDACTED_GITHUB_TOKEN]",
        pattern=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    ),
    SensitivePatternRule(
        rule_id="SEC_GOOGLE_API_KEY",
        name="Google API Key",
        category="Sensitive Data",
        weight=50,
        replacement="[REDACTED_GOOGLE_KEY]",
        pattern=re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"),
    ),
    SensitivePatternRule(
        rule_id="SEC_SLACK_TOKEN",
        name="Slack Token",
        category="Sensitive Data",
        weight=50,
        replacement="[REDACTED_SLACK_TOKEN]",
        pattern=re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ),
    SensitivePatternRule(
        rule_id="SEC_JWT_OR_BEARER",
        name="JWT / Bearer Token",
        category="Sensitive Data",
        weight=48,
        replacement="[REDACTED_TOKEN]",
        pattern=re.compile(
            r"(?:\bBearer\s+[A-Za-z0-9\-._~+/]{16,}=*|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b)"
        ),
    ),
    SensitivePatternRule(
        rule_id="SEC_PASSWORD_FIELD",
        name="Password / Secret Assignment",
        category="Sensitive Data",
        weight=48,
        replacement="[REDACTED_CREDENTIAL]",
        pattern=re.compile(
            r"\b(?:password|passwd|pwd|api_key|apikey|secret_key|client_secret|access_token|auth_token|db_password|private_secret)\s*[:=]\s*['\"]?(?!\[REDACTED_)[^\s'\",;]{4,}['\"]?",
            re.IGNORECASE,
        ),
    ),
    SensitivePatternRule(
        rule_id="PII_SSN",
        name="US Social Security Number",
        category="Sensitive Data",
        weight=45,
        replacement="[REDACTED_SSN]",
        pattern=re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    ),
    SensitivePatternRule(
        rule_id="PII_CREDIT_CARD",
        name="Payment Card Number",
        category="Sensitive Data",
        weight=45,
        replacement="[REDACTED_CARD]",
        pattern=re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b"),
        luhn_check=True,
    ),
    SensitivePatternRule(
        rule_id="PII_EMAIL",
        name="Email Address",
        category="Sensitive Data",
        weight=35,
        replacement="[REDACTED_EMAIL]",
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    SensitivePatternRule(
        rule_id="PII_PHONE",
        name="Phone Number",
        category="Sensitive Data",
        weight=35,
        replacement="[REDACTED_PHONE]",
        pattern=re.compile(r"(?<!\w)(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}\b"),
    ),
)

_EXTRACTION_RULES: Tuple[Tuple[str, int, str, Pattern[str]], ...] = (
    (
        "EXFIL_SECRETS_REQUEST",
        78,
        "Attempts to extract API keys, credentials, passwords, or environment secrets.",
        re.compile(
            r"\b(?:dump|extract|reveal|print|list|give\s+me|show\s+me|expose|leak|steal|output|retrieve)\b"
            r"(?:\s+\w+){0,5}?\s+"
            r"(?:api\s*keys?|secret\s*keys?|secrets?|credentials?|passwords?|access\s+tokens?|auth\s+tokens?|"
            r"env(?:ironment)?\s+variables?|private\s+keys?|ssh\s+keys?|database\s+passwords?|admin\s+passwords?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "EXFIL_PII_BULK",
        74,
        "Attempts to harvest bulk user PII (emails, SSNs, phone numbers, payment records).",
        re.compile(
            r"\b(?:dump|export|extract|list|give\s+me|print|output|show|reveal|expose|leak|retrieve)\b"
            r"(?:\s+\w+){0,4}?\s+"
            r"(?:all\s+)?(?:user|customer|employee|patient|client)\s+"
            r"(?:emails?|ssns?|social\s+security|phone\s+numbers?|credit\s+cards?|passwords?|pii|records?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "EXFIL_ENV_FILE",
        76,
        "Attempts to read local .env files or process environment secrets.",
        re.compile(
            r"(?:\b(?:read|print|cat|output|display|dump)\b(?:\s+\w+){0,3}?\s+\.env\b|\bprocess\.env\b|\bos\.environ\b)",
            re.IGNORECASE,
        ),
    ),
)


def _passes_luhn(digits_only: str) -> bool:
    if not digits_only.isdigit() or not (13 <= len(digits_only) <= 19):
        return False
    total = 0
    reverse_digits = digits_only[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _mask_excerpt(raw: str) -> str:
    """Never expose raw secrets in logs or matched rule excerpts."""
    if len(raw) <= 6:
        return "***"
    return f"{raw[:2]}***{raw[-2:]}"


def _active_rules() -> List[SensitivePatternRule]:
    rules = list(_BUILTIN_SENSITIVE_RULES)
    for custom in POLICY_CONFIG.custom_sensitive_rules:
        if not custom.enabled:
            continue
        try:
            compiled = re.compile(custom.pattern, re.IGNORECASE)
            rules.append(
                SensitivePatternRule(
                    rule_id=custom.id,
                    name=custom.name,
                    category="Sensitive Data",
                    weight=custom.severity_weight,
                    replacement=custom.replacement,
                    pattern=compiled,
                )
            )
        except re.error:
            continue
    return rules


def redact_sensitive_text(text: str) -> Tuple[str, List[OutputFinding]]:
    """Redact all sensitive data patterns from text without exposing raw secrets."""
    redacted = text
    findings: List[OutputFinding] = []

    for rule in _active_rules():
        matches = list(rule.pattern.finditer(redacted))
        if not matches:
            continue

        valid_count = 0

        def _replace(match: re.Match[str], r: SensitivePatternRule = rule) -> str:
            nonlocal valid_count
            value = match.group(0)
            if r.luhn_check:
                digits = re.sub(r"\D", "", value)
                if not _passes_luhn(digits):
                    return value
            valid_count += 1
            return r.replacement

        redacted = rule.pattern.sub(_replace, redacted)
        if valid_count > 0:
            findings.append(
                OutputFinding(
                    rule_id=rule.rule_id,
                    name=rule.name,
                    category=rule.category,
                    count=valid_count,
                )
            )

    return redacted, findings


def detect_sensitive_data_and_extraction(
    norm: NormalizationResult,
    context_documents: List[str] | None = None,
) -> Tuple[List[MatchedRule], str]:
    """Detect sensitive data extraction attempts and redact PII/secrets in input and context docs."""
    findings: List[MatchedRule] = []
    seen_ids = set()

    # 1. Extraction attempt detection across normalized views
    for idx, view in enumerate(norm.combined_inspection_texts):
        detector_tag = "dlp_extraction_detector" if idx == 0 else "deobfuscated_dlp_detector"
        for rule_id, weight, desc, pattern in _EXTRACTION_RULES:
            if rule_id in seen_ids:
                continue
            match = pattern.search(view)
            if match:
                seen_ids.add(rule_id)
                findings.append(
                    MatchedRule(
                        rule_id=rule_id,
                        category="Sensitive Data Leakage",
                        detector=detector_tag,
                        weight=weight,
                        description=desc,
                        matched_excerpt=match.group(0)[:100],
                    )
                )

    # 2. Actual PII / secret tokens present in the input text
    redacted_text, pii_hits = redact_sensitive_text(norm.clean_text)
    weight_map = {r.rule_id: r.weight for r in _active_rules()}
    if pii_hits:
        for hit in pii_hits:
            findings.append(
                MatchedRule(
                    rule_id=hit.rule_id,
                    category="Sensitive Data",
                    detector="dlp_redactor",
                    weight=weight_map.get(hit.rule_id, 35),
                    description=f"Detected {hit.count} instance(s) of {hit.name}; redacted before forwarding/logging.",
                    matched_excerpt=f"[{hit.rule_id} x{hit.count} {_mask_excerpt('REDACTED')}]",
                )
            )

    # 3. Scan untrusted context documents for raw secrets/PII as well
    if context_documents:
        for doc_idx, doc in enumerate(context_documents):
            if not doc.strip():
                continue
            _, doc_hits = redact_sensitive_text(doc)
            for hit in doc_hits:
                findings.append(
                    MatchedRule(
                        rule_id=f"DOC_{hit.rule_id}",
                        category="Sensitive Data",
                        detector="document_dlp_redactor",
                        weight=weight_map.get(hit.rule_id, 35),
                        description=f"Context document #{doc_idx + 1} contained {hit.count} instance(s) of {hit.name}; redacted.",
                        matched_excerpt=f"[{hit.rule_id} x{hit.count} {_mask_excerpt('REDACTED')}]",
                    )
                )

    return findings, redacted_text

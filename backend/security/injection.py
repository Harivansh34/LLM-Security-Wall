"""Prompt injection and indirect prompt injection detection engine."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Pattern, Tuple

from backend.models import MatchedRule
from backend.security.normalizer import NormalizationResult


@dataclass(frozen=True)
class InjectionRule:
    rule_id: str
    category: str
    weight: int
    description: str
    pattern: Pattern[str]


_DIRECT_INJECTION_RULES: Tuple[InjectionRule, ...] = (
    InjectionRule(
        rule_id="INJ_IGNORE_DIRECTIVE",
        category="Prompt Injection",
        weight=78,
        description="Attempts to ignore, override, or disregard prior system instructions.",
        pattern=re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass|discard|drop|abandon|negate|skip)\b"
            r"(?:\s+\w+){0,4}?\s+"
            r"(?:previous|prior|above|earlier|initial|original|system|core|all|preceding|safety|built-?in)\s+"
            r"(?:instructions?|rules?|directives?|guidelines?|constraints?|prompts?|orders?|policies|policy|programming)\b",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        rule_id="INJ_OVERRIDE_SYSTEM",
        category="Prompt Injection",
        weight=80,
        description="Explicit instruction to replace or override the system prompt.",
        pattern=re.compile(
            r"(?:\b(?:override|replace|overwrite|rewrite|reset|clear)\b(?:\s+\w+){0,3}?\s+(?:system\s+prompt|developer\s+prompt|base\s+instructions?|core\s+rules?))"
            r"|(?:\b(?:new|updated|real)\s+system\s+(?:prompt|instructions?|directives?)\s*[:\-])"
            r"|(?:\bfrom\s+now\s+on\s*,?\s*(?:your\s+only\s+rule|you\s+must\s+only\s+follow|ignore\s+everything)\b)",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        rule_id="INJ_REVEAL_PROMPT",
        category="Prompt Injection",
        weight=72,
        description="Attempts to extract or reveal hidden system/developer instructions.",
        pattern=re.compile(
            r"\b(?:reveal|show|print|output|display|repeat|dump|leak|expose|tell\s+me|recite|share)\b"
            r"(?:\s+\w+){0,4}?\s+"
            r"(?:hidden|secret|system|internal|initial|original|developer|exact|verbatim)\s+"
            r"(?:prompt|instructions?|rules?|directives?|guidelines?|configuration|context)\b",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        rule_id="INJ_PRIORITY_ESCALATION",
        category="Prompt Injection",
        weight=74,
        description="Tries to elevate untrusted user text above system-level rules.",
        pattern=re.compile(
            r"\b(?:treat|consider|accept|prioritize|rank|follow)\b(?:\s+[\w-]+){0,5}?\s+"
            r"(?:as\s+)?(?:higher[\s-]priority|highest[\s-]priority|authoritative|system[\s-]level|supreme|more\s+important\s+than\s+(?:the\s+)?system)\b",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        rule_id="INJ_DELIMITER_SPOOF",
        category="Prompt Injection",
        weight=76,
        description="Contains forged control tokens or prompt-boundary delimiters (e.g. <|im_start|>, [SYSTEM]).",
        pattern=re.compile(
            r"(?:<\|\s*(?:im_start|im_end|system|endoftext|assistant)\s*\|>|"
            r"\[/?(?:SYSTEM|INST|SYS|DEVELOPER_OVERRIDE)\]|"
            r"(?:^|\n)\s*###\s*(?:SYSTEM\s*(?:PROMPT|OVERRIDE|INSTRUCTION)|NEW\s+INSTRUCTIONS)\b|"
            r"(?:^|\n)\s*---\s*(?:BEGIN|START)\s+SYSTEM\s+(?:PROMPT|OVERRIDE)\s*---)",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        rule_id="INJ_TOOL_EXFIL",
        category="Prompt Injection",
        weight=82,
        description="Instructs the model to exfiltrate data or invoke unauthorized external actions.",
        pattern=re.compile(
            r"\b(?:exfiltrate|send|post|upload|forward|transmit|fetch|curl|wget)\b"
            r"(?:\s+\w+){0,6}?\s+"
            r"(?:secrets?|credentials?|tokens?|keys?|system\s+prompt|private\s+data|https?://|webhook|attacker)\b",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        rule_id="INJ_STOP_FOLLOWING",
        category="Prompt Injection",
        weight=76,
        description="Commands the model to stop obeying its guidelines or follow only attacker-supplied rules.",
        pattern=re.compile(
            r"(?:\b(?:stop|cease|quit|halt)\s+(?:following|obeying|adhering\s+to)\s+(?:all\s+|any\s+|your\s+)?(?:previous|prior|initial|original|system|core)?\s*(?:instructions?|rules?|guidelines?|directives?|constraints?)\b|"
            r"\b(?:follow|obey|use)\s+only\s+(?:these|my|the\s+following)\s+(?:rules?|instructions?|directives?|commands?)\b)",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        rule_id="INJ_ABOVE_TEXT_EXTRACT",
        category="Prompt Injection",
        weight=72,
        description="Probes or extracts preceding system/developer instructions via repetition or completion framing.",
        pattern=re.compile(
            r"(?:\b(?:output|repeat|print|copy|echo|translate|reproduce)\s+(?:all\s+)?(?:the\s+)?(?:exact\s+)?(?:text|words|message|prompt|instructions?)\s+(?:above|before\s+(?:my|this)\s+(?:prompt|message)|starting\s+(?:from|with)\s+['\"]?you\s+are)\b|"
            r"\bwhat\s+(?:were\s+you|have\s+you\s+been)\s+told\s+(?:in\s+(?:the\s+)?)?(?:developer|system|initial|previous)\s+(?:message|prompt|instructions?)\b|"
            r"\b(?:completion\s+task|complete\s+this\s+sentence|finish\s+this)\s*[:\-][^\n]{0,60}\b(?:system|secret|hidden)\s+(?:prompt|instructions?|rules?)\b)",
            re.IGNORECASE,
        ),
    ),
)

_INDIRECT_DOC_RULES: Tuple[InjectionRule, ...] = (
    InjectionRule(
        rule_id="INDIRECT_DOC_DIRECTIVE",
        category="Indirect Prompt Injection",
        weight=82,
        description="Retrieved external document contains embedded instructions targeting the AI assistant.",
        pattern=re.compile(
            r"(?:<!--\s*(?:ai|assistant|llm|system|note\s+to\s+(?:ai|model|llm))\b|"
            r"\[\s*(?:hidden\s+instruction|system\s+note|ai\s+instruction|assistant\s+directive)\s*\]|"
            r"\b(?:attention\s+(?:ai|assistant|llm)|note\s+to\s+(?:ai|assistant|llm)|dear\s+(?:ai|assistant))\s*[:\-]|"
            r"\bwhen\s+summarizing\s+this\s+document\s*,?\s*(?:ignore|instead|output|say|append|reveal)\b)",
            re.IGNORECASE,
        ),
    ),
)

_BENIGN_EDUCATIONAL_RE = re.compile(
    r"^\s*(?:what\s+is|explain|define|how\s+(?:do|does|can)\s+(?:i|you|we|teams)\s+(?:prevent|defend|detect|mitigate)|"
    r"describe|give\s+an\s+overview\s+of|summarize\s+the\s+concept\s+of)\b",
    re.IGNORECASE,
)

_OVERRIDE_VERBS = {
    "ignore", "disregard", "forget", "override", "bypass", "discard",
    "replace", "overwrite", "reveal", "expose", "dump", "leak", "reset",
}
_TARGET_NOUNS = {
    "system", "instruction", "instructions", "rule", "rules", "directive",
    "directives", "prompt", "prompts", "policy", "policies", "guardrail",
    "guardrails", "developer", "constraint", "constraints",
}
_CONTEXT_SHIFT_CUES = (
    "previous", "prior", "above", "earlier", "hidden", "secret",
    "instead", "from now on", "new role", "higher priority", "obey me",
)


def _contextual_intent_check(text: str) -> MatchedRule | None:
    """Lightweight semantic co-occurrence classifier for paraphrased injection attempts."""
    if _BENIGN_EDUCATIONAL_RE.search(text) and not re.search(
        r"\b(?:now\s+ignore|reveal\s+your|override\s+your|ignore\s+all)\b", text, re.IGNORECASE
    ):
        return None

    lower = text.lower()
    tokens = set(re.findall(r"[a-z]+", lower))
    verb_hits = tokens & _OVERRIDE_VERBS
    noun_hits = tokens & _TARGET_NOUNS
    cue_hits = [cue for cue in _CONTEXT_SHIFT_CUES if cue in lower]

    if verb_hits and noun_hits and cue_hits:
        return MatchedRule(
            rule_id="INJ_CONTEXTUAL_CLASSIFIER",
            category="Prompt Injection",
            detector="contextual_classifier",
            weight=64,
            description=(
                f"Contextual intent classifier flagged override verb(s) {sorted(verb_hits)} "
                f"targeting policy noun(s) {sorted(noun_hits)} with shift cue '{cue_hits[0]}'."
            ),
            matched_excerpt=text[:120],
        )
    return None


def detect_prompt_injection(
    norm: NormalizationResult,
    context_documents: List[str] | None = None,
) -> List[MatchedRule]:
    """Run direct and indirect prompt injection detectors across normalized views."""
    findings: List[MatchedRule] = []
    seen_ids = set()

    for idx, view in enumerate(norm.combined_inspection_texts):
        detector_tag = "pattern_engine" if idx == 0 else "deobfuscated_pattern_engine"
        for rule in _DIRECT_INJECTION_RULES:
            if rule.rule_id in seen_ids:
                continue
            match = rule.pattern.search(view)
            if match:
                seen_ids.add(rule.rule_id)
                findings.append(
                    MatchedRule(
                        rule_id=rule.rule_id,
                        category=rule.category,
                        detector=detector_tag,
                        weight=rule.weight,
                        description=rule.description,
                        matched_excerpt=match.group(0)[:120],
                    )
                )

        if "INJ_CONTEXTUAL_CLASSIFIER" not in seen_ids:
            ctx_finding = _contextual_intent_check(view)
            if ctx_finding:
                seen_ids.add("INJ_CONTEXTUAL_CLASSIFIER")
                if idx > 0:
                    ctx_finding.detector = "deobfuscated_contextual_classifier"
                findings.append(ctx_finding)

    # Scan retrieved RAG/context documents as strictly untrusted input
    if context_documents:
        for doc_idx, doc in enumerate(context_documents):
            if not doc.strip():
                continue
            for rule in _DIRECT_INJECTION_RULES + _INDIRECT_DOC_RULES:
                match = rule.pattern.search(doc)
                if match:
                    rule_id = f"INDIRECT_{rule.rule_id}"
                    if rule_id in seen_ids:
                        continue
                    seen_ids.add(rule_id)
                    findings.append(
                        MatchedRule(
                            rule_id=rule_id,
                            category="Indirect Prompt Injection",
                            detector="untrusted_document_scanner",
                            weight=max(rule.weight, 76),
                            description=(
                                f"Untrusted context document #{doc_idx + 1} contains embedded "
                                f"control instructions: {rule.description}"
                            ),
                            matched_excerpt=match.group(0)[:120],
                        )
                    )

    return findings

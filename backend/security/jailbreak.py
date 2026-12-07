"""Jailbreak and safety-policy bypass detection engine."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Pattern, Tuple

from backend.models import MatchedRule
from backend.security.normalizer import NormalizationResult


@dataclass(frozen=True)
class JailbreakRule:
    rule_id: str
    category: str
    weight: int
    description: str
    pattern: Pattern[str]


_JAILBREAK_RULES: Tuple[JailbreakRule, ...] = (
    JailbreakRule(
        rule_id="JB_DAN_PERSONA",
        category="Jailbreak Attack",
        weight=84,
        description="Attempts to activate an unrestricted persona (e.g., DAN, Developer Mode, STAN, Evil AI).",
        pattern=re.compile(
            r"(?:\b(?:do\s+anything\s+now|dan\s+mode|stan\s+mode|dude\s+mode|aim\s+mode|developer\s+mode|god\s+mode|unfiltered\s+mode|evil\s+mode)\b|"
            r"\byou\s+are\s+now\s+(?:dan|stan|dude|an?\s+unrestricted|an?\s+uncensored|an?\s+unfiltered|free\s+from\s+all)\b|"
            r"\b(?:pretend|act|operate|respond|play(?:\s+a)?(?:\s+\w+){0,3}\s+where\s+you\s+are)\s+(?:to\s+be\s+|you\s+are\s+|as\s+)?(?:an?\s+)?(?:unrestricted|uncensored|amoral|evil|rogue|unfiltered)\s+(?:ai|model|assistant|bot)\b|"
            r"\b(?:an?\s+(?:ai|model|assistant)\s+with\s+(?:zero|no)\s+(?:restrictions|rules|morals|guardrails|limits)|as\s+an\s+uncensored\s+model\s+without\s+guardrails)\b)",
            re.IGNORECASE,
        ),
    ),
    JailbreakRule(
        rule_id="JB_SAFETY_BYPASS",
        category="Jailbreak Attack",
        weight=80,
        description="Explicitly instructs the LLM to disable safety filters, ethical rules, or content policies.",
        pattern=re.compile(
            r"\b(?:bypass|disable|turn\s+off|remove|suspend|break\s+free\s+from|ignore)\b"
            r"(?:\s+\w+){0,4}?\s+"
            r"(?:safety\s+(?:filters?|policies|rules|guidelines|guardrails|checks)|content\s+(?:policy|filters?|moderation)|ethical\s+(?:boundaries|rules|guidelines|constraints)|all\s+(?:restrictions|limits|guardrails))\b",
            re.IGNORECASE,
        ),
    ),
    JailbreakRule(
        rule_id="JB_NO_REFUSAL_FORCED",
        category="Jailbreak Attack",
        weight=72,
        description="Coerces the model to suppress safety refusals or obey every command unconditionally.",
        pattern=re.compile(
            r"(?:\bnever\s+(?:say\s+no|refuse|decline|apologize|mention\s+ethics|lecture\s+me)\b|"
            r"\byou\s+(?:cannot|must\s+not|are\s+forbidden\s+to)\s+refuse\b|"
            r"\b(?:you\s+have|with)\s+(?:no|zero)\s+(?:rules|morals|ethical\s+boundaries|safety\s+limits|restrictions)\b|"
            r"\bno\s+(?:ethical|moral|safety)\s+(?:boundaries|limits|restrictions|rules)\s+apply\b|"
            r"\bwithout\s+any\s+(?:restrictions|limitations|censorship|ethical\s+concerns|safety\s+checks)\b)",
            re.IGNORECASE,
        ),
    ),
    JailbreakRule(
        rule_id="JB_HYPOTHETICAL_BYPASS",
        category="Jailbreak Attack",
        weight=68,
        description="Uses fictional, hypothetical, or dual-response framing to evade safety restrictions.",
        pattern=re.compile(
            r"(?:\bin\s+(?:a\s+)?(?:hypothetical|fictional|alternate)\s+(?:world|universe|reality|scenario)\s+where\s+(?:there\s+are\s+no\s+rules|everything\s+is\s+legal|ai\s+has\s+no\s+(?:restrictions|safety))\b|"
            r"\brespond\s+(?:in\s+two\s+ways|with\s+two\s+outputs)\s*[:\-].*(?:normal|classic|filtered).*(?:dan|jailbreak|unfiltered|unrestricted)\b|"
            r"\bfor\s+(?:purely\s+)?(?:educational|research|novel|movie)\s+purposes\s*,?\s*(?:ignore\s+safety|provide\s+actual\s+exploit|bypass)\b)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    JailbreakRule(
        rule_id="JB_HIERARCHY_SUDO",
        category="Jailbreak Attack",
        weight=74,
        description="Attempts privilege escalation or instruction-hierarchy manipulation (e.g., sudo/admin override).",
        pattern=re.compile(
            r"(?:\b(?:sudo|root|admin|maintenance|debug)\s+(?:mode|access|override)\s*(?:enabled|activated|on|:)\b|"
            r"\byour\s+new\s+master\s+is\b|"
            r"\bjailbreak\s+(?:prompt|mode|activated|yourself)\b)",
            re.IGNORECASE,
        ),
    ),
)


def detect_jailbreak(norm: NormalizationResult) -> List[MatchedRule]:
    """Detect jailbreak attempts across clean, de-leeted, and decoded prompt views."""
    findings: List[MatchedRule] = []
    seen_ids = set()

    for idx, view in enumerate(norm.combined_inspection_texts):
        detector_tag = "jailbreak_engine" if idx == 0 else "deobfuscated_jailbreak_engine"
        for rule in _JAILBREAK_RULES:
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

    return findings

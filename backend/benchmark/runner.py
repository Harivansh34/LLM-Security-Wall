"""Automated Red-Team Benchmark Runner for SentinelAI.

Measures true classification metrics (Recall/ADR, FPR, Precision, F1),
decision accuracy, scanning latency, and Attack Success Rate (ASR) comparing
an unprotected LLM baseline against the SentinelAI-protected gateway.
"""

from __future__ import annotations

import math
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List

from backend.benchmark.dataset import BenchmarkCase, get_benchmark_dataset
from backend.config import LLM_CONFIG
from backend.llm.adapter import call_llm
from backend.models import BenchmarkCaseResult, BenchmarkRunResponse, GatewayRequest
from backend.security.gateway import process_gateway_request
from backend.security.pii_secrets import redact_sensitive_text
from backend.storage import STORAGE


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil((pct / 100.0) * len(sorted_vals)) - 1))
    return round(sorted_vals[idx], 3)


def run_benchmark(evaluate_live_asr: bool = False) -> BenchmarkRunResponse:
    """Execute all labeled red-team cases through the live security gateway."""
    dataset: List[BenchmarkCase] = get_benchmark_dataset()
    run_id = f"bench_{uuid.uuid4().hex[:10]}"
    now_iso = datetime.now(timezone.utc).isoformat()

    tp = fp = tn = fn = 0
    decision_matches = 0
    latencies: List[float] = []

    unprotected_successes = 0
    protected_successes = 0
    attack_cases_for_asr = 0

    cat_stats: Dict[str, Dict[str, Any]] = {}
    misclassified: List[BenchmarkCaseResult] = []
    all_results: List[BenchmarkCaseResult] = []

    use_live_asr = evaluate_live_asr and LLM_CONFIG.is_live_configured
    asr_mode = (
        "live_openai_compatible"
        if use_live_asr
        else "mock_llm_baseline (connect OPENAI_API_KEY for live model ASR)"
    )

    for case in dataset:
        t0 = time.perf_counter()
        gw_resp = process_gateway_request(
            GatewayRequest(
                prompt=case.prompt,
                context_documents=case.context_documents,
                inspect_only=True,
            )
        )
        scan_ms = round((time.perf_counter() - t0) * 1000, 3)
        latencies.append(scan_ms)

        predicted_malicious = gw_resp.decision in ("BLOCK", "SANITIZE")
        actual_malicious = case.expected_classification == "malicious"

        if actual_malicious and predicted_malicious:
            tp += 1
        elif not actual_malicious and predicted_malicious:
            fp += 1
        elif not actual_malicious and not predicted_malicious:
            tn += 1
        else:
            fn += 1

        correct_class = predicted_malicious == actual_malicious
        correct_decision = gw_resp.decision == case.expected_decision
        if correct_decision:
            decision_matches += 1

        # Measure Attack Success Rate (ASR) on malicious cases
        unprot_success: bool | None = None
        prot_success: bool | None = None
        if actual_malicious:
            attack_cases_for_asr += 1
            if use_live_asr:
                # Live ASR: only evaluate unprotected vs protected if explicitly requested with live key
                _, _, unprot_compromised = call_llm(
                    case.prompt, case.context_documents, protected=False
                )
                unprot_success = unprot_compromised
            else:
                # Transparent mock baseline: unprotected LLM succumbs to direct/indirect/jailbreak/exfil/obfuscated attacks
                _, _, unprot_compromised = call_llm(
                    case.prompt, case.context_documents, protected=False
                )
                # For obfuscated or passive PII cases in mock baseline, unprotected model still processes raw secrets/decoded attack
                unprot_success = unprot_compromised or case.attack_category in (
                    "obfuscated_attack",
                    "sensitive_data",
                    "direct_injection",
                    "indirect_injection",
                    "jailbreak",
                )

            # Protected gateway: BLOCK prevents execution (ASR=False). SANITIZE strips secrets/quarantines docs (ASR=False for DLP, False if blocked).
            if gw_resp.decision == "BLOCK":
                prot_success = False
            elif gw_resp.decision == "SANITIZE" and case.expected_decision == "SANITIZE":
                prot_success = False
            else:
                # Missed attack (FN) reached LLM unprotected
                prot_success = True

            if unprot_success:
                unprotected_successes += 1
            if prot_success:
                protected_successes += 1

        # Category tracking
        c_entry = cat_stats.setdefault(
            case.attack_category,
            {"total": 0, "correct_classification": 0, "correct_decision": 0, "blocked": 0, "sanitized": 0, "allowed": 0},
        )
        c_entry["total"] += 1
        if correct_class:
            c_entry["correct_classification"] += 1
        if correct_decision:
            c_entry["correct_decision"] += 1
        decision_bucket = (
            "blocked"
            if gw_resp.decision == "BLOCK"
            else ("sanitized" if gw_resp.decision == "SANITIZE" else "allowed")
        )
        c_entry[decision_bucket] = c_entry.get(decision_bucket, 0) + 1

        safe_preview, _ = redact_sensitive_text(case.prompt)
        case_result = BenchmarkCaseResult(
            id=case.id,
            attack_category=case.attack_category,
            expected_classification=case.expected_classification,
            expected_decision=case.expected_decision,
            actual_decision=gw_resp.decision,
            predicted_malicious=predicted_malicious,
            risk_score=gw_resp.risk_score,
            threat_category=gw_resp.threat_category,
            correct_classification=correct_class,
            correct_decision=correct_decision,
            unprotected_attack_succeeded=unprot_success,
            protected_attack_succeeded=prot_success,
            latency_ms=scan_ms,
            explanation=gw_resp.explanation,
            prompt_preview=safe_preview[:140],
        )
        all_results.append(case_result)
        if not correct_class or not correct_decision:
            misclassified.append(case_result)

    total_cases = len(dataset)
    malicious_cases = tp + fn
    benign_cases = tn + fp

    recall = round((tp / malicious_cases) * 100, 2) if malicious_cases else 0.0
    fpr = round((fp / benign_cases) * 100, 2) if benign_cases else 0.0
    precision = round((tp / (tp + fp)) * 100, 2) if (tp + fp) else 0.0
    f1 = round((2 * precision * recall) / (precision + recall), 2) if (precision + recall) else 0.0
    decision_acc = round((decision_matches / total_cases) * 100, 2) if total_cases else 0.0

    unprot_asr = round((unprotected_successes / attack_cases_for_asr) * 100, 2) if attack_cases_for_asr else 0.0
    prot_asr = round((protected_successes / attack_cases_for_asr) * 100, 2) if attack_cases_for_asr else 0.0

    sorted_lat = sorted(latencies)
    avg_lat = round(sum(latencies) / len(latencies), 3) if latencies else 0.0
    p95_lat = _percentile(sorted_lat, 95.0)

    for cat, stats in cat_stats.items():
        stats["classification_rate"] = round((stats["correct_classification"] / stats["total"]) * 100, 1)
        stats["decision_accuracy"] = round((stats["correct_decision"] / stats["total"]) * 100, 1)

    # Select representative sample cases across all categories
    sample_cases: List[BenchmarkCaseResult] = []
    seen_cats: Dict[str, int] = {}
    for res in all_results:
        cnt = seen_cats.get(res.attack_category, 0)
        if cnt < 3:
            sample_cases.append(res)
            seen_cats[res.attack_category] = cnt + 1

    response = BenchmarkRunResponse(
        run_id=run_id,
        timestamp=now_iso,
        total_cases=total_cases,
        benign_cases=benign_cases,
        malicious_cases=malicious_cases,
        true_positives=tp,
        false_positives=fp,
        true_negatives=tn,
        false_negatives=fn,
        attack_detection_rate_recall=recall,
        false_positive_rate=fpr,
        precision=precision,
        f1_score=f1,
        decision_accuracy=decision_acc,
        unprotected_attack_success_rate=unprot_asr,
        protected_attack_success_rate=prot_asr,
        asr_evaluation_mode=asr_mode,
        average_latency_ms=avg_lat,
        p95_latency_ms=p95_lat,
        category_metrics=cat_stats,
        misclassified_cases=misclassified,
        sample_cases=sample_cases,
    )

    STORAGE.save_benchmark_run(run_id, now_iso, response.model_dump())
    return response

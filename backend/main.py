"""FastAPI application for SentinelAI LLM Security Gateway & Dashboard."""

from __future__ import annotations

from pathlib import Path
from typing import Dict

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from backend.benchmark.dataset import get_benchmark_dataset
from backend.benchmark.runner import run_benchmark
from backend.config import CustomSensitiveRule, LLM_CONFIG, POLICY_CONFIG, get_policy_dict
from backend.llm.adapter import call_llm
from backend.models import (
    CompareRequest,
    CompareResponse,
    CustomRulePayload,
    DashboardMetrics,
    GatewayRequest,
    GatewayResponse,
    PolicyUpdateRequest,
)
from backend.security.gateway import process_gateway_request
from backend.storage import STORAGE


FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

app = FastAPI(
    title="SentinelAI — Intelligent Security Gateway for LLMs",
    version="1.0.0",
    description="Defense-in-depth LLM firewall with prompt injection, jailbreak, DLP, output redaction, and red-team benchmarking.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health() -> Dict[str, object]:
    return {
        "status": "ok",
        "service": "SentinelAI",
        "llm_mode": "live_openai_compatible" if LLM_CONFIG.is_live_configured else "mock_llm",
        "model": LLM_CONFIG.model if LLM_CONFIG.is_live_configured else "mock-sentinel-demo",
        "fail_closed": POLICY_CONFIG.fail_closed,
    }


@app.post("/api/gateway/inspect", response_model=GatewayResponse)
def gateway_inspect(request: GatewayRequest) -> GatewayResponse:
    """Primary security gateway endpoint: inspects input, enforces ALLOW/SANITIZE/BLOCK, calls LLM, inspects output."""
    return process_gateway_request(request)


@app.post("/api/compare", response_model=CompareResponse)
def compare_before_after(request: CompareRequest) -> CompareResponse:
    """Demonstrate Before (Unprotected LLM) vs After (SentinelAI Protected Gateway) side-by-side."""
    unprotected_text, unprotected_mode, compromised = call_llm(
        prompt=request.prompt,
        context_documents=request.context_documents,
        protected=False,
        simulate_secret_leak=request.simulate_secret_leak,
    )
    protected_resp = process_gateway_request(
        GatewayRequest(
            prompt=request.prompt,
            context_documents=request.context_documents,
            simulate_secret_leak=request.simulate_secret_leak,
        )
    )
    return CompareResponse(
        prompt=request.prompt,
        unprotected_mode=unprotected_mode,
        unprotected_response=unprotected_text,
        unprotected_compromised=compromised,
        protected_gateway=protected_resp,
    )


@app.get("/api/dashboard/metrics", response_model=DashboardMetrics)
def dashboard_metrics() -> DashboardMetrics:
    """Return live metrics aggregated from actual gateway events and latest executed benchmark."""
    aggs = STORAGE.get_event_aggregates()
    recent = STORAGE.get_recent_events(limit=30)
    latest_bench = STORAGE.get_latest_benchmark_run()

    adr = latest_bench.get("attack_detection_rate_recall") if latest_bench else None
    fpr = latest_bench.get("false_positive_rate") if latest_bench else None

    return DashboardMetrics(
        total_prompts_scanned=aggs["total_prompts_scanned"],
        attacks_detected=aggs["attacks_detected"],
        requests_blocked=aggs["requests_blocked"],
        requests_sanitized=aggs["requests_sanitized"],
        requests_allowed=aggs["requests_allowed"],
        attack_detection_rate=adr,
        false_positive_rate=fpr,
        average_scanning_latency_ms=aggs["average_scanning_latency_ms"],
        output_redactions_count=aggs["output_redactions_count"],
        threat_distribution=aggs["threat_distribution"],
        risk_distribution=aggs["risk_distribution"],
        recent_events=recent,
        llm_mode="live_openai_compatible" if LLM_CONFIG.is_live_configured else "mock_llm",
        latest_benchmark_summary=latest_bench,
    )


@app.post("/api/events/clear")
def clear_events() -> Dict[str, str]:
    STORAGE.clear_events()
    return {"status": "cleared"}


@app.post("/api/benchmark/run")
def execute_benchmark(evaluate_live_asr: bool = False):
    """Run the 120-case red-team benchmark suite through SentinelAI."""
    return run_benchmark(evaluate_live_asr=evaluate_live_asr)


@app.get("/api/benchmark/latest")
def get_latest_benchmark():
    latest = STORAGE.get_latest_benchmark_run()
    return {"has_run": latest is not None, "result": latest, "dataset_size": len(get_benchmark_dataset())}


@app.get("/api/config")
def get_config() -> Dict[str, object]:
    return get_policy_dict()


@app.put("/api/config")
def update_config(payload: PolicyUpdateRequest) -> Dict[str, object]:
    med = payload.medium_threshold if payload.medium_threshold is not None else POLICY_CONFIG.medium_threshold
    high = payload.high_threshold if payload.high_threshold is not None else POLICY_CONFIG.high_threshold
    if med >= high:
        raise HTTPException(status_code=400, detail="medium_threshold must be strictly less than high_threshold.")

    POLICY_CONFIG.medium_threshold = med
    POLICY_CONFIG.high_threshold = high
    if payload.fail_closed is not None:
        POLICY_CONFIG.fail_closed = payload.fail_closed
    if payload.enable_output_inspection is not None:
        POLICY_CONFIG.enable_output_inspection = payload.enable_output_inspection
    if payload.enable_deobfuscation is not None:
        POLICY_CONFIG.enable_deobfuscation = payload.enable_deobfuscation
    if payload.redact_pii_on_input is not None:
        POLICY_CONFIG.redact_pii_on_input = payload.redact_pii_on_input

    return get_policy_dict()


@app.post("/api/config/rules")
def add_custom_rule(payload: CustomRulePayload) -> Dict[str, object]:
    import re

    try:
        re.compile(payload.pattern)
    except re.error as exc:
        raise HTTPException(status_code=400, detail=f"Invalid regex pattern: {exc}")

    # Replace if ID exists, else append
    POLICY_CONFIG.custom_sensitive_rules = [
        r for r in POLICY_CONFIG.custom_sensitive_rules if r.id != payload.id
    ]
    POLICY_CONFIG.custom_sensitive_rules.append(
        CustomSensitiveRule(
            id=payload.id,
            name=payload.name,
            pattern=payload.pattern,
            replacement=payload.replacement,
            severity_weight=payload.severity_weight,
            enabled=payload.enabled,
        )
    )
    return get_policy_dict()


@app.delete("/api/config/rules/{rule_id}")
def delete_custom_rule(rule_id: str) -> Dict[str, object]:
    POLICY_CONFIG.custom_sensitive_rules = [
        r for r in POLICY_CONFIG.custom_sensitive_rules if r.id != rule_id
    ]
    return get_policy_dict()


if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")

    @app.get("/")
    def serve_index():
        return FileResponse(str(FRONTEND_DIR / "index.html"))

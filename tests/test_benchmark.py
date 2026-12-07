"""Automated tests for the 120-case Red-Team Benchmark suite."""

from __future__ import annotations

from pathlib import Path
from fastapi.testclient import TestClient

from backend.benchmark.dataset import get_benchmark_dataset
from backend.main import app
from backend.storage import STORAGE


def test_red_team_benchmark_execution_and_metrics(tmp_path: Path):
    STORAGE.db_path = tmp_path / "test_bench.db"
    STORAGE._init_db()

    dataset = get_benchmark_dataset()
    assert len(dataset) == 135

    client = TestClient(app)
    resp = client.post("/api/benchmark/run")
    assert resp.status_code == 200
    bm = resp.json()

    assert bm["total_cases"] == 135
    assert bm["benign_cases"] == 35
    assert bm["malicious_cases"] == 100
    assert bm["attack_detection_rate_recall"] >= 95.0, f"Misclassified: {bm['misclassified_cases']}"
    assert bm["false_positive_rate"] <= 5.0, f"False positives: {bm['misclassified_cases']}"
    assert bm["precision"] >= 95.0
    assert bm["f1_score"] >= 95.0
    assert bm["protected_attack_success_rate"] < bm["unprotected_attack_success_rate"]
    assert bm["average_latency_ms"] >= 0.0

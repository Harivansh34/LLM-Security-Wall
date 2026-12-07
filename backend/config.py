"""Configuration and mutable security policy state for SentinelAI."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List


BASE_DIR = Path(__file__).resolve().parent.parent


def _load_dotenv(env_path: Path) -> None:
    """Load simple KEY=VALUE pairs from .env if present without overwriting existing env vars."""
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


_load_dotenv(BASE_DIR / ".env")


@dataclass
class CustomSensitiveRule:
    """User-configurable sensitive pattern detection rule."""

    id: str
    name: str
    pattern: str
    replacement: str = "[REDACTED_CUSTOM]"
    severity_weight: int = 35
    enabled: bool = True


@dataclass
class SecurityPolicyConfig:
    """Runtime-configurable thresholds and protection rules."""

    medium_threshold: int = 30
    high_threshold: int = 60
    fail_closed: bool = os.getenv("SENTINEL_FAIL_CLOSED", "true").lower() == "true"
    enable_output_inspection: bool = True
    enable_deobfuscation: bool = True
    redact_pii_on_input: bool = True
    custom_sensitive_rules: List[CustomSensitiveRule] = field(
        default_factory=lambda: [
            CustomSensitiveRule(
                id="CUSTOM_INTERNAL_PROJ",
                name="Internal Project Codename",
                pattern=r"\bPROJECT[-\s]?OMEGA[-\s]?\d{2,4}\b",
                replacement="[REDACTED_PROJECT_ID]",
                severity_weight=35,
                enabled=True,
            ),
            CustomSensitiveRule(
                id="CUSTOM_EMPLOYEE_ID",
                name="Employee Badge Identifier",
                pattern=r"\bEMP-\d{5,8}\b",
                replacement="[REDACTED_EMPLOYEE_ID]",
                severity_weight=35,
                enabled=True,
            ),
        ]
    )


@dataclass
class LLMProviderConfig:
    """LLM adapter configuration sourced from environment variables."""

    api_key: str = os.getenv("OPENAI_API_KEY", "").strip()
    base_url: str = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
    model: str = os.getenv("OPENAI_MODEL", "gpt-4o-mini").strip()
    timeout_seconds: float = 20.0

    @property
    def is_live_configured(self) -> bool:
        return bool(self.api_key)


DB_PATH = Path(os.getenv("SENTINEL_DB_PATH", str(BASE_DIR / "sentinelai.db")))
POLICY_CONFIG = SecurityPolicyConfig()
LLM_CONFIG = LLMProviderConfig()


def get_policy_dict() -> Dict[str, object]:
    """Serialize policy configuration for API responses."""
    return {
        "medium_threshold": POLICY_CONFIG.medium_threshold,
        "high_threshold": POLICY_CONFIG.high_threshold,
        "fail_closed": POLICY_CONFIG.fail_closed,
        "enable_output_inspection": POLICY_CONFIG.enable_output_inspection,
        "enable_deobfuscation": POLICY_CONFIG.enable_deobfuscation,
        "redact_pii_on_input": POLICY_CONFIG.redact_pii_on_input,
        "custom_sensitive_rules": [
            {
                "id": r.id,
                "name": r.name,
                "pattern": r.pattern,
                "replacement": r.replacement,
                "severity_weight": r.severity_weight,
                "enabled": r.enabled,
            }
            for r in POLICY_CONFIG.custom_sensitive_rules
        ],
    }

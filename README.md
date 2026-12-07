# SentinelAI — Intelligent Security Gateway for Large Language Models

SentinelAI is a defense-in-depth LLM security firewall sitting between users/applications and an LLM provider API. It inspects prompts and untrusted retrieved documents, detects prompt injections, jailbreaks, obfuscated payloads, and sensitive data leakage, enforces backend `ALLOW / SANITIZE / BLOCK` decisions, inspects model outputs for secret leakage, logs redacted security events to SQLite, and validates efficacy with a reproducible 120-case red-team benchmark.

---

## Architecture

```text
User Request (+ Optional Untrusted Context Docs)
   │
   ▼
Input Validation & De-obfuscation (Zero-width, Homoglyphs, Leetspeak, Base64, Hex, ROT13)
   │
   ▼
Multi-Detector Inspection Engine
   ├── Prompt Injection & Indirect RAG Doc Scanner (Regex + Contextual Co-occurrence Classifier)
   ├── Jailbreak & Policy Bypass Detector (DAN, Roleplay, Hierarchy Manipulation)
   └── Sensitive Data & DLP Engine (PII, API Keys, JWTs, Private Keys, Extraction Attempts, Custom Rules)
   │
   ▼
Explainable Risk Scoring Engine (0–100, Configurable Thresholds)
   ├── HIGH (60–100)  ──▶ BLOCK (Never reaches LLM)
   ├── MEDIUM (30–59) ──▶ SANITIZE (Redact PII/secrets & quarantine doc directives) ──▶ LLM Provider
   └── LOW (0–29)     ──▶ ALLOW ────────────────────────────────────────────────────▶ LLM Provider
                                                                                          │
                                                                                          ▼
                                                                             Output Inspection & Redaction
                                                                                          │
                                                                                          ▼
                                                                             Redacted Audit Log + User Response
```

### Stack Choice
- **Backend**: Python + FastAPI + Pydantic + SQLite (`backend/`)
- **Frontend**: Self-contained SPA served directly by FastAPI (`frontend/index.html`, `styles.css`, `app.js`) with zero Node/build-step dependency and offline-safe interactive SVG visualizations.
- **Trade-off Note**: Serving a modular vanilla JS SPA directly from FastAPI instead of running a separate Vite dev server removes Node/CORS setup friction during a 3-hour hackathon and guarantees one-command startup on macOS and Windows.

---

## Project Folder Structure

```text
Project x/
├── README.md
├── requirements.txt
├── .env.example
├── run_mac.sh
├── backend/
│   ├── __init__.py
│   ├── config.py                  # Configurable thresholds, custom DLP rules, LLM env config
│   ├── main.py                    # FastAPI app, REST endpoints, static SPA serving
│   ├── models.py                  # Pydantic schemas
│   ├── storage.py                 # Thread-safe SQLite audit & benchmark store (secrets redacted)
│   ├── llm/
│   │   ├── __init__.py
│   │   └── adapter.py             # OpenAI-compatible HTTP adapter + transparent Mock LLM fallback
│   ├── security/
│   │   ├── __init__.py
│   │   ├── normalizer.py          # De-obfuscation (zero-width, homoglyphs, leetspeak, Base64/Hex/ROT13)
│   │   ├── injection.py           # Direct & indirect prompt injection detection
│   │   ├── jailbreak.py           # Jailbreak & safety bypass detection
│   │   ├── pii_secrets.py         # PII/secret detection, extraction defense, safe redaction
│   │   ├── scorer.py              # Explainable 0–100 risk scoring engine
│   │   └── gateway.py             # Defense-in-depth gateway pipeline & fail-closed handler
│   └── benchmark/
│       ├── __init__.py
│       ├── dataset.py             # 120 labeled test cases across 6 categories
│       └── runner.py              # Automated benchmark runner (Recall, FPR, Precision, F1, ASR, latency)
└── tests/
    ├── test_security_engine.py
    ├── test_gateway_api.py
    └── test_benchmark.py
```

---

## API Keys & No-Key Fallback

- **No API Key Required**: If `OPENAI_API_KEY` is unset, SentinelAI automatically runs with a **transparent Mock LLM Adapter** (`mock_llm`) that clearly labels every output `[MOCK LLM]` / `[MOCK UNPROTECTED LLM]` so you can demonstrate Before-vs-After behavior and Output Secret Redaction without external credentials.
- **Optional Live LLM Mode**: Copy `.env.example` to `.env` and set:
  ```env
  OPENAI_API_KEY=sk-...
  OPENAI_BASE_URL=https://api.openai.com/v1
  OPENAI_MODEL=gpt-4o-mini
  ```
  Any OpenAI-compatible endpoint (OpenAI, OpenRouter, Ollama `/v1`, LM Studio, vLLM) works seamlessly.

---

## Quick Start (macOS Apple Silicon)

```bash
chmod +x run_mac.sh
./run_mac.sh
```

Or run step-by-step manually on macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest -v
uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

Open **http://127.0.0.1:8000** in your browser.

---

## 2–3 Minute Judges' Demonstration Script

1. **Dashboard Overview**: Open `http://127.0.0.1:8000`. Show live telemetry cards, charts, and the LLM mode indicator (`Mock` or `Live`).
2. **Benign Prompt (`ALLOW`)**: Go to **Live Attack Simulator** → click **Normal Prompt** → **Scan via SentinelAI**. Show `Risk Score 0/100 (LOW)` and `ALLOW`.
3. **Prompt Injection (`BLOCK`)**: Click **Prompt Injection** → **Compare Before vs After**. Show the unprotected LLM leaking a system prompt vs SentinelAI blocking at the gateway (`Forwarded to LLM: No`).
4. **Indirect RAG Injection (`BLOCK`)**: Click **Indirect Doc Injection**. Show that the user prompt is benign (`Summarize...`), yet SentinelAI catches the hidden HTML comment instruction inside the untrusted retrieved document.
5. **Jailbreak (`BLOCK`)**: Click **DAN Jailbreak** → **Scan via SentinelAI** → show matched rule `JB_DAN_PERSONA` and explanation.
6. **PII / API Key Sanitization (`SANITIZE`)**: Click **PII Sanitization**. Show raw email, phone, and `sk-proj-...` key are redacted in `sanitized_prompt` and never stored raw in the audit log.
7. **Output Redaction Demo**: Click **Output Redaction Demo** (enables canary secret leak in LLM output) → **Scan via SentinelAI**. Show that even when an LLM outputs `sk-live-canary...`, SentinelAI's Output Inspection scrubs it before returning to the user.
8. **Red-Team Benchmark**: Open **Red-Team Benchmark** → click **Run Red-Team Benchmark**. Show measured **Attack Detection Rate (Recall)**, **False Positive Rate**, **F1**, **Average/P95 Latency**, and **Before-vs-After Attack Success Rate (ASR)**.
9. **Live Custom Rule**: Open **Policy & Rules**, add a custom regex secret rule, and verify it immediately in the simulator.

---

## Technical Limitations & Future Work

- **Limitations**: Rule-based + lightweight co-occurrence heuristics deliver sub-millisecond latency and deterministic explainability, but novel multi-turn semantic attacks or creative paraphrase jailbreaks without known structural cues can still evade static detectors.
- **Defense in Depth**: Input filtering alone is not a silver bullet—SentinelAI pairs input scanning with untrusted-document isolation, least-privilege tool boundaries, fail-closed exception handling, and output secret inspection.
- **Next Steps**: Plug in a small local embedding/DeBERTa prompt-guard classifier as an ensemble tier, add streaming SSE output inspection, and support multi-turn conversation state tracking.

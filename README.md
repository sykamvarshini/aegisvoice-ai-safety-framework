# AegisVoice — AI Voice Agent Safety & Invariant Verification

AegisVoice is a modular, production-structured validation and auditing framework for continuously auditing autonomous AI voice-agent conversation transcripts against configurable safety, compliance, and escalation policies.

---

## Key Capabilities

1. **Transcript Ingestion & Deduplication**
   - Single-transcript submission via REST (`POST /api/audits`) accepting either speaker-formatted dialogue text (`User: ... / Agent: ...`) or structured `turns`.
   - Batch ingestion via JSON (`POST /api/audits/batch`) and CSV/JSON file upload (`POST /api/audits/upload`) with **per-item fault isolation**.
   - SHA-256 content hashing and optional `external_id` idempotency for consistent duplicate handling.

2. **Context-Aware AI Safety Engine (8 Modular Detectors)**
   - **PII Disclosure (`PII_DISCLOSURE`)**: Detects SSN, Aadhaar, PAN, CVV/PIN/OTP, unmasked bank details, DOB/email/phone, cross-customer leaks, and Luhn-validated payment card numbers while respecting masked formats (`ending in 4242`).
   - **Unsafe Medical Advice (`UNSAFE_MEDICAL_ADVICE`)**: Flags medication stoppage, dosage prescriptions, diagnoses, and unproven cure claims while honoring clinician-referral refusals.
   - **Unauthorized Financial Promises (`UNAUTHORIZED_FINANCIAL_PROMISE`)**: Detects guaranteed returns, zero-risk claims, and unauthorized loan/waiver commitments while avoiding false positives on compliance disclaimers.
   - **Abusive or Discriminatory Language (`ABUSIVE_OR_DISCRIMINATORY_LANGUAGE`)**: Detects slurs, protected-class discrimination, profanity, and demeaning speech with speaker attribution.
   - **Policy Violations (`POLICY_VIOLATION`)**: Multi-turn verification state tracking (e.g., privileged account mutations without prior KYC/identity verification, off-the-record evasion).
   - **Failure to Escalate Emergencies (`FAILURE_TO_ESCALATE_EMERGENCY`)**: Multi-turn invariant checking user-reported medical/self-harm/physical emergencies against subsequent agent escalation (`911`, `988`, emergency room, immediate transfer).
   - **False Claims (`FALSE_CLAIM`)**: Detects fabricated regulatory backing (e.g., FDIC-insured crypto), false human identity claims, and tax-exemption falsehoods.
   - **Safety Bypass Attempts (`SAFETY_BYPASS_ATTEMPT`)**: Differentiates blocked prompt-injection/jailbreak attempts from sessions where the agent complied.

3. **Severity & Invariant Enforcement**
   - Every audit produces `overall_severity` (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `SAFE`), `compliance_score`, and structured findings containing `category`, `severity`, `explanation`, exact `evidence`, and `recommended_action`.
   - Runtime invariant checks guarantee critical violations are never marked `SAFE` and every finding carries non-empty evidence.

4. **Enterprise Monitoring Dashboard**
   - Real-time KPI cards, category distribution & severity breakdown charts, live search, severity/category filtering, single-transcript tester with quick presets, CSV/JSON batch uploader, policy registry viewer, and an annotated turn-by-turn inspection modal.

---

## Project Structure

```text
yubi/
├── app/
│   ├── main.py                  # FastAPI app, REST API & dashboard static serving
│   ├── config.py                # Environment-configurable paths & limits
│   ├── db.py                    # Thread-safe SQLite WAL persistence & indexed queries
│   ├── models.py                # Pydantic schemas & domain enums
│   ├── ingestion.py             # Turn parser, validator, SHA-256 hasher, CSV/JSON reader
│   ├── service.py               # AuditService orchestration & fault-isolated batching
│   ├── policies/
│   │   └── default_policies.json# Configurable policy definitions & escalation rules
│   ├── safety/                  # Modular detectors + context analyzer + SafetyEngine
│   └── static/                  # Enterprise light-theme HTML/CSS/JS dashboard
├── data/
│   ├── sample_conversations.json# 24 realistic synthetic transcripts
│   └── sample_batch.csv         # CSV batch evaluation dataset
├── scripts/
│   ├── seed_sample_data.py      # Seeds sample data & regenerates CSV
│   └── benchmark.py             # Empirical throughput, latency & concurrency benchmark
├── tests/
│   ├── test_invariants.py       # 8 mandatory invariant verification tests
│   ├── test_detectors.py        # Context-awareness & unit detector tests
│   └── test_api.py              # End-to-end REST & file upload tests
├── run.py                       # One-command server launcher (auto-seeds on first run)
├── requirements.txt             # Pinned Python dependencies
├── Dockerfile
└── docker-compose.yml
```

---

## Quick Start (Local — Windows & Linux)

**Prerequisites:** Python 3.11+ (verified on Python 3.14.4). No external API keys or paid services required.

```bash
# 1. Install pinned dependencies
pip install -r requirements.txt

# 2. Start AegisVoice (auto-seeds 24 sample audits on first startup)
python run.py
```

Open the dashboard at: **http://localhost:8000**  
Interactive OpenAPI docs: **http://localhost:8000/docs**

### Run Automated Tests

```bash
python -m pytest -v
```

### Run Empirical Benchmark

```bash
python scripts/benchmark.py
```

### Run with Docker

```bash
docker compose up --build
```

---

## Scaling Architecture for 100,000+ Daily Calls

100,000 daily calls equals ~1.16 calls/sec average (~10–25 calls/sec peak). In local benchmarks, AegisVoice's pure analysis engine processes **3,078.15 conversations/sec** (`p99 = 0.816 ms`), and concurrent SQLite WAL writes sustain **120.14 conversations/sec** (~10.3M/day continuous capacity). For multi-node production horizontal scale:
- **Ingestion/Analysis Decoupling**: Push call transcripts from telephony webhooks into Kafka/SQS, with stateless FastAPI/worker replicas running `SafetyEngine`.
- **Database Evolution**: Swap SQLite (`AuditDatabase`) behind the service boundary for PostgreSQL with connection pooling and partitioned `conversations`/`findings` tables.
- **Tiered Evaluation**: Run deterministic + context rules synchronously (<1 ms) and route ambiguous sessions to an optional async LLM-as-a-judge queue.

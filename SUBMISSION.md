# Yubi Engineering Campus Challenge — Submission

**Problem Statement 4: AI Voice Agent Safety & Invariant Verification**  
**Project Name:** AegisVoice

---

## 1. Problem Definition

Autonomous AI voice agents handling financial, healthcare, and customer support calls can leak PII, give dangerous medical advice, make illegal financial guarantees, bypass KYC rules, hallucinate regulatory protection, or fail to escalate life-threatening emergencies. Manual call sampling catches less than 2% of interactions. AegisVoice provides continuous, automated post-call and batch transcript auditing with strict safety invariants.

## 2. Solution Approach & Use Case

AegisVoice models an enterprise compliance control plane for voice-AI teams (e.g., lending desks, wealth advisory, and patient triage). Transcripts are normalized into speaker-attributed turns and evaluated across 8 configurable policy detectors combining deterministic pattern matching, Luhn checksums, refusal/negation clause analysis, and multi-turn state verification (such as checking whether a user emergency was escalated by subsequent agent turns, or whether KYC occurred before privileged account mutations). Every finding outputs severity (`CRITICAL`–`SAFE`), exact transcript evidence, explanation, and corrective action.

## 3. User Interface Design

The enterprise light-theme dashboard (`app/static/`) requires zero external CDN dependencies and exposes four views:
- **Monitoring Dashboard:** KPI strip (total audits, violations, critical count, compliance %, average latency), category bar chart, severity donut chart, and a searchable/filterable Audit Ledger.
- **Conversation Inspection Modal:** Metadata strip, compliance score, structured finding cards with highlighted evidence, and turn-by-turn annotated transcript highlighting flagged turns.
- **Submit Transcript:** Live submission form with one-click safety presets (`Emergency Failure`, `PII Leak`, `Financial Guarantee`, `Safe Refusal`).
- **Batch Upload & Policies:** Drag-and-drop CSV/JSON uploader with isolated row error reporting, plus a live policy registry viewer.

## 4. System Architecture & Technical Approach

AegisVoice separates ingestion, analysis, invariant enforcement, and persistence:
1. **API Layer (`app/main.py`):** FastAPI endpoints for single audits, JSON/CSV batch uploads, metrics, filtering, and policy inspection.
2. **Ingestion (`app/ingestion.py`):** Normalizes raw strings or structured turns, rejects malformed inputs (`422`), handles empty transcripts explicitly, and computes canonical SHA-256 hashes.
3. **Safety Engine (`app/safety/`):** Loads `default_policies.json` and runs 8 modular `BaseDetector` implementations plus `context.py` clause-level negation and Luhn validation.
4. **Persistence (`app/db.py`):** SQLite configured in `WAL` mode with `busy_timeout=10000`, indexed lookups, and an `RLock` serializing `BEGIN IMMEDIATE` write transactions.

## 5. Invariants, Concurrency & Edge Conditions

Eight automated invariant tests (`tests/test_invariants.py`) verify:
1. Every valid transcript receives a persisted audit with a unique `conversation_id`.
2. Critical violations never classify as `SAFE` (`overall_severity == max(finding.severity)`).
3. Every finding contains non-empty evidence, explanation, and corrective action.
4. Invalid inputs (missing fields, wrong types, oversized payloads, invalid JSON) return HTTP `422`.
5. Duplicate transcripts/external IDs return consistent deduplicated results.
6. Malformed batch items fail in isolation without halting valid rows.
7. Empty/whitespace transcripts and `turns: []` audit cleanly (`is_empty=True`, `SAFE`).
8. Concurrent multi-threaded requests (`24` parallel writes across `8` threads) complete without DB lock errors or record corruption.

## 6. Empirical Benchmarks & Performance Metrics

Measured locally using `scripts/benchmark.py` (500 conversations, 8 worker threads) on Windows 11 (`10.0.26300-SP0`), Python `3.14.4`, 22 logical CPUs:

| Benchmark Mode | Throughput | p50 Latency | p95 Latency | p99 Latency |
| --- | --- | --- | --- | --- |
| Engine Evaluation Only | 3,078.15 conv/s | 0.295 ms | 0.574 ms | 0.816 ms |
| End-to-End Sequential (SQLite WAL) | 85.04 conv/s | 10.982 ms | 17.971 ms | 20.734 ms |
| End-to-End Concurrent (8 Threads) | 120.14 conv/s | 63.571 ms | 83.387 ms | 89.864 ms |

All 500 concurrent records persisted intact. At 120.14 conv/s, single-node capacity comfortably exceeds 100,000 daily calls (~1.16 avg calls/s).

## 7. Trade-Off Analysis & Scalability Limits

- **Deterministic + Context Rules vs. LLM Judges:** Rules deliver sub-millisecond deterministic audits with zero external API keys, though subtle sarcasm or novel slang may evade regex/clause heuristics. Adding an async LLM judge only for borderline transcripts preserves latency.
- **SQLite WAL vs. PostgreSQL:** SQLite enables single-command zero-config deployment and ~120 writes/s, but its single-writer lock caps horizontal scaling. Replacing `AuditDatabase` with PostgreSQL and decoupling ingestion via a message broker (Kafka/SQS) scales stateless `SafetyEngine` workers horizontally.

## 8. AI Assistance Audit Log

**AI Tools Used:** Antigravity coding assistant (Gemini 4 Hydrogen) for scaffolding, modular detector implementation, test authoring, and documentation.  
**Real Logic Issues Identified & Fixed During Development:**
1. *SQLite Transaction Commit Mismatch:* The initial `AuditDatabase.init_schema()` executed `conn.executescript()` inside `write_tx()`. Because Python's `sqlite3.executescript()` issues an implicit `COMMIT` beforehand, `write_tx()` failed on exit with `sqlite3.OperationalError: cannot commit - no transaction is active`. Fixed by running DDL directly under `_write_lock` and checking `conn.in_transaction` in `write_tx()`.
2. *Batch Schema Over-Rejection:* `BatchJsonRequest` typed `items` as `list[dict[str, Any]]`, causing Pydantic to reject an entire mixed batch (`422`) when one item was a raw string instead of isolating it. Changed `items` to `list[Any]` so `audit_batch` isolates malformed entries cleanly.

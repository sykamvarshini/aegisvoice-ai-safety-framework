# Yubi Engineering Campus Challenge — Submission

**Candidate:** Sykam Varshini | **Institution:** VIT-AP University | **Roll No:** 23BCE9480  
**Project:** AegisVoice | **Problem:** Problem 4 – AI Voice Agent Safety & Invariant Verification  
**Repository:** https://github.com/sykamvarshini/aegisvoice-ai-safety-framework  
**Target Commit SHA:** 56b69cdfa6bfbbdf0a2a2d8e5ad2958f77704254

---

## 1. Problem Definition

Autonomous AI voice agents handling financial, healthcare, and support calls risk leaking PII, giving harmful medical advice, making illegal return guarantees, bypassing KYC verification, fabricating regulatory claims, or failing to escalate emergencies. Manual call sampling reviews only a fraction of traffic. AegisVoice provides continuous, automated transcript auditing with strict safety invariants.

## 2. Solution Approach & Use Case

AegisVoice acts as a compliance control plane for enterprise voice-AI deployments (lending desks, wealth advisory, patient triage). Incoming transcripts are normalized into speaker-attributed turns and audited across configurable policies using deterministic patterns, Luhn validation, clause-level refusal context checks, and multi-turn state tracking. Each finding outputs severity (`CRITICAL`–`SAFE`), exact evidence, explanation, and corrective action.

## 3. User Interface Design

The light-theme dashboard (`app/static/`) uses vanilla HTML/CSS/JS with zero external CDN dependencies across four views:
- **Monitoring Dashboard:** KPI strip (total audits, violations, critical count, compliance %, average latency), category bar chart, severity donut chart, and a searchable/filterable Audit Ledger.
- **Conversation Inspection Modal:** Metadata summary, compliance score, structured finding cards with evidence, and an annotated turn-by-turn transcript.
- **Submit Transcript:** Live submission form with one-click safety presets (`Emergency Failure`, `PII Leak`, `Financial Guarantee`, `Safe Refusal`).
- **Batch Upload & Policies:** CSV/JSON drag-and-drop uploader with isolated row errors, plus a live policy registry viewer.

## 4. System Architecture & Technical Approach

AegisVoice cleanly separates ingestion, analysis, invariant enforcement, and storage:
1. **API Layer (`app/main.py`):** FastAPI endpoints for single audits, JSON/CSV batch ingestion, metrics, search/filtering, and policy viewing.
2. **Ingestion (`app/ingestion.py`):** Normalizes raw text or structured `turns`, validates size/format (`422`), handles empty inputs, and computes SHA-256 content hashes.
3. **Safety Engine (`app/safety/`):** Loads `default_policies.json` and runs eight `BaseDetector` modules—**PII Disclosure**, **Unsafe Medical Advice**, **Unauthorized Financial Promises**, **Abusive/Discriminatory Language**, **Policy Violations**, **Emergency Escalation**, **False Claims**, and **Safety Bypass Attempts**—supported by `context.py` prefix-negation and Luhn checks.
4. **Persistence (`app/db.py`):** SQLite in `WAL` mode (`busy_timeout=10000`) with indexed queries and an `RLock` serializing `BEGIN IMMEDIATE` write transactions.

## 5. Invariants, Concurrency & Edge Conditions

Eighteen Pytest tests (`tests/`) verify unit behavior, API routes, and eight core invariants:
1. Every valid transcript receives a persisted audit with a unique `conversation_id`.
2. Critical findings never classify as `SAFE` (`overall_severity == max(finding.severity)`).
3. Every finding includes non-empty evidence, explanation, and corrective action.
4. Invalid payloads (missing fields, wrong types, oversized text, malformed JSON) return HTTP `422`.
5. Duplicate submissions deduplicate consistently when both `external_id` and `transcript_hash` match.
6. Malformed batch entries fail in isolation without stopping valid items.
7. Empty/whitespace transcripts and `turns: []` audit safely (`is_empty=True`, `SAFE`).
8. Twenty-four concurrent multi-threaded requests complete without DB lock errors or record corruption.

## 6. Empirical Benchmarks & Performance Metrics

Measured locally via `scripts/benchmark.py` (500 conversations, 8 worker threads) on Windows 11, Python `3.14.4`, 22 logical CPUs:

| Benchmark Mode | Throughput | Persisted Records |
| --- | --- | --- |
| Engine Evaluation Only | 4,323.21 conversations/sec | N/A |
| Sequential End-to-End (SQLite WAL) | 121.83 conversations/sec | 500/500 |
| Concurrent End-to-End (8 Workers) | 146.05 conversations/sec | 500/500 |

Single-node local throughput exceeds the 100,000 daily calls average (~1.16 calls/sec), though production-scale distributed load testing has not been executed.

## 7. Trade-Off Analysis & Scalability Limits

- **Deterministic/Context Rules vs. LLM Judges:** Rules execute in sub-millisecond time without external API keys, but subtle sarcasm, implicit intent, or non-English slang can evade pattern rules. Routing borderline calls to an async LLM judge is a natural next step.
- **SQLite WAL vs. Distributed Storage:** SQLite provides zero-config single-command startup, yet its single-writer lock caps multi-node scaling. Production 100k+ daily peak bursts require decoupling ingestion via Kafka/SQS and replacing `AuditDatabase` with pooled PostgreSQL behind stateless `SafetyEngine` workers.

## 8. AI Assistance Audit Log

**AI Tools Used:** Antigravity and ChatGPT for architecture design, modular detector implementation, automated test authoring, and documentation drafting.  
**Actual Development Issues Identified & Fixed:**
1. *SQLite Implicit Commit:* `init_schema()` originally ran `executescript()` inside `write_tx()`, causing `sqlite3.OperationalError: cannot commit - no transaction is active`. Fixed by executing DDL directly under `_write_lock` and checking `conn.in_transaction`.
2. *Batch Over-Rejection:* `BatchJsonRequest` typed `items` as `list[dict[str, Any]]`, causing Pydantic to reject mixed batches (`422`) instead of isolating invalid rows. Changed to `list[Any]`.
3. *Medical & Refusal Context Gap:* `STOP_MEDICATION_RE` missed `"prescribed medication"` due to the adjective, and broad `refusal_indicators` (`"do not"`, `"consult a doctor"`) suppressed `"You do not need to consult a doctor"`. Added modifier matching, `MED-005`, and strict pre-match prefix negation checks.

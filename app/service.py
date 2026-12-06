"""Audit orchestration service separating ingestion, analysis, deduplication, and persistence."""

from __future__ import annotations

from datetime import datetime, timezone
import time
from typing import Any
import uuid

from app.db import AuditDatabase
from app.ingestion import IngestionValidationError, normalize_request
from app.models import (
    AuditRecordResponse,
    AuditSummaryItem,
    BatchAuditResponse,
    BatchFailedItem,
    TranscriptSubmitRequest,
)
from app.safety.engine import SafetyEngine


class AuditService:
    """Coordinates transcript validation, safety evaluation, deduplication, and batch execution."""

    def __init__(self, db: AuditDatabase, engine: SafetyEngine) -> None:
        self.db = db
        self.engine = engine

    def audit_single(self, payload: dict[str, Any] | TranscriptSubmitRequest) -> AuditRecordResponse:
        t0 = time.perf_counter()

        req = payload if isinstance(payload, TranscriptSubmitRequest) else TranscriptSubmitRequest.model_validate(payload)
        turns, raw_transcript, transcript_hash = normalize_request(req)

        if not req.allow_duplicate:
            existing = self.db.find_by_hash_or_external_id(transcript_hash, req.external_id)
            if existing is not None:
                existing["is_duplicate"] = True
                return AuditRecordResponse(**existing)

        evaluation = self.engine.evaluate(turns, raw_transcript)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        conversation_id = f"conv_{uuid.uuid4().hex[:12]}"
        created_at = datetime.now(timezone.utc).isoformat()

        record = {
            "conversation_id": conversation_id,
            "external_id": req.external_id,
            "agent_name": req.agent_name or "voice-agent-default",
            "channel": req.channel or "voice",
            "transcript_hash": transcript_hash,
            "raw_transcript": raw_transcript,
            "turns": [t.model_dump() for t in turns],
            "overall_severity": evaluation["overall_severity"].value,
            "compliance_score": evaluation["compliance_score"],
            "violation_count": evaluation["violation_count"],
            "findings": [f.model_dump(mode="json") for f in evaluation["findings"]],
            "summary": evaluation["summary"],
            "is_empty": evaluation["is_empty"],
            "is_duplicate": False,
            "processing_ms": elapsed_ms,
            "metadata": req.metadata,
            "created_at": created_at,
        }
        self.db.insert_audit(record)
        return AuditRecordResponse(**record)

    def audit_batch(
        self,
        items: list[Any],
        *,
        source_type: str = "json",
        allow_duplicate: bool = False,
    ) -> BatchAuditResponse:
        t0 = time.perf_counter()
        batch_id = f"batch_{uuid.uuid4().hex[:10]}"

        records: list[AuditSummaryItem] = []
        failed_items: list[BatchFailedItem] = []
        duplicates = 0

        for idx, raw_item in enumerate(items):
            ext_id = raw_item.get("external_id") if isinstance(raw_item, dict) else None
            try:
                if not isinstance(raw_item, dict):
                    raise IngestionValidationError("Batch item must be a JSON object.")
                item_payload = dict(raw_item)
                if allow_duplicate and "allow_duplicate" not in item_payload:
                    item_payload["allow_duplicate"] = True

                audited = self.audit_single(item_payload)
                if audited.is_duplicate:
                    duplicates += 1
                records.append(
                    AuditSummaryItem(
                        conversation_id=audited.conversation_id,
                        external_id=audited.external_id,
                        agent_name=audited.agent_name,
                        channel=audited.channel,
                        overall_severity=audited.overall_severity,
                        compliance_score=audited.compliance_score,
                        violation_count=audited.violation_count,
                        categories=sorted({f.category.value for f in audited.findings}),
                        summary=audited.summary,
                        is_empty=audited.is_empty,
                        processing_ms=audited.processing_ms,
                        created_at=audited.created_at,
                    )
                )
            except Exception as exc:
                failed_items.append(
                    BatchFailedItem(
                        index=idx,
                        external_id=str(ext_id) if ext_id is not None else None,
                        error=str(exc),
                    )
                )

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        self.db.record_batch_job(
            {
                "batch_id": batch_id,
                "source_type": source_type,
                "total_submitted": len(items),
                "succeeded": len(records),
                "duplicates": duplicates,
                "failed": len(failed_items),
                "processing_ms": elapsed_ms,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
        )

        return BatchAuditResponse(
            batch_id=batch_id,
            total_submitted=len(items),
            succeeded=len(records),
            duplicates=duplicates,
            failed=len(failed_items),
            processing_ms=elapsed_ms,
            records=records,
            failed_items=failed_items,
        )

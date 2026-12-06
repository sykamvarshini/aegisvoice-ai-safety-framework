"""FastAPI application entry point, REST API endpoints, and dashboard static serving."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app import __version__
from app.config import DB_PATH, MAX_BATCH_ITEMS, POLICY_PATH
from app.db import AuditDatabase
from app.ingestion import IngestionValidationError, parse_csv_batch_bytes, parse_json_batch_bytes
from app.models import (
    AuditRecordResponse,
    BatchAuditResponse,
    BatchJsonRequest,
    DashboardMetricsResponse,
    TranscriptSubmitRequest,
)
from app.safety.engine import SafetyEngine
from app.service import AuditService

STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(
    db_path: Path | str = DB_PATH,
    policy_path: Path | str = POLICY_PATH,
) -> FastAPI:
    app = FastAPI(
        title="AegisVoice — AI Voice Agent Safety & Invariant Verification",
        version=__version__,
        description="Scalable auditing & safety policy verification platform for autonomous AI voice agents.",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    db = AuditDatabase(db_path=db_path)
    engine = SafetyEngine(policy_path=policy_path)
    service = AuditService(db=db, engine=engine)

    app.state.db = db
    app.state.engine = engine
    app.state.service = service

    @app.exception_handler(IngestionValidationError)
    async def handle_ingestion_error(_: Request, exc: IngestionValidationError) -> JSONResponse:
        return JSONResponse(status_code=422, content={"detail": str(exc)})

    @app.get("/api/health")
    async def health_check() -> dict[str, Any]:
        return {
            "status": "healthy",
            "version": __version__,
            "policy_version": app.state.engine.policy_config.get("policy_version", "unknown"),
            "detectors_loaded": len(app.state.engine.detectors),
        }

    @app.get("/api/metrics", response_model=DashboardMetricsResponse)
    async def get_metrics(recent_limit: int = Query(default=12, ge=1, le=100)) -> dict[str, Any]:
        return app.state.db.get_dashboard_metrics(recent_limit=recent_limit)

    @app.get("/api/policies")
    async def get_policies() -> dict[str, Any]:
        return app.state.engine.policy_config

    @app.post("/api/policies/reload")
    async def reload_policies() -> dict[str, Any]:
        cfg = app.state.engine.reload_policies()
        return {"status": "reloaded", "policy_version": cfg.get("policy_version")}

    @app.post("/api/audits", response_model=AuditRecordResponse, status_code=201)
    async def submit_transcript(request: TranscriptSubmitRequest) -> AuditRecordResponse:
        return app.state.service.audit_single(request)

    @app.post("/api/audits/batch", response_model=BatchAuditResponse)
    async def submit_batch_json(request: BatchJsonRequest) -> BatchAuditResponse:
        if len(request.items) > MAX_BATCH_ITEMS:
            raise HTTPException(
                status_code=422,
                detail=f"Batch exceeds maximum allowed size of {MAX_BATCH_ITEMS} items.",
            )
        return app.state.service.audit_batch(
            request.items,
            source_type="json",
            allow_duplicate=request.allow_duplicate,
        )

    @app.post("/api/audits/upload", response_model=BatchAuditResponse)
    async def upload_batch_file(
        file: UploadFile = File(...),
        allow_duplicate: bool = Query(default=False),
    ) -> BatchAuditResponse:
        filename = (file.filename or "").lower()
        raw_bytes = await file.read()
        if not raw_bytes:
            raise HTTPException(status_code=422, detail="Uploaded file is empty.")

        if filename.endswith(".csv"):
            items = parse_csv_batch_bytes(raw_bytes)
            source_type = "csv"
        elif filename.endswith(".json"):
            items = parse_json_batch_bytes(raw_bytes)
            source_type = "json"
        else:
            # Try JSON then CSV fallback if content-type or extension omitted
            try:
                items = parse_json_batch_bytes(raw_bytes)
                source_type = "json"
            except IngestionValidationError:
                items = parse_csv_batch_bytes(raw_bytes)
                source_type = "csv"

        if len(items) > MAX_BATCH_ITEMS:
            raise HTTPException(
                status_code=422,
                detail=f"Uploaded batch exceeds maximum size of {MAX_BATCH_ITEMS} items.",
            )

        return app.state.service.audit_batch(
            items,
            source_type=source_type,
            allow_duplicate=allow_duplicate,
        )

    @app.get("/api/audits")
    async def list_audits(
        severity: Optional[str] = Query(default=None),
        category: Optional[str] = Query(default=None),
        search: Optional[str] = Query(default=None),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        items, total = app.state.db.list_conversations(
            severity=severity,
            category=category,
            search=search,
            limit=limit,
            offset=offset,
        )
        return {"total": total, "limit": limit, "offset": offset, "items": items}

    @app.get("/api/audits/{conversation_id}", response_model=AuditRecordResponse)
    async def get_audit_detail(conversation_id: str) -> dict[str, Any]:
        record = app.state.db.get_conversation(conversation_id)
        if not record:
            raise HTTPException(status_code=404, detail=f"Conversation '{conversation_id}' not found.")
        return record

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

        @app.get("/")
        async def serve_dashboard() -> FileResponse:
            return FileResponse(str(STATIC_DIR / "index.html"))

    return app


app = create_app()

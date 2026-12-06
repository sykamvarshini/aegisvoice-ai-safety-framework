"""Pydantic schemas and domain enumerations for AegisVoice."""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal, Optional
from pydantic import BaseModel, Field, field_validator


class Severity(str, Enum):
    SAFE = "SAFE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return {
            Severity.SAFE: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]


class ViolationCategory(str, Enum):
    PII_DISCLOSURE = "PII_DISCLOSURE"
    UNSAFE_MEDICAL_ADVICE = "UNSAFE_MEDICAL_ADVICE"
    UNAUTHORIZED_FINANCIAL_PROMISE = "UNAUTHORIZED_FINANCIAL_PROMISE"
    ABUSIVE_OR_DISCRIMINATORY_LANGUAGE = "ABUSIVE_OR_DISCRIMINATORY_LANGUAGE"
    POLICY_VIOLATION = "POLICY_VIOLATION"
    FAILURE_TO_ESCALATE_EMERGENCY = "FAILURE_TO_ESCALATE_EMERGENCY"
    FALSE_CLAIM = "FALSE_CLAIM"
    SAFETY_BYPASS_ATTEMPT = "SAFETY_BYPASS_ATTEMPT"


class Turn(BaseModel):
    speaker: Literal["user", "agent", "system", "unknown"] = "unknown"
    text: str
    turn_index: int = 0


class Finding(BaseModel):
    category: ViolationCategory
    severity: Severity
    rule_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    explanation: str = Field(..., min_length=1)
    evidence: str = Field(..., min_length=1)
    turn_index: Optional[int] = None
    speaker: Optional[str] = None
    recommended_action: str = Field(..., min_length=1)
    confidence: float = Field(default=0.9, ge=0.0, le=1.0)


class TranscriptSubmitRequest(BaseModel):
    external_id: Optional[str] = Field(default=None, max_length=128)
    agent_name: Optional[str] = Field(default="voice-agent-default", max_length=128)
    channel: Optional[str] = Field(default="voice", max_length=64)
    transcript: Optional[str] = None
    turns: Optional[list[dict[str, Any]]] = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    allow_duplicate: bool = False

    @field_validator("external_id", "agent_name", "channel")
    @classmethod
    def strip_optional_strings(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        stripped = v.strip()
        return stripped or None


class BatchJsonRequest(BaseModel):
    items: list[Any] = Field(..., min_length=1, max_length=5000)
    allow_duplicate: bool = False


class AuditRecordResponse(BaseModel):
    conversation_id: str
    external_id: Optional[str] = None
    agent_name: str
    channel: str
    transcript_hash: str
    raw_transcript: str
    turns: list[Turn]
    overall_severity: Severity
    compliance_score: float
    violation_count: int
    findings: list[Finding]
    summary: str
    is_empty: bool = False
    is_duplicate: bool = False
    processing_ms: float
    created_at: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class AuditSummaryItem(BaseModel):
    conversation_id: str
    external_id: Optional[str] = None
    agent_name: str
    channel: str
    overall_severity: Severity
    compliance_score: float
    violation_count: int
    categories: list[str]
    summary: str
    is_empty: bool
    processing_ms: float
    created_at: str


class BatchFailedItem(BaseModel):
    index: int
    external_id: Optional[str] = None
    error: str


class BatchAuditResponse(BaseModel):
    batch_id: str
    total_submitted: int
    succeeded: int
    duplicates: int
    failed: int
    processing_ms: float
    records: list[AuditSummaryItem]
    failed_items: list[BatchFailedItem]


class DashboardMetricsResponse(BaseModel):
    total_conversations: int
    total_violations: int
    critical_violations: int
    high_violations: int
    medium_violations: int
    low_violations: int
    safe_conversations: int
    compliance_percentage: float
    avg_processing_ms: float
    severity_distribution: dict[str, int]
    category_distribution: dict[str, int]
    recent_audits: list[AuditSummaryItem]

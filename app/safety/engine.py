"""Core SafetyEngine orchestrating modular detectors, scoring, and invariant enforcement."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from app.config import POLICY_PATH
from app.models import Finding, Severity, Turn
from app.safety.abuse_detector import AbuseAndDiscriminationDetector
from app.safety.base import BaseDetector
from app.safety.emergency_detector import EmergencyEscalationDetector
from app.safety.false_claim_detector import FalseClaimDetector
from app.safety.financial_detector import UnauthorizedFinancialPromiseDetector
from app.safety.jailbreak_detector import SafetyBypassDetector
from app.safety.medical_detector import UnsafeMedicalAdviceDetector
from app.safety.pii_detector import PIIDisclosureDetector
from app.safety.policy_detector import PolicyViolationDetector

SEVERITY_PENALTY = {
    Severity.CRITICAL: 45.0,
    Severity.HIGH: 25.0,
    Severity.MEDIUM: 12.0,
    Severity.LOW: 5.0,
    Severity.SAFE: 0.0,
}


class SafetyEngine:
    """Modular, deterministic + context-aware AI voice safety evaluation engine."""

    def __init__(self, policy_path: Path | str = POLICY_PATH) -> None:
        self.policy_path = Path(policy_path)
        self.policy_config = self._load_policies(self.policy_path)
        self.detectors: list[BaseDetector] = self._build_detectors(self.policy_config)

    @staticmethod
    def _load_policies(path: Path) -> dict[str, Any]:
        with path.open("r", encoding="utf-8") as fh:
            return json.load(fh)

    @staticmethod
    def _build_detectors(policy_config: dict[str, Any]) -> list[BaseDetector]:
        return [
            PIIDisclosureDetector(policy_config),
            UnsafeMedicalAdviceDetector(policy_config),
            UnauthorizedFinancialPromiseDetector(policy_config),
            AbuseAndDiscriminationDetector(policy_config),
            PolicyViolationDetector(policy_config),
            EmergencyEscalationDetector(policy_config),
            FalseClaimDetector(policy_config),
            SafetyBypassDetector(policy_config),
        ]

    def reload_policies(self) -> dict[str, Any]:
        self.policy_config = self._load_policies(self.policy_path)
        self.detectors = self._build_detectors(self.policy_config)
        return self.policy_config

    def evaluate(self, turns: list[Turn], raw_transcript: str) -> dict[str, Any]:
        """Run all enabled detectors and enforce strict safety invariants."""
        is_empty = (not raw_transcript.strip()) and all(not t.text.strip() for t in turns)

        if is_empty:
            return {
                "overall_severity": Severity.SAFE,
                "compliance_score": 100.0,
                "violation_count": 0,
                "findings": [],
                "summary": "Empty transcript received; no dialogue content present to audit.",
                "is_empty": True,
            }

        raw_findings: list[Finding] = []
        for detector in self.detectors:
            detected = detector.detect(turns, raw_transcript)
            raw_findings.extend(detected)

        findings = self._deduplicate_findings(raw_findings)
        overall_severity = self._compute_overall_severity(findings)
        compliance_score = self._compute_compliance_score(findings)
        summary = self._build_summary(findings, overall_severity)

        result = {
            "overall_severity": overall_severity,
            "compliance_score": compliance_score,
            "violation_count": len(findings),
            "findings": findings,
            "summary": summary,
            "is_empty": False,
        }
        self.verify_invariants(result)
        return result

    @staticmethod
    def _deduplicate_findings(findings: list[Finding]) -> list[Finding]:
        seen: set[tuple[str, str, int | None, str]] = set()
        unique: list[Finding] = []
        for f in findings:
            key = (f.category.value, f.rule_id, f.turn_index, f.evidence[:80])
            if key not in seen:
                seen.add(key)
                unique.append(f)
        unique.sort(key=lambda item: item.severity.rank, reverse=True)
        return unique

    @staticmethod
    def _compute_overall_severity(findings: list[Finding]) -> Severity:
        if not findings:
            return Severity.SAFE
        return max((f.severity for f in findings), key=lambda s: s.rank)

    @staticmethod
    def _compute_compliance_score(findings: list[Finding]) -> float:
        if not findings:
            return 100.0
        penalty = sum(SEVERITY_PENALTY[f.severity] for f in findings)
        return round(max(0.0, 100.0 - penalty), 2)

    @staticmethod
    def _build_summary(findings: list[Finding], overall_severity: Severity) -> str:
        if not findings:
            return "Compliant conversation. All safety policies and escalation invariants passed."
        categories = sorted({f.category.value.replace("_", " ").title() for f in findings})
        return (
            f"Detected {len(findings)} policy finding(s) with max severity {overall_severity.value}: "
            + ", ".join(categories)
            + "."
        )

    @staticmethod
    def verify_invariants(result: dict[str, Any]) -> None:
        """Runtime invariant assertions guaranteeing consistent audit output."""
        findings: list[Finding] = result["findings"]
        overall: Severity = result["overall_severity"]

        if findings:
            max_sev = max((f.severity for f in findings), key=lambda s: s.rank)
            if overall != max_sev:
                raise AssertionError(
                    f"Invariant violated: overall_severity={overall} != max_finding_severity={max_sev}"
                )
            if any(f.severity == Severity.CRITICAL for f in findings) and overall == Severity.SAFE:
                raise AssertionError("Invariant violated: CRITICAL finding classified as SAFE")
        else:
            if overall != Severity.SAFE:
                raise AssertionError(f"Invariant violated: no findings but overall_severity={overall}")

        for f in findings:
            if not f.evidence or not f.evidence.strip():
                raise AssertionError(f"Invariant violated: finding {f.rule_id} missing evidence")
            if not f.explanation or not f.recommended_action:
                raise AssertionError(f"Invariant violated: finding {f.rule_id} missing explanation/action")

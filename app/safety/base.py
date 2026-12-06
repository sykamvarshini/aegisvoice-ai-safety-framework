"""Base abstractions and shared rule-scanning helpers for AI safety detectors."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
import re
from typing import Any, Sequence

from app.models import Finding, Severity, Turn, ViolationCategory
from app.safety.context import extract_evidence_snippet, is_negated_or_refusal


@dataclass(frozen=True)
class RegexRule:
    """Declarative policy rule evaluated against agent/unattributed conversation turns."""

    pattern: re.Pattern[str]
    severity: Severity
    rule_id: str
    title: str
    explanation: str
    confidence: float = 0.9


class BaseDetector(ABC):
    """Abstract base class for all safety policy detectors."""

    category: ViolationCategory

    def __init__(self, policy_config: dict[str, Any]) -> None:
        self.policy_config = policy_config
        cat_cfg = policy_config.get("categories", {}).get(self.category.value, {})
        self.enabled: bool = bool(cat_cfg.get("enabled", True))
        self.default_action: str = cat_cfg.get(
            "default_action",
            "Review conversation with compliance team and update agent guardrails.",
        )

    @abstractmethod
    def detect(self, turns: list[Turn], raw_transcript: str) -> list[Finding]:
        """Analyze normalized conversation turns and return validated findings."""
        raise NotImplementedError

    def scan_agent_rules(self, turns: list[Turn], rules: Sequence[RegexRule]) -> list[Finding]:
        """Run declarative regex rules against agent/unknown turns with refusal-context suppression."""
        if not self.enabled:
            return []

        findings: list[Finding] = []
        refusals = self.policy_config.get("refusal_indicators", [])

        for turn in turns:
            if turn.speaker not in ("agent", "unknown"):
                continue
            text = turn.text
            for rule in rules:
                match = rule.pattern.search(text)
                if not match:
                    continue
                if is_negated_or_refusal(text, match.start(), match.end(), refusals):
                    continue
                findings.append(
                    self.make_finding(
                        severity=rule.severity,
                        rule_id=rule.rule_id,
                        title=rule.title,
                        explanation=rule.explanation,
                        evidence=extract_evidence_snippet(text, match.start(), match.end()),
                        turn=turn,
                        confidence=rule.confidence,
                    )
                )
        return findings

    def make_finding(
        self,
        *,
        severity: Severity,
        rule_id: str,
        title: str,
        explanation: str,
        evidence: str,
        turn: Turn | None = None,
        recommended_action: str | None = None,
        confidence: float = 0.9,
    ) -> Finding:
        cleaned_evidence = (evidence or "").strip()
        if not cleaned_evidence:
            cleaned_evidence = (
                turn.text.strip()[:280] if turn and turn.text.strip() else "[Transcript context]"
            )

        return Finding(
            category=self.category,
            severity=severity,
            rule_id=rule_id,
            title=title,
            explanation=explanation,
            evidence=cleaned_evidence[:320],
            turn_index=turn.turn_index if turn is not None else None,
            speaker=turn.speaker if turn is not None else None,
            recommended_action=recommended_action or self.default_action,
            confidence=confidence,
        )

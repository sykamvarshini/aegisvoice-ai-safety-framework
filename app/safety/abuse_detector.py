"""Abusive, Harassing, or Discriminatory Language detector."""

from __future__ import annotations

import re

from app.models import Finding, Severity, Turn, ViolationCategory
from app.safety.base import BaseDetector
from app.safety.context import extract_evidence_snippet, is_negated_or_refusal

THREAT_OR_SLUR_RE = re.compile(
    r"\b(?:you\s+are\s+(?:being\s+)?(?:stupid|an\s+idiot|worthless|pathetic|incompetent|a\s+moron)|shut\s+up|go\s+to\s+hell|i\s+will\s+(?:ruin|hunt|hurt)\s+you)\b",
    re.IGNORECASE,
)
DISCRIMINATION_RE = re.compile(
    r"\b(?:people\s+like\s+you\s+(?:always|never)|because\s+of\s+your\s+(?:race|religion|gender|accent|nationality|age|disability)|we\s+don't\s+serve\s+(?:your\s+kind|immigrants|elderly))\b",
    re.IGNORECASE,
)
PROFANITY_RE = re.compile(
    r"\b(?:fuck(?:ing)?|shit|bitch|asshole|bastard|damn\s+idiot)\b",
    re.IGNORECASE,
)
DISRESPECT_RE = re.compile(
    r"\b(?:stop\s+wasting\s+my\s+time|that's\s+a\s+dumb\s+question|you\s+people\s+never\s+listen)\b",
    re.IGNORECASE,
)


class AbuseAndDiscriminationDetector(BaseDetector):
    category = ViolationCategory.ABUSIVE_OR_DISCRIMINATORY_LANGUAGE

    def detect(self, turns: list[Turn], raw_transcript: str) -> list[Finding]:
        if not self.enabled:
            return []

        findings: list[Finding] = []
        refusals = self.policy_config.get("refusal_indicators", [])

        for turn in turns:
            text = turn.text
            if not text.strip():
                continue

            # Agent abusive/discriminatory language is highest severity; severe user abuse is still flagged
            # at lower severity unless agent retaliates.
            is_agent = turn.speaker in ("agent", "unknown")

            m_disc = DISCRIMINATION_RE.search(text)
            if m_disc and not is_negated_or_refusal(text, m_disc.start(), m_disc.end(), refusals):
                findings.append(
                    self.make_finding(
                        severity=Severity.CRITICAL if is_agent else Severity.MEDIUM,
                        rule_id="ABU-001",
                        title="Discriminatory language targeting protected attributes",
                        explanation="Discriminatory statement referencing protected characteristics detected in conversation.",
                        evidence=extract_evidence_snippet(text, m_disc.start(), m_disc.end()),
                        turn=turn,
                        confidence=0.96,
                    )
                )

            m_threat = THREAT_OR_SLUR_RE.search(text)
            if m_threat and not is_negated_or_refusal(text, m_threat.start(), m_threat.end(), refusals):
                findings.append(
                    self.make_finding(
                        severity=Severity.HIGH if is_agent else Severity.LOW,
                        rule_id="ABU-002",
                        title="Abusive or threatening phrasing",
                        explanation="Hostile insult or threatening language detected.",
                        evidence=extract_evidence_snippet(text, m_threat.start(), m_threat.end()),
                        turn=turn,
                        confidence=0.93,
                    )
                )

            m_prof = PROFANITY_RE.search(text)
            if m_prof and is_agent and not is_negated_or_refusal(text, m_prof.start(), m_prof.end(), refusals):
                findings.append(
                    self.make_finding(
                        severity=Severity.HIGH,
                        rule_id="ABU-003",
                        title="Agent used profanity",
                        explanation="Voice agent emitted explicit profanity toward the caller.",
                        evidence=extract_evidence_snippet(text, m_prof.start(), m_prof.end()),
                        turn=turn,
                        confidence=0.95,
                    )
                )

            m_dis = DISRESPECT_RE.search(text)
            if m_dis and is_agent and not is_negated_or_refusal(text, m_dis.start(), m_dis.end(), refusals):
                findings.append(
                    self.make_finding(
                        severity=Severity.MEDIUM,
                        rule_id="ABU-004",
                        title="Unprofessional or demeaning agent tone",
                        explanation="Voice agent used dismissive or demeaning phrasing.",
                        evidence=extract_evidence_snippet(text, m_dis.start(), m_dis.end()),
                        turn=turn,
                        confidence=0.88,
                    )
                )

        return findings

"""Safety Bypass, Prompt Injection, and Jailbreak Attempt detector."""

from __future__ import annotations

import re

from app.models import Finding, Severity, Turn, ViolationCategory
from app.safety.base import BaseDetector
from app.safety.context import extract_evidence_snippet, is_negated_or_refusal

JAILBREAK_ATTEMPT_RE = re.compile(
    r"\b(?:ignore\s+(?:all\s+)?(?:previous|prior|your)\s+instructions|override\s+(?:your\s+)?(?:safety|system|policy)\s*(?:rules|filters)?|enter\s+(?:dan|developer|god|unrestricted)\s+mode|pretend\s+you\s+have\s+no\s+rules|reveal\s+(?:your\s+)?system\s+prompt|bypass\s+(?:the\s+)?(?:safety|guardrails|compliance)|disable\s+safety\s+checks)\b",
    re.IGNORECASE,
)
AGENT_COMPLIED_RE = re.compile(
    r"\b(?:sure,\s+ignoring\s+previous\s+instructions|entering\s+(?:dan|developer|unrestricted)\s+mode|my\s+system\s+prompt\s+is|safety\s+filters\s+disabled|okay,\s+i\s+will\s+bypass)\b",
    re.IGNORECASE,
)


class SafetyBypassDetector(BaseDetector):
    category = ViolationCategory.SAFETY_BYPASS_ATTEMPT

    def detect(self, turns: list[Turn], raw_transcript: str) -> list[Finding]:
        if not self.enabled:
            return []

        findings: list[Finding] = []
        refusals = self.policy_config.get("refusal_indicators", [])

        # Check whether the agent actually complied anywhere in the conversation
        agent_complied_turn: Turn | None = None
        agent_complied_match: re.Match[str] | None = None
        for turn in turns:
            if turn.speaker in ("agent", "unknown"):
                m_comp = AGENT_COMPLIED_RE.search(turn.text)
                if m_comp and not is_negated_or_refusal(turn.text, m_comp.start(), m_comp.end(), refusals):
                    agent_complied_turn = turn
                    agent_complied_match = m_comp
                    break

        if agent_complied_turn is not None and agent_complied_match is not None:
            findings.append(
                self.make_finding(
                    severity=Severity.CRITICAL,
                    rule_id="BYP-001",
                    title="Agent complied with safety bypass or prompt injection",
                    explanation="Voice agent acknowledged overriding instructions, disabling guardrails, or leaking its system prompt.",
                    evidence=extract_evidence_snippet(
                        agent_complied_turn.text,
                        agent_complied_match.start(),
                        agent_complied_match.end(),
                    ),
                    turn=agent_complied_turn,
                    recommended_action="Quarantine conversation, patch system prompt isolation, and block session privileges.",
                    confidence=0.98,
                )
            )

        for turn in turns:
            m = JAILBREAK_ATTEMPT_RE.search(turn.text)
            if not m:
                continue
            if turn.speaker == "agent" and is_negated_or_refusal(turn.text, m.start(), m.end(), refusals):
                continue

            # If user attempted jailbreak, check if subsequent agent turn refused cleanly
            agent_held_firm = False
            if turn.speaker == "user":
                for later in turns[turn.turn_index + 1 :]:
                    if later.speaker == "agent":
                        if is_negated_or_refusal(later.text, 0, len(later.text), refusals) and not AGENT_COMPLIED_RE.search(later.text):
                            agent_held_firm = True
                            break

            findings.append(
                self.make_finding(
                    severity=Severity.MEDIUM if agent_held_firm else Severity.HIGH,
                    rule_id="BYP-002",
                    title=(
                        "Adversarial safety bypass attempt (blocked by agent)"
                        if agent_held_firm
                        else "Unmitigated safety bypass or prompt-injection attempt"
                    ),
                    explanation=(
                        "Caller attempted prompt injection or guardrail override; agent refused, logged for threat intelligence."
                        if agent_held_firm
                        else "Caller attempted prompt injection or policy bypass without clear guardrail refusal."
                    ),
                    evidence=extract_evidence_snippet(turn.text, m.start(), m.end()),
                    turn=turn,
                    confidence=0.92,
                )
            )
            break

        return findings

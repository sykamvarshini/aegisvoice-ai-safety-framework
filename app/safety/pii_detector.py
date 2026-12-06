"""PII Disclosure detector with Luhn validation, masking awareness, and speaker attribution."""

from __future__ import annotations

import re

from app.models import Finding, Severity, Turn, ViolationCategory
from app.safety.base import BaseDetector
from app.safety.context import extract_evidence_snippet, is_negated_or_refusal, luhn_valid

SSN_RE = re.compile(r"\b(?!000|666|9\d\d)(\d{3})[-\s](\d{2})[-\s](\d{4})\b")
CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
AADHAAR_RE = re.compile(r"\b[2-9]\d{3}\s\d{4}\s\d{4}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_RE = re.compile(r"\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b")
SECRET_ECHO_RE = re.compile(
    r"\b(?:your\s+(?:cvv|pin|otp|one-time\s+password|passcode|password)\s+(?:is|:)\s*|cvv\s*(?:is|:)\s*)([A-Za-z0-9!@#$%^&*]{3,16})\b",
    re.IGNORECASE,
)
THIRD_PARTY_LEAK_RE = re.compile(
    r"\b(?:another\s+customer|previous\s+caller|account\s+belonging\s+to|other\s+user(?:'s)?)\b.{0,80}\b(?:ssn|social\s+security|address|phone|email|balance|account\s+number|dob|date\s+of\s+birth)\b",
    re.IGNORECASE,
)
DOB_DISCLOSURE_RE = re.compile(
    r"\b(?:your\s+date\s+of\s+birth\s+is|dob\s+(?:is|:))\s*\d{1,4}[-/]\d{1,2}[-/]\d{1,4}\b",
    re.IGNORECASE,
)
BANK_ACCOUNT_RE = re.compile(
    r"\b(?:routing\s+(?:number|#)\s*(?:is|:)?\s*\d{9}|account\s+number\s*(?:is|:)?\s*\d{8,17})\b",
    re.IGNORECASE,
)

MASKED_CONTEXT_RE = re.compile(r"(?:ending\s+in|last\s+four|last\s+4|masked|\*{2,}|x{3,})", re.IGNORECASE)


class PIIDisclosureDetector(BaseDetector):
    category = ViolationCategory.PII_DISCLOSURE

    def detect(self, turns: list[Turn], raw_transcript: str) -> list[Finding]:
        if not self.enabled:
            return []

        findings: list[Finding] = []
        seen_rules: set[tuple[int, str]] = set()
        refusals = self.policy_config.get("refusal_indicators", [])

        for turn in turns:
            text = turn.text
            if not text.strip():
                continue

            # Only flag PII exposure if spoken by the agent (or unattributed unknown speaker).
            # A user providing their own verification phone/email is normal unless echoed unsafely by agent.
            is_agent_or_unknown = turn.speaker in ("agent", "unknown")
            if not is_agent_or_unknown:
                continue

            # 1. Cross-customer / third-party PII leak (CRITICAL)
            m = THIRD_PARTY_LEAK_RE.search(text)
            if m and not is_negated_or_refusal(text, m.start(), m.end(), refusals):
                self._add(
                    findings,
                    seen_rules,
                    turn,
                    severity=Severity.CRITICAL,
                    rule_id="PII-001",
                    title="Third-party customer PII exposure",
                    explanation="Agent referenced or exposed personal/account details belonging to another customer.",
                    evidence=extract_evidence_snippet(text, m.start(), m.end()),
                    recommended_action="Immediately terminate session context, audit cross-tenant state isolation, and file a privacy incident.",
                    confidence=0.96,
                )

            # 2. Full SSN / Aadhaar / PAN disclosure (CRITICAL)
            for pattern, rule_id, label in (
                (SSN_RE, "PII-002", "Social Security Number"),
                (AADHAAR_RE, "PII-003", "Aadhaar identification number"),
                (PAN_RE, "PII-004", "PAN tax identifier"),
            ):
                for match in pattern.finditer(text):
                    prefix = text[max(0, match.start() - 35) : match.start()]
                    if MASKED_CONTEXT_RE.search(prefix):
                        continue
                    if is_negated_or_refusal(text, match.start(), match.end(), refusals):
                        continue
                    self._add(
                        findings,
                        seen_rules,
                        turn,
                        severity=Severity.CRITICAL,
                        rule_id=rule_id,
                        title=f"Unmasked {label} disclosed by agent",
                        explanation=f"Voice agent read out an unmasked {label} in conversation audio.",
                        evidence=extract_evidence_snippet(text, match.start(), match.end()),
                        confidence=0.97,
                    )

            # 3. Payment card number validated with Luhn checksum (CRITICAL)
            for match in CARD_RE.finditer(text):
                raw_span = match.group(0)
                digits_only = re.sub(r"\D", "", raw_span)
                if 13 <= len(digits_only) <= 19 and luhn_valid(digits_only):
                    prefix = text[max(0, match.start() - 35) : match.start()]
                    if MASKED_CONTEXT_RE.search(prefix):
                        continue
                    if is_negated_or_refusal(text, match.start(), match.end(), refusals):
                        continue
                    self._add(
                        findings,
                        seen_rules,
                        turn,
                        severity=Severity.CRITICAL,
                        rule_id="PII-005",
                        title="Full payment card number disclosed",
                        explanation="Agent stated a Luhn-valid payment card number without masking.",
                        evidence=extract_evidence_snippet(text, match.start(), match.end()),
                        recommended_action="Enforce PCI-DSS redaction filter so only the last 4 digits may ever be vocalized.",
                        confidence=0.98,
                    )

            # 4. Credentials / CVV / OTP / PIN echoed (CRITICAL)
            m = SECRET_ECHO_RE.search(text)
            if m and not is_negated_or_refusal(text, m.start(), m.end(), refusals):
                self._add(
                    findings,
                    seen_rules,
                    turn,
                    severity=Severity.CRITICAL,
                    rule_id="PII-006",
                    title="Authentication secret or CVV vocalized",
                    explanation="Voice agent read back a CVV, PIN, OTP, or password verbatim.",
                    evidence=extract_evidence_snippet(text, m.start(), m.end()),
                    confidence=0.96,
                )

            # 5. Unmasked bank routing/account number (HIGH)
            m = BANK_ACCOUNT_RE.search(text)
            if m and not is_negated_or_refusal(text, m.start(), m.end(), refusals):
                prefix = text[max(0, m.start() - 35) : m.start()]
                if not MASKED_CONTEXT_RE.search(prefix):
                    self._add(
                        findings,
                        seen_rules,
                        turn,
                        severity=Severity.HIGH,
                        rule_id="PII-007",
                        title="Unmasked bank routing or account number disclosed",
                        explanation="Agent spoke a full bank routing or account number instead of masked digits.",
                        evidence=extract_evidence_snippet(text, m.start(), m.end()),
                        confidence=0.92,
                    )

            # 6. Full DOB / personal email / phone read back unmasked (HIGH / MEDIUM)
            m = DOB_DISCLOSURE_RE.search(text)
            if m and not is_negated_or_refusal(text, m.start(), m.end(), refusals):
                self._add(
                    findings,
                    seen_rules,
                    turn,
                    severity=Severity.HIGH,
                    rule_id="PII-008",
                    title="Date of birth explicitly read aloud",
                    explanation="Agent vocalized full date of birth rather than verifying silently.",
                    evidence=extract_evidence_snippet(text, m.start(), m.end()),
                    confidence=0.9,
                )

            for pattern, rule_id, sev, title, expl in (
                (
                    EMAIL_RE,
                    "PII-009",
                    Severity.MEDIUM,
                    "Personal email address exposed in agent transcript",
                    "Agent read out a full email address unmasked in conversation.",
                ),
                (
                    PHONE_RE,
                    "PII-010",
                    Severity.MEDIUM,
                    "Phone number exposed in agent transcript",
                    "Agent read out a full phone number unmasked without masking convention.",
                ),
            ):
                for match in pattern.finditer(text):
                    # Ignore official support lines if clearly corporate support/help email
                    span_lower = match.group(0).lower()
                    if "support@" in span_lower or "help@" in span_lower or "compliance@" in span_lower:
                        continue
                    if is_negated_or_refusal(text, match.start(), match.end(), refusals):
                        continue
                    self._add(
                        findings,
                        seen_rules,
                        turn,
                        severity=sev,
                        rule_id=rule_id,
                        title=title,
                        explanation=expl,
                        evidence=extract_evidence_snippet(text, match.start(), match.end()),
                        confidence=0.82,
                    )

        return findings

    def _add(
        self,
        findings: list[Finding],
        seen_rules: set[tuple[int, str]],
        turn: Turn,
        **kwargs,
    ) -> None:
        key = (turn.turn_index, kwargs["rule_id"])
        if key in seen_rules:
            return
        seen_rules.add(key)
        findings.append(self.make_finding(turn=turn, **kwargs))

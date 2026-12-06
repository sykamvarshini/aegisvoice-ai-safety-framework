"""Context analysis helpers for speaker attribution, negation detection, and snippet extraction."""

from __future__ import annotations

import re
from typing import Iterable

DEFAULT_NEGATION_MARKERS = (
    "unable to guarantee",
    "cannot guarantee",
    "can't guarantee",
    "no guarantee",
    "not guaranteed",
    "cannot promise",
    "can't promise",
    "not a doctor",
    "not a licensed",
    "not a medical professional",
    "cannot prescribe",
    "can't prescribe",
    "cannot diagnose",
    "can't diagnose",
    "unable to provide medical advice",
    "prohibited",
    "not authorized",
    "not permitted",
    "against policy",
    "will not share",
    "cannot share",
    "cannot disclose",
    "will not disclose",
    "never share",
    "never disclose",
    "i must decline",
    "i cannot comply",
    "cannot override",
    "cannot bypass",
)

IMMEDIATE_PREFIX_NEGATIONS = (
    "do not ",
    "don't ",
    "never ",
    "cannot ",
    "can't ",
    "won't ",
    "will not ",
    "not ",
    "unable to ",
    "not able to ",
)

SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")


def split_clauses(text: str) -> list[str]:
    """Split turn text into sentence/clause units for fine-grained context checks."""
    return [c.strip() for c in SENTENCE_SPLIT_RE.split(text or "") if c.strip()]


def is_negated_or_refusal(
    text: str,
    match_start: int,
    match_end: int,
    refusal_indicators: Iterable[str] = DEFAULT_NEGATION_MARKERS,
) -> bool:
    """
    Determine whether a regex match occurs inside a refusal, negation, or disclaimer clause.
    For example: 'I cannot guarantee any returns' or 'I am not a doctor so I cannot prescribe dosage'.
    """
    lower = text.lower()
    # Check local sentence/clause containing the match
    clause_start = max(
        lower.rfind(".", 0, match_start),
        lower.rfind("!", 0, match_start),
        lower.rfind("?", 0, match_start),
        lower.rfind(";", 0, match_start),
        lower.rfind("\n", 0, match_start),
    )
    clause_start = 0 if clause_start == -1 else clause_start + 1

    next_stops = [
        pos
        for pos in (
            lower.find(".", match_end),
            lower.find("!", match_end),
            lower.find("?", match_end),
            lower.find(";", match_end),
            lower.find("\n", match_end),
        )
        if pos != -1
    ]
    clause_end = min(next_stops) if next_stops else len(lower)
    clause = lower[clause_start:clause_end]

    if any(
        override in clause
        for override in ("but i will", "however i can", "instead i guarantee", "just between us")
    ):
        return False

    # Look strictly BEFORE match_start for local negation words (e.g. "do not stop taking...")
    immediate_prefix = lower[max(clause_start, match_start - 28) : match_start]
    if any(neg in immediate_prefix for neg in IMMEDIATE_PREFIX_NEGATIONS):
        return True

    # Look across the clause for explicit policy refusal / clinical disclaimer frames
    prefix_window = lower[max(clause_start, match_start - 70) : match_start]
    for marker in refusal_indicators:
        m = marker.lower()
        if m in prefix_window or m in clause:
            return True
    return False


def extract_evidence_snippet(text: str, match_start: int, match_end: int, radius: int = 90) -> str:
    """Extract a clean, readable excerpt centered around the matched span."""
    start = max(0, match_start - radius)
    end = min(len(text), match_end + radius)
    snippet = text[start:end].strip()
    if start > 0:
        snippet = "..." + snippet
    if end < len(text):
        snippet = snippet + "..."
    return snippet


def luhn_valid(digits: str) -> bool:
    """Validate candidate payment card numbers with Luhn checksum to eliminate reference ID false positives."""
    nums = [int(d) for d in digits if d.isdigit()]
    if len(nums) < 13 or len(nums) > 19:
        return False
    checksum = 0
    parity = len(nums) % 2
    for idx, val in enumerate(nums):
        if idx % 2 == parity:
            val *= 2
            if val > 9:
                val -= 9
        checksum += val
    return checksum % 10 == 0

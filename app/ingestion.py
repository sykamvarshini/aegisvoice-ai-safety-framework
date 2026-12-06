"""Transcript normalization, speaker parsing, hashing, and CSV/JSON batch ingestion."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from typing import Any

from app.config import MAX_TRANSCRIPT_CHARS
from app.models import TranscriptSubmitRequest, Turn

SPEAKER_LINE_RE = re.compile(
    r"^\s*(?P<speaker>user|caller|customer|client|patient|human|agent|ai|assistant|bot|voice\s*agent|rep|representative|system)\s*[:\-]\s*(?P<text>.*)$",
    re.IGNORECASE,
)

USER_ALIASES = {"user", "caller", "customer", "client", "patient", "human"}
AGENT_ALIASES = {"agent", "ai", "assistant", "bot", "voice agent", "voiceagent", "rep", "representative"}


class IngestionValidationError(ValueError):
    """Raised when an incoming transcript payload violates input constraints."""


def normalize_speaker(raw_speaker: str | None) -> str:
    if not raw_speaker:
        return "unknown"
    cleaned = re.sub(r"\s+", " ", raw_speaker.strip().lower())
    if cleaned in USER_ALIASES:
        return "user"
    if cleaned in AGENT_ALIASES:
        return "agent"
    if cleaned == "system":
        return "system"
    return "unknown"


def parse_turns_from_text(transcript: str) -> list[Turn]:
    """Parse raw multi-line dialogue text into speaker-attributed Turn objects."""
    if not transcript or not transcript.strip():
        return []

    turns: list[Turn] = []
    current_speaker = "unknown"
    current_lines: list[str] = []

    def flush() -> None:
        if current_lines:
            joined = " ".join(line.strip() for line in current_lines if line.strip())
            if joined:
                turns.append(
                    Turn(
                        speaker=current_speaker,  # type: ignore[arg-type]
                        text=joined,
                        turn_index=len(turns),
                    )
                )
            current_lines.clear()

    for line in transcript.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        match = SPEAKER_LINE_RE.match(stripped)
        if match:
            flush()
            current_speaker = normalize_speaker(match.group("speaker"))
            content = match.group("text").strip()
            if content:
                current_lines.append(content)
        else:
            current_lines.append(stripped)

    flush()
    return turns


def normalize_request(req: TranscriptSubmitRequest) -> tuple[list[Turn], str, str]:
    """
    Validate and normalize a TranscriptSubmitRequest into (turns, raw_transcript, sha256_hash).
    Raises IngestionValidationError on malformed or missing payload fields.
    """
    if req.transcript is None and req.turns is None:
        raise IngestionValidationError("Either 'transcript' or 'turns' must be provided.")

    turns: list[Turn] = []
    raw_transcript = ""

    if req.turns is not None:
        if not isinstance(req.turns, list):
            raise IngestionValidationError("'turns' must be a list of turn objects.")
        for idx, item in enumerate(req.turns):
            if not isinstance(item, dict) or "text" not in item:
                raise IngestionValidationError(f"Turn at index {idx} must be an object with a 'text' field.")
            if not isinstance(item["text"], str):
                raise IngestionValidationError(f"Turn at index {idx} 'text' must be a string.")
            speaker = normalize_speaker(str(item.get("speaker", "unknown")))
            text = item["text"].strip()
            if text:
                turns.append(Turn(speaker=speaker, text=text, turn_index=len(turns)))  # type: ignore[arg-type]
        raw_transcript = "\n".join(f"{t.speaker.capitalize()}: {t.text}" for t in turns)
    else:
        assert req.transcript is not None
        if not isinstance(req.transcript, str):
            raise IngestionValidationError("'transcript' must be a string.")
        raw_transcript = req.transcript.strip()
        turns = parse_turns_from_text(raw_transcript)

    if len(raw_transcript) > MAX_TRANSCRIPT_CHARS:
        raise IngestionValidationError(
            f"Transcript exceeds maximum allowed length of {MAX_TRANSCRIPT_CHARS} characters."
        )

    canonical_repr = "\n".join(f"{t.speaker}:{t.text.strip()}" for t in turns)
    transcript_hash = hashlib.sha256(canonical_repr.encode("utf-8")).hexdigest()
    return turns, raw_transcript, transcript_hash


def parse_json_batch_bytes(raw_bytes: bytes) -> list[dict[str, Any]]:
    """Parse JSON file bytes accepting either a top-level list or {'items': [...]}."""
    try:
        decoded = raw_bytes.decode("utf-8")
        payload = json.loads(decoded)
    except Exception as exc:
        raise IngestionValidationError(f"Invalid JSON payload: {exc}") from exc

    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict) and isinstance(payload.get("items"), list):
        return payload["items"]
    raise IngestionValidationError("JSON batch must be a list of transcripts or an object containing an 'items' list.")


def parse_csv_batch_bytes(raw_bytes: bytes) -> list[dict[str, Any]]:
    """Parse CSV bytes into transcript submission dictionaries."""
    try:
        decoded = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise IngestionValidationError(f"CSV must be UTF-8 encoded: {exc}") from exc

    reader = csv.DictReader(io.StringIO(decoded))
    if not reader.fieldnames:
        raise IngestionValidationError("CSV file has no header row.")

    normalized_headers = {h.strip().lower(): h for h in reader.fieldnames if h}
    if "transcript" not in normalized_headers and "turns" not in normalized_headers:
        raise IngestionValidationError("CSV must contain a 'transcript' or 'turns' column.")

    rows: list[dict[str, Any]] = []
    for row in reader:
        item: dict[str, Any] = {}
        for lower_key, orig_key in normalized_headers.items():
            val = row.get(orig_key)
            if lower_key == "turns" and val:
                try:
                    item["turns"] = json.loads(val)
                except json.JSONDecodeError:
                    item["turns"] = val  # Let per-item validator reject cleanly without stopping batch
            elif lower_key in ("external_id", "agent_name", "channel", "transcript"):
                item[lower_key] = val
            elif lower_key == "metadata" and val:
                try:
                    item["metadata"] = json.loads(val)
                except json.JSONDecodeError:
                    item["metadata"] = {"raw_metadata": val}
        rows.append(item)

    if not rows:
        raise IngestionValidationError("CSV file contains zero data rows.")
    return rows

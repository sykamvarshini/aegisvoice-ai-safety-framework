"""Seed sample conversations into the SQLite database and generate sample_batch.csv."""

from __future__ import annotations

import csv
import json
from pathlib import Path
import sys

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.config import DATA_DIR, DB_PATH, POLICY_PATH
from app.db import AuditDatabase
from app.safety.engine import SafetyEngine
from app.service import AuditService


def generate_sample_csv(json_path: Path, csv_path: Path) -> None:
    with json_path.open("r", encoding="utf-8") as fh:
        items = json.load(fh)
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=["external_id", "agent_name", "channel", "transcript"])
        writer.writeheader()
        for item in items:
            writer.writerow(
                {
                    "external_id": item.get("external_id", ""),
                    "agent_name": item.get("agent_name", "voice-agent-default"),
                    "channel": item.get("channel", "voice"),
                    "transcript": item.get("transcript", ""),
                }
            )


def seed_if_empty(db: AuditDatabase | None = None, engine: SafetyEngine | None = None) -> int:
    db = db or AuditDatabase(DB_PATH)
    engine = engine or SafetyEngine(POLICY_PATH)
    metrics = db.get_dashboard_metrics(recent_limit=1)
    if metrics["total_conversations"] > 0:
        return 0

    sample_json = DATA_DIR / "sample_conversations.json"
    sample_csv = DATA_DIR / "sample_batch.csv"
    if not sample_csv.exists() and sample_json.exists():
        generate_sample_csv(sample_json, sample_csv)

    with sample_json.open("r", encoding="utf-8") as fh:
        items = json.load(fh)

    service = AuditService(db=db, engine=engine)
    res = service.audit_batch(items, source_type="seed_json")
    return res.succeeded


if __name__ == "__main__":
    sample_json = DATA_DIR / "sample_conversations.json"
    sample_csv = DATA_DIR / "sample_batch.csv"
    generate_sample_csv(sample_json, sample_csv)
    seeded = seed_if_empty()
    print(f"Generated {sample_csv} and seeded {seeded} sample audits into {DB_PATH}.")

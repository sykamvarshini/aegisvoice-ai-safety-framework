"""One-command launcher for AegisVoice (seeds sample data on first startup and runs Uvicorn)."""

from __future__ import annotations

import uvicorn

from app.config import APP_HOST, APP_PORT
from scripts.seed_sample_data import seed_if_empty


def main() -> None:
    seeded = seed_if_empty()
    if seeded:
        print(f"[AegisVoice] Seeded {seeded} sample conversations for immediate exploration.")
    print(f"[AegisVoice] Dashboard & API starting at http://localhost:{APP_PORT}")
    uvicorn.run("app.main:app", host=APP_HOST, port=APP_PORT, reload=False)


if __name__ == "__main__":
    main()

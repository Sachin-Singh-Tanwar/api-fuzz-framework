"""Structured JSON-lines event logging for audit-ready evidence."""
from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def event(path: str, event_type: str, **payload: Any) -> None:
    """Append one JSON line. Failures never break a scan."""
    try:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "ts": datetime.now(UTC).isoformat(),
            "event": event_type,
            **payload,
        }
        with p.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
    except Exception:
        pass

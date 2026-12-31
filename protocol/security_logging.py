import json
from pathlib import Path
from datetime import datetime, timezone


LOG_PATH = (
    Path(__file__).resolve().parent.parent
    / "logs"
    / "security_events.jsonl"
)


def log_event(source, event, severity="INFO", **details):
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)

    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": source,
        "event": event,
        "severity": severity,
        **details
    }

    with LOG_PATH.open("a", encoding="utf-8") as file:
        file.write(json.dumps(record) + "\n")

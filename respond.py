"""Convert Suricata EVE alerts into local incident records for human triage."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path


def respond(eve, output):
    count = 0
    # Exclusive creation prevents overwriting previous incident evidence.
    with eve.open(encoding="utf-8") as events, output.open("x", encoding="utf-8") as incidents:
        for number, line in enumerate(events, 1):
            if not line.strip():
                continue
            event = json.loads(line)
            if event.get("event_type") != "alert":
                continue
            record = {
                "recorded_at": datetime.now(timezone.utc).isoformat(),
                "source_line": number,
                "event_timestamp": event.get("timestamp"),
                "source_ip": event.get("src_ip"),
                "destination_ip": event.get("dest_ip"),
                "signature_id": event["alert"]["signature_id"],
                "signature": event["alert"].get("signature"),
                "status": "needs_human_triage",
                "response": "Local incident recorded; correlate with authorized lab activity before action.",
            }
            incidents.write(json.dumps(record) + "\n")
            count += 1
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("eve", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        print(f"Recorded {respond(args.eve, args.output)} incidents.")
    except (OSError, ValueError, KeyError) as exc:
        parser.exit(1, f"Response failed: {exc}. Any partial output must be reviewed.\n")


if __name__ == "__main__":
    main()

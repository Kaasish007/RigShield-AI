
import json
from pathlib import Path


# Find the main project directory
BASE_DIR = Path(__file__).resolve().parent.parent

# Locate the log directory
LOG_DIR = BASE_DIR / "data" / "simulated_logs"

# Input files
TELEMETRY_FILE = LOG_DIR / "process_telemetry.jsonl"
SECURITY_FILE = LOG_DIR / "security_events.jsonl"


def read_jsonl(file_path):

    events = []

    if not file_path.exists():
        print(f"File not found: {file_path}")
        return events

    with open(file_path, "r", encoding="utf-8") as file:

        for line_number, line in enumerate(file, start=1):

            if not line.strip():
                continue

            try:
                event = json.loads(line)
                events.append(event)

            except json.JSONDecodeError:
                print(
                    f"Invalid JSON in {file_path.name}, "
                    f"line {line_number}"
                )

    return events


def collect_events():

    process_events = read_jsonl(TELEMETRY_FILE)
    security_events = read_jsonl(SECURITY_FILE)

    # Identify the origin of each record
    for event in process_events:
        event["source_type"] = "process_telemetry"

    for event in security_events:
        event["source_type"] = "security_event"

    all_events = process_events + security_events

    # Sort events by timestamp
    all_events.sort(
        key=lambda event: event.get("timestamp", "")
    )

    return all_events


if __name__ == "__main__":

    events = collect_events()

    print("\nRIGSHIELD AI - EVENT COLLECTOR")
    print("Total events collected:", len(events))

    for event in events:
        print(json.dumps(event, indent=4))

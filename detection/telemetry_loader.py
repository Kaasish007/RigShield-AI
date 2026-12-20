
import json
import pandas as pd
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

TELEMETRY_FILE = (
    BASE_DIR / "data" / "simulated_logs" / "process_telemetry.jsonl"
)


def load_telemetry():

    records = []

    if not TELEMETRY_FILE.exists():
        raise FileNotFoundError(
            f"Telemetry file not found: {TELEMETRY_FILE}"
        )

    with open(TELEMETRY_FILE, "r", encoding="utf-8") as file:

        for line_number, line in enumerate(file, start=1):

            if not line.strip():
                continue

            try:
                event = json.loads(line)

                if event.get("event_type") != "process_telemetry":
                    continue

                record = {
                    "timestamp": event.get("timestamp"),
                    "device_id": event.get("device_id"),
                    "temperature": event.get("temperature"),
                    "pressure": event.get("pressure"),
                    "voltage": event.get("voltage")
                }

                records.append(record)

            except json.JSONDecodeError:
                print(f"Invalid JSON at line {line_number}")

    if not records:
        raise ValueError("No process telemetry records found.")

    dataset = pd.DataFrame(records)

    numeric_columns = [
        "temperature",
        "pressure",
        "voltage"
    ]

    for column in numeric_columns:
        dataset[column] = pd.to_numeric(
            dataset[column], errors="coerce"
        )

    return dataset


if __name__ == "__main__":

    dataset = load_telemetry()

    print("\nRIGSHIELD AI - PROCESS TELEMETRY LOADER")
    print("=" * 50)

    print("Total records:", len(dataset))

    print("\nSample readings:")
    print(dataset.head())

    print("\nMissing values:")
    print(dataset.isnull().sum())

    print("\nStatistical summary:")
    numeric_columns = ["temperature", "pressure", "voltage"]
    print(dataset[numeric_columns].describe())

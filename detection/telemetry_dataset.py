
import json
import pandas as pd
from pathlib import Path
from sklearn.model_selection import train_test_split

BASE_DIR = Path(__file__).resolve().parent.parent

TELEMETRY_FILE = (
    BASE_DIR / "data" / "simulated_logs" / "process_telemetry.jsonl"
)

FEATURE_COLUMNS = [
    "temperature",
    "pressure",
    "voltage"
]


def load_telemetry_dataset():

    records = []

    with open(TELEMETRY_FILE, "r", encoding="utf-8") as file:

        for line_number, line in enumerate(file, start=1):

            if not line.strip():
                continue

            try:
                event = json.loads(line)

                if event.get("mode") not in ["NORMAL", "ATTACK"]:
                    continue

                records.append({
                    "temperature": event.get("temperature"),
                    "pressure": event.get("pressure"),
                    "voltage": event.get("voltage"),
                    "mode": event.get("mode")
                })

            except json.JSONDecodeError:
                print(f"Invalid JSON at line {line_number}")

    dataset = pd.DataFrame(records)

    if dataset.empty:
        raise ValueError("No labelled telemetry records found.")

    for column in FEATURE_COLUMNS:
        dataset[column] = pd.to_numeric(
            dataset[column], errors="coerce"
        )

    dataset = dataset.dropna(subset=FEATURE_COLUMNS)

    return dataset


def prepare_datasets():

    dataset = load_telemetry_dataset()

    normal_data = dataset[
        dataset["mode"] == "NORMAL"
    ][FEATURE_COLUMNS]

    attack_data = dataset[
        dataset["mode"] == "ATTACK"
    ][FEATURE_COLUMNS]

    if len(normal_data) < 10:
        raise ValueError("Not enough normal telemetry records.")

    if attack_data.empty:
        raise ValueError("No ATTACK telemetry records found.")

    normal_train, normal_validation = train_test_split(
        normal_data,
        test_size=0.2,
        random_state=42
    )

    print("\nRIGSHIELD AI - TELEMETRY DATASET")
    print("=" * 50)

    print("Total labelled records:", len(dataset))
    print("Normal records:", len(normal_data))
    print("Attack records:", len(attack_data))

    print("\nTraining records:", len(normal_train))
    print("Validation records:", len(normal_validation))
    print("Attack testing records:", len(attack_data))

    return normal_train, normal_validation, attack_data


if __name__ == "__main__":
    prepare_datasets()

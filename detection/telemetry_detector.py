
import json
import joblib
import numpy as np

from pathlib import Path

from detection.telemetry_dataset import prepare_datasets


# Project paths
BASE_DIR = Path(__file__).resolve().parent
PROJECT_DIR = BASE_DIR.parent

MODEL_FILE = BASE_DIR / "models" / "process_autoencoder.pkl"

TELEMETRY_FILE = (
    PROJECT_DIR / "data" / "simulated_logs" / "process_telemetry.jsonl"
)

RESULT_FILE = (
    PROJECT_DIR / "data" / "simulated_logs"
    / "telemetry_detection_results.jsonl"
)

POSITION_FILE = (
    PROJECT_DIR / "data" / "simulated_logs"
    / "telemetry_last_position.txt"
)

THRESHOLD_FILE = (
    PROJECT_DIR / "data" / "simulated_logs"
    / "telemetry_threshold.json"
)


def calculate_reconstruction_error(model, data):

    reconstructed = model.predict(data)

    errors = np.mean(
        np.square(data - reconstructed),
        axis=1
    )

    return errors



def load_threshold(model, scaler):

    # Reuse a valid saved threshold
    if THRESHOLD_FILE.exists():

        try:
            with open(THRESHOLD_FILE, "r", encoding="utf-8") as file:
                threshold_data = json.load(file)

            threshold = float(threshold_data["threshold"])

            if np.isfinite(threshold):
                print("Loaded saved anomaly threshold.")
                return threshold

        except (json.JSONDecodeError, KeyError, ValueError, OSError):
            print("Saved threshold is invalid. Recalculating...")

    # Calculate a fresh threshold using normal validation data
    normal_train, normal_validation, attack_data = prepare_datasets()

    if len(normal_validation) < 2:
        raise ValueError(
            "Not enough normal validation records to calculate threshold."
        )

    X_validation = scaler.transform(normal_validation)

    normal_errors = calculate_reconstruction_error(
        model, X_validation
    )

    threshold = float(np.percentile(normal_errors, 95))

    THRESHOLD_FILE.parent.mkdir(parents=True, exist_ok=True)

    with open(THRESHOLD_FILE, "w", encoding="utf-8") as file:
        json.dump(
            {
                "threshold": threshold,
                "method": "95th percentile of normal validation errors",
                "validation_records": len(normal_errors)
            },
            file,
            indent=4
        )

    print("New anomaly threshold calculated and saved.")

    return threshold


def get_last_position():

    if not POSITION_FILE.exists():
        return 0

    try:
        return int(POSITION_FILE.read_text(encoding="utf-8").strip())
    except (ValueError, OSError):
        return 0


def save_position(position):

    POSITION_FILE.parent.mkdir(parents=True, exist_ok=True)

    POSITION_FILE.write_text(
        str(position),
        encoding="utf-8"
    )


def read_new_records():

    if not TELEMETRY_FILE.exists():
        raise FileNotFoundError("Process telemetry file not found.")

    last_position = get_last_position()
    file_size = TELEMETRY_FILE.stat().st_size

    # Handle a telemetry file that has been truncated or replaced
    if last_position > file_size:
        last_position = 0

    new_records = []

    with open(TELEMETRY_FILE, "rb") as file:

        file.seek(last_position)

        data = file.read()

        # Process only complete JSONL lines.
        # An incomplete final line will be read during the next run.
        lines = data.splitlines(keepends=True)

        new_position = last_position

        for line in lines:

            if not line.endswith(b"\n"):
                break

            new_position += len(line)

            if not line.strip():
                continue

            try:
                record = json.loads(line.decode("utf-8"))

                if record.get("event_type") == "process_telemetry":
                    new_records.append(record)

            except (json.JSONDecodeError, UnicodeDecodeError):
                print("Skipping an invalid telemetry record.")

    return new_records, new_position


def save_detection_results(records, errors, threshold):

    RESULT_FILE.parent.mkdir(parents=True, exist_ok=True)

    results = []

    for record, error in zip(records, errors):

        prediction = (
            "POTENTIAL_ANOMALY"
            if error > threshold
            else "NORMAL"
        )

        result = {
            "event_id": record.get("event_id"),
            "event_type": "process_anomaly",
            "device_id": record.get("device_id"),
            "timestamp": record.get("timestamp"),
            "temperature": record.get("temperature"),
            "pressure": record.get("pressure"),
            "voltage": record.get("voltage"),
            "reconstruction_error": round(float(error), 6),
            "threshold": round(float(threshold), 6),
            "prediction": prediction
        }

        results.append(result)

    # Append results instead of overwriting previous records
    with open(RESULT_FILE, "a", encoding="utf-8") as file:

        for result in results:
            file.write(json.dumps(result) + "\n")

    return results


def detect_anomalies():

    print("\nRIGSHIELD AI - INCREMENTAL PROCESS DETECTOR")
    print("=" * 55)

    if not MODEL_FILE.exists():
        raise FileNotFoundError(
            "Autoencoder not found. Train it first."
        )

    model_data = joblib.load(MODEL_FILE)

    model = model_data["model"]
    scaler = model_data["scaler"]

    # Get the saved threshold or calibrate it once
    threshold = load_threshold(model, scaler)

    # Read only new complete telemetry records
    new_records, new_position = read_new_records()

    print("\nNew telemetry records:", len(new_records))

    if not new_records:

        print("No new telemetry records to process.")
        save_position(new_position)
        return

    # Extract sensor features
    features = []

    for record in new_records:

        features.append([
            float(record["temperature"]),
            float(record["pressure"]),
            float(record["voltage"])
        ])

    X_new = np.array(features, dtype=float)

    # Apply the saved scaler
    X_scaled = scaler.transform(X_new)

    # Calculate reconstruction errors
    errors = calculate_reconstruction_error(
        model, X_scaled
    )

    # Save predictions
    results = save_detection_results(
        new_records, errors, threshold
    )

    # Update position after results have been saved
    save_position(new_position)

    anomalies = [
        result for result in results
        if result["prediction"] == "POTENTIAL_ANOMALY"
    ]

    print("\nDetection summary")
    print("-" * 40)
    print("Records processed:", len(results))
    print("Normal readings:", len(results) - len(anomalies))
    print("Potential anomalies:", len(anomalies))
    print("Threshold:", round(threshold, 6))

    print("\nDetection results appended to:")
    print(RESULT_FILE)

    print("\nLast processed position:", new_position)


if __name__ == "__main__":
    detect_anomalies()

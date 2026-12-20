
import json
from pathlib import Path
from datetime import datetime, timezone
from uuid import uuid4


# Project directories
BASE_DIR = Path(__file__).resolve().parent.parent

LOG_DIR = BASE_DIR / "data" / "simulated_logs"

# Detection result files
SECURITY_RESULT_FILE = LOG_DIR / "detection_results.jsonl"
TELEMETRY_RESULT_FILE = LOG_DIR / "telemetry_detection_results.jsonl"

# Unified alert history
ALERT_FILE = LOG_DIR / "alerts.jsonl"

# Separate checkpoints for each detection system
SECURITY_STATE_FILE = LOG_DIR / "alert_last_position.txt"
TELEMETRY_STATE_FILE = LOG_DIR / "telemetry_alert_last_position.txt"

# Previous checkpoint location, for migration
OLD_SECURITY_STATE_FILE = (
    Path(__file__).resolve().parent / "alert_last_position.txt"
)


def assign_severity(event_type):

    severity_map = {
        "unauthorized_device_connection": "HIGH",
        "suspicious_modbus_write": "HIGH",
        "unusual_communication_frequency": "MEDIUM",
        "process_anomaly": "MEDIUM"
    }

    return severity_map.get(event_type, "MEDIUM")


def get_saved_position(state_file, old_state_file=None):

    if state_file.exists():
        try:
            return int(state_file.read_text(encoding="utf-8").strip())
        except ValueError:
            return 0

    # Preserve the previous security alert checkpoint
    if old_state_file and old_state_file.exists():
        try:
            return int(old_state_file.read_text(encoding="utf-8").strip())
        except ValueError:
            return 0

    return 0


def read_new_predictions(result_file, state_file, old_state_file=None):

    if not result_file.exists():
        print(f"Prediction file not found: {result_file}")
        return [], None

    saved_position = get_saved_position(
        state_file, old_state_file
    )

    file_size = result_file.stat().st_size

    # Handle file truncation or replacement
    if saved_position > file_size:
        saved_position = 0

    new_predictions = []

    with open(result_file, "rb") as file:

        file.seek(saved_position)

        new_data = file.read()

    lines = new_data.splitlines(keepends=True)

    new_position = saved_position

    for line in lines:

        # Do not consume an incomplete final JSONL record
        if not line.endswith(b"\n"):
            break

        new_position += len(line)

        if not line.strip():
            continue

        try:
            prediction = json.loads(line.decode("utf-8"))

            if isinstance(prediction, dict):
                new_predictions.append(prediction)

        except (json.JSONDecodeError, UnicodeDecodeError):
            print("Skipping invalid prediction record.")

    return new_predictions, new_position


def create_alert(prediction, source):

    event_type = prediction.get("event_type")

    if source == "SECURITY":
        if prediction.get("prediction") != "Suspicious":
            return None

        description = (
            "The Random Forest model classified this security event "
            "as suspicious."
        )

    elif source == "TELEMETRY":
        if prediction.get("prediction") != "POTENTIAL_ANOMALY":
            return None

        description = (
            "The Autoencoder detected unusual industrial process "
            "telemetry. The cause has not yet been established."
        )

    else:
        return None

    alert = {
        "alert_id": str(uuid4()),
        "event_id": prediction.get("event_id"),
        "timestamp": prediction.get("timestamp"),
        "alert_created_at": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "detection_source": source,
        "source_ip": prediction.get("source_ip"),
        "device_id": prediction.get("device_id"),
        "severity": assign_severity(event_type),
        "confidence": prediction.get("confidence"),
        "reconstruction_error": prediction.get("reconstruction_error"),
        "threshold": prediction.get("threshold"),
        "status": "OPEN",
        "description": description
    }

    return alert


def process_predictions():

    LOG_DIR.mkdir(parents=True, exist_ok=True)

    print("\nRIGSHIELD AI - UNIFIED ALERT MANAGER")
    print("=" * 55)

    # Read only new security predictions
    security_predictions, security_position = read_new_predictions(
        SECURITY_RESULT_FILE,
        SECURITY_STATE_FILE,
        OLD_SECURITY_STATE_FILE
    )

    # Read only new telemetry predictions
    telemetry_predictions, telemetry_position = read_new_predictions(
        TELEMETRY_RESULT_FILE,
        TELEMETRY_STATE_FILE
    )

    print("\nNew security predictions:", len(security_predictions))
    print("New telemetry predictions:", len(telemetry_predictions))

    new_alerts = []

    # Process Random Forest predictions
    for prediction in security_predictions:

        alert = create_alert(prediction, "SECURITY")

        if alert:
            new_alerts.append(alert)

    # Process Autoencoder predictions
    for prediction in telemetry_predictions:

        alert = create_alert(prediction, "TELEMETRY")

        if alert:
            new_alerts.append(alert)

    # Append alerts without overwriting previous history
    if new_alerts:

        with open(ALERT_FILE, "a", encoding="utf-8") as alert_file:

            for alert in new_alerts:

                alert_file.write(json.dumps(alert) + "\n")

                print("\nALERT CREATED")
                print("Alert ID:", alert["alert_id"])
                print("Source:", alert["detection_source"])
                print("Event:", alert["event_type"])
                print("Severity:", alert["severity"])

    # Update checkpoints after saving alerts
    if security_position is not None:
        SECURITY_STATE_FILE.write_text(
            str(security_position),
            encoding="utf-8"
        )

    if telemetry_position is not None:
        TELEMETRY_STATE_FILE.write_text(
            str(telemetry_position),
            encoding="utf-8"
        )

    print("\nALERT MANAGER SUMMARY")
    print("-" * 40)
    print("New alerts created:", len(new_alerts))
    print("Alert history:", ALERT_FILE)

    print("\nCheckpoint files:")
    print(SECURITY_STATE_FILE)
    print(TELEMETRY_STATE_FILE)


if __name__ == "__main__":
    process_predictions()

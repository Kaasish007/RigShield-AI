
import json
from pathlib import Path

from detection.predict import predict_event

BASE_DIR = Path(__file__).resolve().parent.parent

LOG_FILE = BASE_DIR / "data" / "simulated_logs" / "security_events.jsonl"

RESULT_FILE = (
    BASE_DIR / "data" / "simulated_logs" / "detection_results.jsonl"
)

STATE_FILE = Path(__file__).resolve().parent / "last_position.txt"

SUPPORTED_EVENTS = {
    "normal_modbus_read",
    "unauthorized_device_connection",
    "suspicious_modbus_write",
    "unusual_communication_frequency"
}


def run_detection():

    if not LOG_FILE.exists():
        print("Security log file not found.")
        return

    saved_position = (
        int(STATE_FILE.read_text().strip())
        if STATE_FILE.exists() and STATE_FILE.read_text().strip()
        else 0
    )

    file_size = LOG_FILE.stat().st_size

    if saved_position > file_size:
        saved_position = 0

    with open(LOG_FILE, "rb") as file:
        file.seek(saved_position)
        new_data = file.read()

    last_newline = new_data.rfind(b"\n")

    if last_newline == -1:
        print("No complete new events found.")
        return

    complete_data = new_data[:last_newline + 1]
    new_position = saved_position + last_newline + 1

    lines = complete_data.decode("utf-8").splitlines()

    processed = 0

    print("\nRIGSHIELD AI - INCREMENTAL DETECTION")
    print("=" * 55)

    with open(RESULT_FILE, "a", encoding="utf-8") as result_file:

        for line in lines:

            if not line.strip():
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                print("Skipping invalid JSON event.")
                continue

            if event.get("event_type") not in SUPPORTED_EVENTS:
                continue

            result = predict_event(event)

            detection_record = {
                "event_id": event.get("event_id"),
                "timestamp": event.get("timestamp"),
                "event_type": event.get("event_type"),
                "source_ip": event.get("source_ip"),
                "prediction": result["prediction"],
                "confidence": result["confidence"]
            }

            result_file.write(
                json.dumps(detection_record) + "\n"
            )

            print("\nEvent:", event.get("event_type"))
            print("Prediction:", result["prediction"])
            print("Confidence:", result["confidence"], "%")
            print("-" * 55)

            processed += 1

    STATE_FILE.write_text(str(new_position))

    print("\nNew events analysed:", processed)
    print("Results saved to:", RESULT_FILE)


if __name__ == "__main__":
    run_detection()

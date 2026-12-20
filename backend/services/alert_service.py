
import json
from pathlib import Path


# Project directory
BASE_DIR = Path(__file__).resolve().parents[2]

# Alert storage
ALERT_FILE = (
    BASE_DIR / "data" / "simulated_logs" / "alerts.jsonl"
)

# Separate checkpoint for API reading
POSITION_FILE = (
    BASE_DIR / "backend" / "api_alert_position.txt"
)


def get_all_alerts():

    if not ALERT_FILE.exists():
        return []

    alerts = []

    with open(ALERT_FILE, "r", encoding="utf-8") as file:

        for line in file:
            if not line.strip():
                continue

            try:
                alerts.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    return alerts


def get_new_alerts():

    if not ALERT_FILE.exists():
        return []

    saved_position = (
        int(POSITION_FILE.read_text().strip())
        if POSITION_FILE.exists() and POSITION_FILE.read_text().strip()
        else 0
    )

    file_size = ALERT_FILE.stat().st_size

    if saved_position > file_size:
        saved_position = 0

    with open(ALERT_FILE, "rb") as file:

        file.seek(saved_position)
        new_data = file.read()

    last_newline = new_data.rfind(b"\n")

    if last_newline == -1:
        return []

    complete_data = new_data[:last_newline + 1]

    new_position = saved_position + last_newline + 1

    alerts = []

    for line in complete_data.decode("utf-8").splitlines():

        if not line.strip():
            continue

        try:
            alerts.append(json.loads(line))
        except json.JSONDecodeError:
            continue

    POSITION_FILE.parent.mkdir(parents=True, exist_ok=True)
    POSITION_FILE.write_text(str(new_position))

    return alerts


def get_alert_by_id(alert_id):

    alerts = get_all_alerts()

    for alert in alerts:

        if alert.get("alert_id") == alert_id:
            return alert

    return None

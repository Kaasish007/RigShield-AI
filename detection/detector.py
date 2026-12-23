
from detection.event_collector import collect_events
from detection.event_normalizer import normalize_events


# Simulated authorized industrial devices
AUTHORIZED_IPS = {
    "192.0.2.20"
}

# Illustrative simulation thresholds
MAX_REQUEST_COUNT = 100
MAX_TEMPERATURE = 90


def detect_event(event):

    alerts = []

    features = event["features"]

    source_ip = event.get("source_ip")
    protocol = event.get("protocol")
    operation = features.get("operation")

    # Rule 1: Unknown device communication
    if (
        protocol == "Modbus TCP"
        and source_ip is not None
        and source_ip not in AUTHORIZED_IPS
    ):
        alerts.append({
            "rule_id": "R001",
            "alert": "Unauthorized device communication",
            "evidence": f"Unknown source IP: {source_ip}"
        })

    # Rule 2: Suspicious Modbus write
    if (
        protocol == "Modbus TCP"
        and operation == "WRITE"
        and source_ip not in AUTHORIZED_IPS
    ):
        alerts.append({
            "rule_id": "R002",
            "alert": "Suspicious Modbus write",
            "evidence": f"Unexpected WRITE operation from {source_ip}"
        })

    # Rule 3: Unusual communication frequency
    request_count = features.get("request_count")

    if (
        request_count is not None
        and request_count > MAX_REQUEST_COUNT
    ):
        alerts.append({
            "rule_id": "R003",
            "alert": "Unusual communication frequency",
            "evidence": f"Request count: {request_count}"
        })

    # Rule 4: Abnormal temperature
    temperature = features.get("temperature")

    if (
        temperature is not None
        and temperature > MAX_TEMPERATURE
    ):
        alerts.append({
            "rule_id": "R004",
            "alert": "Abnormal process temperature",
            "evidence": f"Temperature: {temperature} °C"
        })

    return alerts


def run_detection():

    events = collect_events()

    normalized_events = normalize_events(events)

    print("\nRIGSHIELD AI - THREAT DETECTION ENGINE")

    total_alerts = 0

    for event in normalized_events:

        alerts = detect_event(event)

        for alert in alerts:

            total_alerts += 1

            print("\nTHREAT DETECTED")
            print("Event ID:", event.get("event_id"))
            print("Event Type:", event.get("event_type"))
            print("Rule ID:", alert["rule_id"])
            print("Alert:", alert["alert"])
            print("Evidence:", alert["evidence"])

    print("\nDetection completed.")
    print("Total events analyzed:", len(normalized_events))
    print("Total rule alerts:", total_alerts)


if __name__ == "__main__":
    run_detection()

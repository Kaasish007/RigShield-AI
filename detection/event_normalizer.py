
from detection.event_collector import collect_events


def normalize_event(event):

    normalized = {
        "event_id": event.get("event_id"),
        "timestamp": event.get("timestamp"),
        "event_type": event.get("event_type"),
        "source_type": event.get("source_type"),
        "device_id": event.get("device_id"),
        "source_ip": event.get("source_ip"),
        "destination_ip": event.get("destination_ip"),
        "protocol": event.get("protocol"),
        "severity": event.get("severity"),
        "features": {}
    }

    feature_fields = [
        "temperature",
        "pressure",
        "voltage",
        "request_count",
        "operation",
        "register_address"
    ]

    for field in feature_fields:
        if field in event:
            normalized["features"][field] = event[field]

    return normalized


def normalize_events(events):

    normalized_events = []

    for event in events:
        normalized_events.append(normalize_event(event))

    return normalized_events


if __name__ == "__main__":

    events = collect_events()

    normalized_events = normalize_events(events)

    print("\nRIGSHIELD AI - EVENT NORMALIZER")

    for event in normalized_events[:5]:
        print(event)

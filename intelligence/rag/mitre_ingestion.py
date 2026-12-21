
import json
from pathlib import Path


# Project paths
PROJECT_ROOT = Path(__file__).resolve().parents[2]

MITRE_INPUT = (
    PROJECT_ROOT
    / "knowledge_base"
    / "raw"
    / "mitre"
    / "ics-attack.json"
)

OUTPUT_FILE = (
    PROJECT_ROOT
    / "knowledge_base"
    / "processed"
    / "mitre_techniques.json"
)


def extract_techniques():
    """Extract and normalize MITRE ATT&CK for ICS techniques."""

    with open(MITRE_INPUT, "r", encoding="utf-8") as file:
        bundle = json.load(file)

    objects = bundle.get("objects", [])

    techniques = []

    for obj in objects:

        # We only process MITRE attack-pattern objects.
        if obj.get("type") != "attack-pattern":
            continue

        # Find the official MITRE technique ID.
        mitre_id = None
        mitre_url = None

        for reference in obj.get("external_references", []):
            if reference.get("source_name") == "mitre-attack":
                mitre_id = reference.get("external_id")
                mitre_url = reference.get("url")
                break

        if not mitre_id:
            continue

        # Extract attack tactics.
        tactics = [
            phase.get("phase_name", "")
            for phase in obj.get("kill_chain_phases", [])
        ]

        # Normalize the technique.
        technique = {
            "stix_id": obj.get("id"),
            "mitre_id": mitre_id,
            "name": obj.get("name", ""),
            "description": obj.get("description", ""),
            "tactics": tactics,
            "platforms": obj.get("x_mitre_platforms", []),
            "mitre_url": mitre_url,
            "revoked": obj.get("revoked", False),
            "deprecated": obj.get("x_mitre_deprecated", False),
            "modified": obj.get("modified", "")
        }

        techniques.append(technique)

    # Create output directory if it does not exist.
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with open(OUTPUT_FILE, "w", encoding="utf-8") as file:
        json.dump(techniques, file, indent=4, ensure_ascii=False)

    print("MITRE ingestion completed!")
    print("Total extracted techniques:", len(techniques))
    print("Active techniques:", sum(
        not t["revoked"] and not t["deprecated"]
        for t in techniques
    ))
    print("Output saved to:", OUTPUT_FILE)


if __name__ == "__main__":
    extract_techniques()

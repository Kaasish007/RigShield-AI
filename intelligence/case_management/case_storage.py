
"""
RigShield AI - Incident Case Storage
Version: 1.0.0

Handles JSON case persistence and retrieval.
"""

import json
import os
import re
import tempfile
from pathlib import Path
from copy import deepcopy

from intelligence.case_management.case_schema import (
    validate_case_record,
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]

CASE_ROOT = PROJECT_ROOT / "incident_cases"
ACTIVE_DIR = CASE_ROOT / "active"
CLOSED_DIR = CASE_ROOT / "closed"


CASE_ID_PATTERN = re.compile(r"^CASE-[A-F0-9]{32}$")


def initialize_storage() -> None:
    """Create the case storage directories."""

    ACTIVE_DIR.mkdir(parents=True, exist_ok=True)
    CLOSED_DIR.mkdir(parents=True, exist_ok=True)


def _validate_case_id(case_id: str) -> str:
    """Prevent invalid IDs and path traversal."""

    if not isinstance(case_id, str):
        raise ValueError("case_id must be a string")

    if not CASE_ID_PATTERN.fullmatch(case_id):
        raise ValueError("Invalid case_id format")

    return case_id


def _case_path(case_id: str, status: str = "OPEN") -> Path:
    """Resolve the path for a case."""

    case_id = _validate_case_id(case_id)

    if status == "OPEN":
        directory = ACTIVE_DIR
    elif status == "CLOSED":
        directory = CLOSED_DIR
    else:
        raise ValueError("Invalid case status")

    return directory / f"{case_id}.json"


def _write_atomic(path: Path, case: dict, overwrite: bool) -> None:
    """Write JSON through a temporary file."""

    path.parent.mkdir(parents=True, exist_ok=True)

    temporary_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            suffix=".tmp",
            prefix="case_",
            dir=path.parent,
            delete=False,
        ) as temporary_file:

            temporary_path = Path(temporary_file.name)

            json.dump(
                case,
                temporary_file,
                indent=4,
                ensure_ascii=False,
                allow_nan=False,
            )

            temporary_file.write("\n")

            temporary_file.flush()
            os.fsync(temporary_file.fileno())

        if overwrite:
            os.replace(temporary_path, path)
        else:
            # Atomic creation without replacing an existing case.
            # Hard-link creation fails if the destination already exists.
            os.link(temporary_path, path)
            temporary_path.unlink()

    finally:
        if temporary_path and temporary_path.exists():
            temporary_path.unlink()


def save_case(case: dict) -> str:
    """
    Save a new case.

    Duplicate case IDs are rejected.
    """

    validate_case_record(case)
    initialize_storage()

    case_id = _validate_case_id(case["case_id"])
    status = case["metadata"]["status"]

    target = _case_path(case_id, status)

    if target.exists():
        raise FileExistsError(
            f"Case already exists: {case_id}"
        )

    _write_atomic(target, case, overwrite=False)

    return str(target)


def load_case(case_id: str) -> dict:
    """Load a case from active or closed storage."""

    initialize_storage()

    case_id = _validate_case_id(case_id)

    active_path = _case_path(case_id, "OPEN")
    closed_path = _case_path(case_id, "CLOSED")

    if active_path.exists():
        target = active_path
    elif closed_path.exists():
        target = closed_path
    else:
        raise FileNotFoundError(
            f"Case not found: {case_id}"
        )

    with target.open("r", encoding="utf-8") as file:
        case = json.load(file)

    validate_case_record(case)

    return case


def update_case(case: dict) -> str:
    """
    Update an existing case without changing its identity.
    """

    validate_case_record(case)
    initialize_storage()

    case_id = _validate_case_id(case["case_id"])
    status = case["metadata"]["status"]

    target = _case_path(case_id, status)
    other_status = "CLOSED" if status == "OPEN" else "OPEN"
    other_path = _case_path(case_id, other_status)

    if other_path.exists():
        raise ValueError("Case status does not match its storage location")

    if not target.exists():
        raise FileNotFoundError(
            f"Cannot update a case that does not exist: {case_id}"
        )

    with target.open("r", encoding="utf-8") as file:
        existing = json.load(file)

    if existing.get("case_id") != case_id:
        raise ValueError("Stored case identity mismatch")

    if existing.get("incident_id") != case.get("incident_id"):
        raise ValueError("Cannot change the incident_id of a case")

    _write_atomic(target, case, overwrite=True)

    return str(target)


def list_cases(status: str = "ALL") -> list[dict]:
    """List case summaries."""

    initialize_storage()

    if status == "OPEN":
        directories = [ACTIVE_DIR]
    elif status == "CLOSED":
        directories = [CLOSED_DIR]
    elif status == "ALL":
        directories = [ACTIVE_DIR, CLOSED_DIR]
    else:
        raise ValueError("status must be ALL, OPEN or CLOSED")

    cases = []

    for directory in directories:
        for path in sorted(directory.glob("CASE-*.json")):

            with path.open("r", encoding="utf-8") as file:
                case = json.load(file)

            validate_case_record(case)

            cases.append({
                "case_id": case["case_id"],
                "incident_id": case["incident_id"],
                "status": case["metadata"]["status"],
                "created_at": case["metadata"]["created_at"],
                "updated_at": case["metadata"]["updated_at"],
            })

    return sorted(
        cases,
        key=lambda item: item["created_at"],
        reverse=True,
    )


def move_case(case: dict) -> str:
    """
    Move an existing case between active and closed storage.

    The destination must not already exist.
    The case identity must remain unchanged.
    """

    validate_case_record(case)
    initialize_storage()

    case_id = _validate_case_id(case["case_id"])
    status = case["metadata"]["status"]

    if status == "OPEN":
        source = _case_path(case_id, "CLOSED")
        target = _case_path(case_id, "OPEN")
    elif status == "CLOSED":
        source = _case_path(case_id, "OPEN")
        target = _case_path(case_id, "CLOSED")
    else:
        raise ValueError("Invalid case status")

    if not source.exists():
        raise FileNotFoundError(
            f"Existing case not found for transition: {case_id}"
        )

    if target.exists():
        raise FileExistsError(
            f"Destination case already exists: {case_id}"
        )

    with source.open("r", encoding="utf-8") as file:
        existing = json.load(file)

    validate_case_record(existing)

    if existing["case_id"] != case_id:
        raise ValueError("Stored case identity mismatch")

    if existing["incident_id"] != case["incident_id"]:
        raise ValueError("Cannot change the incident_id of a case")

    if existing["metadata"]["status"] == status:
        raise ValueError("Case is already in the requested status")

    _write_atomic(target, case, overwrite=False)

    try:
        source.unlink()
    except OSError:
        # Preserve the original source if cleanup fails.
        target.unlink(missing_ok=True)
        raise

    return str(target)

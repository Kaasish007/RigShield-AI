"""RigShield AI - Deterministic Risk Assessment Engine.

Reads the RAG pipeline output and, optionally, a structured evidence bundle and
a human analyst context file, then produces a reproducible, explainable risk assessment as JSON.

No LLM, network access, randomness, clock or control-system interaction.

What is scored
    * ``observed_evidence`` from the RAG output (narrow anomaly-term rule only)
    * typed records in the evidence bundle (rules ``EV-*``)
    * justified analyst overrides supported by typed evidence records

How each factor can be assigned
    observed_behaviour    automatic only for ``anomalous_activity``; an analyst
                          may set ``control_command_issued``,
                          ``configuration_change`` or ``logic_modification``
                          from typed records
    asset_criticality     ``asset`` inventory records
    authorization_status  ``access_log`` + ``change_ticket`` + ``log_coverage``
    integrity_impact      ``integrity_check`` records
    availability_impact   ``service_status`` + ``log_coverage``
    process_impact        ``process_telemetry`` + ``process_threshold`` +
                          ``log_coverage``, or ``process_event``

Missing, ambiguous or contradictory evidence leaves a factor ``unknown``, and so
does a rejected record that could have contradicted a finding. Analyst overrides
of the other five factors can only confirm an automatic finding. Quoted text
never establishes an override.
The bundle is trusted as supplied: the engine cannot verify its origin.

What is never scored
    * initial_hypotheses, MITRE candidates, NIST excerpts
    * incident_summary / nist_context.summary / uncertainties (LLM-influenced)
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

ENGINE_VERSION = "1.1.1"
UNKNOWN = "unknown"
UNDETERMINED = "UNDETERMINED"

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PROCESSED_DIR = PROJECT_ROOT / "knowledge_base" / "processed"
DEFAULT_INPUT = PROCESSED_DIR / "latest_rag_analysis.json"
DEFAULT_OUTPUT = PROCESSED_DIR / "latest_risk_assessment.json"

# Assumption: these weights are a project heuristic for a simulation. They are
# not taken from NIST SP 800-82, MITRE ATT&CK or any calibrated incident data.
# The highest value of each factor sums to 100.
DEFAULT_CONFIG: dict[str, Any] = {
    "factors": {
        "asset_criticality": {"low": 5, "medium": 10, "high": 15, "critical": 20},
        "observed_behaviour": {
            "no_anomaly": 0,
            "anomalous_activity": 8,
            "control_command_issued": 10,
            "configuration_change": 16,
            "logic_modification": 20,
        },
        "authorization_status": {"authorized": 0, "unauthorized": 15},
        "integrity_impact": {"none": 0, "limited": 7, "significant": 15},
        "availability_impact": {"none": 0, "degraded": 8, "disrupted": 15},
        "process_impact": {
            "none": 0, "minor": 5, "disrupted": 10, "safety_hazard": 15,
        },
    },
    # Lowest score for each band, in ascending order.
    "severity_bands": [["LOW", 0], ["MEDIUM", 25], ["HIGH", 50], ["CRITICAL", 75]],
    # Below this share of known weight, a LOW/MEDIUM floor is not a verdict.
    "minimum_coverage_percent": 60,
    # A rule fires only when every listed factor has one of the listed values.
    "escalation_rules": [
        {
            "id": "ESC-SAFETY",
            "when": {"process_impact": ["safety_hazard"]},
            "minimum_severity": "CRITICAL",
        },
        {
            "id": "ESC-UNAUTH-MODIFY",
            "when": {
                "authorization_status": ["unauthorized"],
                "observed_behaviour": ["configuration_change", "logic_modification"],
            },
            "minimum_severity": "HIGH",
        },
        {
            "id": "ESC-AVAILABILITY",
            "when": {
                "availability_impact": ["disrupted"],
                "asset_criticality": ["high", "critical"],
            },
            "minimum_severity": "HIGH",
        },
    ],
    "anomaly_terms": ["unusual", "unexpected", "anomalous", "abnormal"],
    # A statement containing any of these is not auto-classified.
    "negation_terms": [
        "no", "not", "never", "without", "none", "cannot", "unconfirmed",
        "ruled out", "may", "might", "possible", "possibly", "suspected",
        # negation
        "nobody", "nothing", "neither", "nor", "false", "denied", "denies",
        # hearsay and reported-but-unverified statements
        "reported", "reportedly", "reports", "report", "allegedly", "alleged",
        "claim", "claims", "claimed", "said", "says", "according to", "heard",
        "rumoured", "rumored", "hearsay", "unverified", "unsubstantiated",
        # uncertainty
        "appear", "appears", "appeared", "apparently", "seem", "seems",
        "seemed", "seemingly", "look", "looks", "looked", "could", "would",
        "likely", "unlikely", "perhaps", "maybe", "potential", "potentially",
        "believe", "believed", "thought", "assumed", "suspect", "suspects",
        "uncertain", "unclear", "whether", "if", "pending",
        "awaiting", "to be verified", "to be confirmed",
    ],
}


class RiskEngineError(Exception):
    """Raised when input or configuration cannot be assessed safely."""


# ---------------------------------------------------------------------------
# Loading and validation
# ---------------------------------------------------------------------------

def load_json_object(path: Path) -> dict[str, Any]:
    """Load a JSON file whose top level must be an object."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except FileNotFoundError as error:
        raise RiskEngineError(f"File not found: {path}") from error
    except (OSError, UnicodeDecodeError) as error:
        raise RiskEngineError(f"Could not read {path}: {error}") from error
    except json.JSONDecodeError as error:
        raise RiskEngineError(
            f"Malformed JSON in {path} (line {error.lineno}, "
            f"column {error.colno}): {error.msg}"
        ) from error

    if not isinstance(data, dict):
        raise RiskEngineError(f"{path} must contain a JSON object.")
    return data


def validate_config(config: dict[str, Any]) -> None:
    """Reject configurations that would give misleading scores."""
    try:
        factors = config["factors"]
        if set(factors) != set(DEFAULT_CONFIG["factors"]):
            raise RiskEngineError("Config must define exactly the six factors.")

        for name, values in factors.items():
            if not values or UNKNOWN in values:
                raise RiskEngineError(f"Invalid value table for '{name}'.")
            if any(type(p) is not int or p < 0 for p in values.values()):
                raise RiskEngineError(f"Points for '{name}' must be integers >= 0.")

        if sum(max(v.values()) for v in factors.values()) != 100:
            raise RiskEngineError("Factor maximums must sum to 100.")

        bands = config["severity_bands"]
        labels = [label for label, _ in bands]
        starts = [start for _, start in bands]
        if labels != ["LOW", "MEDIUM", "HIGH", "CRITICAL"]:
            raise RiskEngineError("Bands must be LOW, MEDIUM, HIGH, CRITICAL.")
        if starts[0] != 0 or starts != sorted(set(starts)):
            raise RiskEngineError("Band starts must begin at 0 and increase.")

        if not 0 <= config["minimum_coverage_percent"] <= 100:
            raise RiskEngineError("minimum_coverage_percent must be 0-100.")

        for rule in config["escalation_rules"]:
            if rule["minimum_severity"] not in labels or not rule["when"]:
                raise RiskEngineError(f"Invalid escalation rule: {rule.get('id')}")
            for factor, allowed in rule["when"].items():
                if not set(allowed) <= set(factors[factor]):
                    raise RiskEngineError(f"Rule {rule['id']}: bad values.")

        for key in ("anomaly_terms", "negation_terms"):
            if not all(isinstance(term, str) and term for term in config[key]):
                raise RiskEngineError(f"{key} must be a list of strings.")
    except RiskEngineError:
        raise
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        raise RiskEngineError(f"Invalid configuration: {error!r}") from error


def load_config(path: Path | None = None) -> dict[str, Any]:
    """Return the default config, with optional top-level keys replaced."""
    config = copy.deepcopy(DEFAULT_CONFIG)
    if path is not None:
        overrides = load_json_object(path)
        unexpected = set(overrides) - set(config)
        if unexpected:
            raise RiskEngineError(f"Unknown config keys: {sorted(unexpected)}")
        config.update(overrides)
    validate_config(config)
    return config


def _string_list(data: dict[str, Any], field: str, warnings: list[str]) -> list[str]:
    """Read a list of non-empty strings, recording anything that is dropped."""
    value = data.get(field)
    if value is None:
        warnings.append(f"Field '{field}' is missing; treated as empty.")
        return []
    if not isinstance(value, list):
        warnings.append(f"Field '{field}' is not a list; ignored.")
        return []
    cleaned = [item.strip() for item in value if isinstance(item, str) and item.strip()]
    if len(cleaned) != len(value):
        warnings.append(f"Field '{field}' had empty or non-string items; dropped.")
    return cleaned


def parse_rag_analysis(data: dict[str, Any]) -> dict[str, Any]:
    """Extract the fields the engine uses from the RAG pipeline output."""
    if not isinstance(data, dict):
        raise RiskEngineError("RAG analysis must be a JSON object.")
    if data.get("status") != "success":
        raise RiskEngineError(
            f"RAG analysis status is {data.get('status')!r}, not 'success'. "
            f"{data.get('error', '')}".strip()
        )

    warnings: list[str] = []
    incident_id = data.get("incident_id")
    if not isinstance(incident_id, str) or not incident_id.strip():
        warnings.append("Field 'incident_id' is missing or invalid.")
        incident_id = "UNKNOWN"

    mitre = data.get("mitre_assessment")
    if not isinstance(mitre, dict):
        warnings.append("Field 'mitre_assessment' is missing or invalid.")
        mitre = {}

    def technique_ids(key: str) -> list[str]:
        items = mitre.get(key)
        if not isinstance(items, list):
            return []
        return [
            str(item["technique_id"])
            for item in items
            if isinstance(item, dict) and item.get("technique_id")
        ]

    return {
        "incident_id": incident_id.strip(),
        "observed_evidence": _string_list(data, "observed_evidence", warnings),
        "initial_hypotheses": _string_list(data, "initial_hypotheses", warnings),
        "unknowns": _string_list(data, "unknowns", warnings),
        "candidate_ids": technique_ids("candidate_techniques"),
        "confirmed_ids": technique_ids("confirmed_techniques"),
        "warnings": warnings,
    }


# ---------------------------------------------------------------------------
# Factor assessment
# ---------------------------------------------------------------------------

def _unknown_factor(explanation: str, rule_id: str = "NO-EVIDENCE") -> dict[str, Any]:
    return {
        "value": UNKNOWN,
        "source": "none",
        "evidence": [],
        "evidence_refs": [],
        "basis": None,
        "justification": None,
        "rule_id": rule_id,
        "method": "none",
        "explanation": explanation,
    }


def _has_term(text: str, terms: list[str]) -> bool:
    return any(re.search(rf"\b{re.escape(t)}\b", text, re.IGNORECASE) for t in terms)


def _denies_anomaly(text: str, config: dict[str, Any]) -> bool:
    """True if a statement directly negates an anomaly, e.g. 'no unusual ...'."""
    terms = "|".join(map(re.escape, config["anomaly_terms"]))
    if not terms:
        return False
    pattern = (
        rf"(?:\b(?:no|not|never|none|nothing)\b|n['\u2019]t\b)"
        rf"(?:\s+\w+){{0,2}}\s+(?:{terms})\b"
    )
    return bool(re.search(pattern, text, re.IGNORECASE))


def classify_behaviour(observed: list[str], config: dict[str, Any]) -> dict[str, Any]:
    """Conservatively detect reported anomalies in observed evidence.

    This rule can only yield ``anomalous_activity``. Stronger findings need an
    analyst, because keyword matching cannot confirm them.
    """
    matches = [
        statement for statement in observed
        if _has_term(statement, config["anomaly_terms"])
        and not _has_term(statement, config["negation_terms"])
        and not re.search(r"n['\u2019]t\b|\?", statement, re.IGNORECASE)
    ]
    if matches and any(_denies_anomaly(text, config) for text in observed):
        return _unknown_factor(
            "Observed statements both report and deny anomalous activity.",
            "BEH-CONFLICT",
        )
    if not matches:
        return _unknown_factor(
            "No observed statement could be classified automatically.",
            "BEH-ANOMALY-TERMS",
        )
    return {
        **_unknown_factor("Observed evidence reports anomalous activity."),
        "value": "anomalous_activity",
        "source": "rule:anomaly_terms",
        "evidence": matches,
        "evidence_refs": [
            {"type": "observed_evidence", "source": "rag.observed_evidence"}
        ],
        "rule_id": "BEH-ANOMALY-TERMS",
        "method": "automatic",
    }


# ---------------------------------------------------------------------------
# Evidence bundle
# ---------------------------------------------------------------------------

ACTION_TYPES = {"control_command", "other"}
CHANGE_OBJECTS = {"logic", "program", "firmware", "configuration"}
SERVICES = {"heartbeat", "communication", "service"}
CONSEQUENCES = ["none", "minor", "disrupted", "safety_hazard"]
THRESHOLD_KEYS = ("low", "high", "safety_low", "safety_high")
COVERAGE_LOGS = {"access_log", "service_status", "process_telemetry"}
# Record types that describe something happening at a point in time.
EVENT_TYPES = {
    "access_log", "integrity_check", "service_status",
    "process_telemetry", "process_event",
}
WINDOW_TYPES = {"change_ticket", "log_coverage"}


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _one_of(value: Any, allowed: Any) -> bool:
    return isinstance(value, str) and value in allowed


def _number(value: Any) -> bool:
    try:
        return type(value) in (int, float) and math.isfinite(value)
    except OverflowError:
        return False


def _parse_time(value: Any) -> datetime | None:
    """Parse an ISO 8601 timestamp; a timezone is mandatory."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else None


def _record_problem(record: dict[str, Any]) -> str | None:
    """Return why a record is unusable, or None if it is well formed."""
    kind = record.get("type")
    if not _text(record.get("source")):
        return "missing 'source'"
    if not _text(record.get("asset_id")):
        return "missing 'asset_id'"
    if _one_of(kind, EVENT_TYPES) and not _parse_time(record.get("timestamp")):
        return "'timestamp' must be ISO 8601 with a timezone"
    if _one_of(kind, WINDOW_TYPES):
        start = _parse_time(record.get("window_start"))
        end = _parse_time(record.get("window_end"))
        if not start or not end or start > end:
            return "invalid 'window_start'/'window_end'"

    if kind == "asset":
        table = DEFAULT_CONFIG["factors"]["asset_criticality"]
        valid = _one_of(record.get("criticality"), table)
    elif kind == "access_log":
        valid = (
            _text(record.get("principal")) and _text(record.get("action"))
            and _one_of(record.get("access_decision"), {"allowed", "denied"})
            and (
                "action_type" not in record
                or _one_of(record["action_type"], ACTION_TYPES)
            )
        )
    elif kind == "change_ticket":
        lists = [record.get("approved_principals"), record.get("approved_actions")]
        valid = (
            _one_of(record.get("status"), {"approved", "rejected", "pending"})
            and all(isinstance(v, list) and v and all(map(_text, v)) for v in lists)
        )
    elif kind == "log_coverage":
        valid = (
            _one_of(record.get("log"), COVERAGE_LOGS)
            and type(record.get("complete")) is bool
        )
    elif kind == "integrity_check":
        valid = (
            _one_of(record.get("object"), CHANGE_OBJECTS)
            and type(record.get("modified")) is bool
        )
    elif kind == "service_status":
        valid = (
            _one_of(record.get("service"), SERVICES)
            and _one_of(record.get("status"), {"up", "degraded", "down"})
        )
    elif kind == "process_telemetry":
        valid = _text(record.get("metric")) and _number(record.get("value"))
    elif kind == "process_threshold":
        limits = [record[k] for k in THRESHOLD_KEYS if k in record]
        valid = (
            _text(record.get("metric")) and bool(limits)
            and all(map(_number, limits))
        )
        if valid:
            ordered = [
                record[k] for k in ("safety_low", "low", "high", "safety_high")
                if k in record
            ]
            valid = ordered == sorted(ordered)
    elif kind == "process_event":
        valid = _one_of(record.get("consequence"), CONSEQUENCES)
    else:
        return f"unsupported type {kind!r}"

    return None if valid else f"invalid fields for type '{kind}'"


def _could_be_relevant(
    record: dict[str, Any], asset: str, start: datetime, end: datetime
) -> bool:
    """False only if a rejected record is clearly about something else."""
    other = record.get("asset_id")
    if _text(other) and other.strip().casefold() != asset.strip().casefold():
        return False
    when = _parse_time(record.get("timestamp"))
    return not (
        _one_of(record.get("type"), EVENT_TYPES) and when
        and not start <= when <= end
    )


def parse_evidence(
    bundle: dict[str, Any], incident_id: str, warnings: list[str]
) -> dict[str, Any]:
    """Validate a bundle and keep records relevant to this asset and window."""
    if not isinstance(bundle, dict):
        raise RiskEngineError("Evidence bundle must be a JSON object.")
    if bundle.get("incident_id") != incident_id:
        raise RiskEngineError(
            f"Evidence incident_id {bundle.get('incident_id')!r} does not match "
            f"RAG incident_id {incident_id!r}."
        )
    asset = bundle.get("affected_asset_id")
    if not _text(asset):
        raise RiskEngineError("Evidence bundle needs 'affected_asset_id'.")
    window = bundle.get("incident_window")
    window = window if isinstance(window, dict) else {}
    start, end = _parse_time(window.get("start")), _parse_time(window.get("end"))
    if not start or not end or start > end:
        raise RiskEngineError(
            "Evidence bundle needs 'incident_window' with ISO 8601 'start' and "
            "'end', including timezones."
        )
    records = bundle.get("records")
    if not isinstance(records, list):
        raise RiskEngineError("Evidence bundle needs a 'records' list.")

    ids = [r.get("record_id") for r in records if isinstance(r, dict)]
    usable: dict[str, dict[str, Any]] = {}
    # Types with a rejected record. They block any finding the lost record
    # might have contradicted.
    tainted: set[str] = set()

    for index, record in enumerate(records):
        if not isinstance(record, dict) or not _text(record.get("record_id")):
            warnings.append(f"Evidence record #{index + 1} has no 'record_id'; rejected.")
            tainted.add("*")
            continue
        record_id = record["record_id"]
        kind = record.get("type")
        problem = _record_problem(record)
        if ids.count(record_id) > 1:
            problem = "duplicate 'record_id'"
        if problem:
            warnings.append(f"Evidence record '{record_id}' rejected: {problem}.")
            if _could_be_relevant(record, asset, start, end):
                known = _one_of(
                    kind, EVENT_TYPES | WINDOW_TYPES | {"asset", "process_threshold"}
                )
                tainted.add(kind if known else "*")
            continue
        if record["asset_id"] != asset:
            if _could_be_relevant(record, asset, start, end):
                # Differs only by case or spacing: possibly a mistyped ID.
                tainted.add(kind if isinstance(kind, str) else "*")
            warnings.append(f"Evidence record '{record_id}' is for another asset; not used.")
            continue
        if kind in EVENT_TYPES and not start <= _parse_time(record["timestamp"]) <= end:
            warnings.append(
                f"Evidence record '{record_id}' is outside the incident window; not used."
            )
            continue
        usable[record_id] = record

    return {
        "records": {key: usable[key] for key in sorted(usable)},
        "tainted": tainted,
        "start": start,
        "end": end,
    }


def _of_type(evidence: dict[str, Any], kind: str) -> list[dict[str, Any]]:
    return [r for r in evidence["records"].values() if r["type"] == kind]


def _tainted(evidence: dict[str, Any], *kinds: str) -> bool:
    return bool(evidence["tainted"] & {"*", *kinds})


def _covered(evidence: dict[str, Any], log: str) -> bool:
    """True only if a log is positively attested complete for the whole window."""
    claims = [r for r in _of_type(evidence, "log_coverage") if r["log"] == log]
    if _tainted(evidence, log, "log_coverage") or not all(r["complete"] for r in claims):
        return False
    return any(
        _parse_time(r["window_start"]) <= evidence["start"]
        and _parse_time(r["window_end"]) >= evidence["end"]
        for r in claims
    )


def _refs(records: list[dict[str, Any]]) -> list[dict[str, str]]:
    return [
        {"record_id": r["record_id"], "type": r["type"], "source": r["source"]}
        for r in records
    ]


def _excerpts(records: list[dict[str, Any]]) -> list[str]:
    return [json.dumps(r, sort_keys=True) for r in records]


def _finding(
    value: str, rule_id: str, explanation: str, records: list[dict[str, Any]]
) -> dict[str, Any]:
    """Build an automatically assessed factor with its audit trail."""
    return {
        **_unknown_factor(explanation, rule_id),
        "value": value,
        "source": f"rule:{rule_id}",
        "evidence": _excerpts(records),
        "evidence_refs": _refs(records),
        "method": "automatic",
    }


def _undecided(
    rule_id: str, explanation: str, records: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    """Build an unknown factor, keeping the records that were examined."""
    records = records or []
    return {
        **_unknown_factor(explanation, rule_id),
        "evidence": _excerpts(records),
        "evidence_refs": _refs(records),
    }


def assess_criticality(evidence: dict[str, Any]) -> dict[str, Any]:
    """Criticality comes only from inventory records for the affected asset."""
    records = _of_type(evidence, "asset")
    values = {r["criticality"] for r in records}
    if not values:
        return _undecided("EV-ASSET-NONE", "No asset inventory record.")
    if len(values) > 1:
        return _undecided("EV-ASSET-CONFLICT", "Inventory records disagree.", records)
    return _finding(values.pop(), "EV-ASSET-001", "Taken from asset inventory.", records)


def assess_authorization(evidence: dict[str, Any]) -> dict[str, Any]:
    """Match each logged activity against change tickets."""
    activities = _of_type(evidence, "access_log")
    tickets = _of_type(evidence, "change_ticket")
    if not activities:
        return _undecided(
            "EV-AUTH-NO-LOG",
            "No access log records. Missing logs prove neither outcome.", tickets,
        )

    decisions: dict[tuple[str, str, datetime], set[str]] = {}
    for activity in activities:
        key = (
            activity["principal"], activity["action"],
            _parse_time(activity["timestamp"]),
        )
        decisions.setdefault(key, set()).add(activity["access_decision"])
    if any(len(found) > 1 for found in decisions.values()):
        return _undecided(
            "EV-AUTH-CONFLICT", "Access logs both allow and deny one event.",
            activities + tickets,
        )

    verdicts, used = [], []
    for activity in activities:
        when = _parse_time(activity["timestamp"])
        matching = [
            t for t in tickets
            if activity["principal"] in t["approved_principals"]
            and activity["action"] in t["approved_actions"]
            and _parse_time(t["window_start"]) <= when <= _parse_time(t["window_end"])
        ]
        states = {t["status"] for t in matching}
        denied = activity["access_decision"] == "denied"
        used += [activity, *(t for t in matching if t not in used)]
        if "approved" in states and (denied or "rejected" in states):
            verdicts.append("conflict")
        elif denied or "rejected" in states:
            verdicts.append("unauthorized")
        elif "approved" in states:
            verdicts.append("authorized")
        else:
            verdicts.append(UNKNOWN)

    if "conflict" in verdicts:
        return _undecided("EV-AUTH-CONFLICT", "Authorization records contradict.", used)
    if "unauthorized" in verdicts:
        return _finding(
            "unauthorized", "EV-AUTH-DENIED",
            "An activity was denied by access control or covered by a rejected ticket.",
            used,
        )
    if (
        all(v == "authorized" for v in verdicts)
        and _covered(evidence, "access_log")
        and not _tainted(evidence, "change_ticket")
    ):
        used += [r for r in _of_type(evidence, "log_coverage") if r["log"] == "access_log"]
        return _finding(
            "authorized", "EV-AUTH-APPROVED",
            "Every activity matches an approved ticket and the log is complete.", used,
        )
    return _undecided(
        "EV-AUTH-INCOMPLETE",
        "Approval records or log completeness are insufficient.", used,
    )


def assess_integrity(evidence: dict[str, Any]) -> dict[str, Any]:
    """Use confirmed comparison results for PLC logic, program, firmware, config."""
    records = _of_type(evidence, "integrity_check")
    results: dict[str, set[bool]] = {}
    for record in records:
        results.setdefault(record["object"], set()).add(record["modified"])

    if not records:
        return _undecided("EV-INTEG-NONE", "No integrity check records.")
    if any(len(found) > 1 for found in results.values()):
        return _undecided("EV-INTEG-CONFLICT", "Integrity checks contradict.", records)
    changed = {name for name, found in results.items() if True in found}
    if changed:
        value = "limited" if changed == {"configuration"} else "significant"
        return _finding(
            value, "EV-INTEG-MODIFIED",
            f"Confirmed modification of: {', '.join(sorted(changed))}.",
            [r for r in records if r["modified"]],
        )
    if set(results) == CHANGE_OBJECTS and not _tainted(evidence, "integrity_check"):
        return _finding(
            "none", "EV-INTEG-VERIFIED",
            "Logic, program, firmware and configuration checked unchanged.", records,
        )
    return _undecided(
        "EV-INTEG-PARTIAL", "Not every object type was checked.", records
    )


def assess_availability(evidence: dict[str, Any]) -> dict[str, Any]:
    """Use explicit heartbeat, communication and service status records."""
    records = _of_type(evidence, "service_status")
    if not records:
        return _undecided("EV-AVAIL-NONE", "No service status records.")
    seen: dict[tuple[str, datetime], set[str]] = {}
    for record in records:
        key = (record["service"], _parse_time(record["timestamp"]))
        seen.setdefault(key, set()).add(record["status"])
    if any(len(states) > 1 for states in seen.values()):
        return _undecided("EV-AVAIL-CONFLICT", "Status records contradict.", records)

    for status, value in (("down", "disrupted"), ("degraded", "degraded")):
        matching = [r for r in records if r["status"] == status]
        if matching:
            return _finding(
                value, f"EV-AVAIL-{status.upper()}",
                f"A monitored service reported '{status}'.", matching,
            )
    services = {r["service"] for r in records}
    if {"heartbeat", "communication"} <= services and _covered(evidence, "service_status"):
        return _finding(
            "none", "EV-AVAIL-UP",
            "Heartbeat and communication stayed up with complete monitoring.", records,
        )
    return _undecided(
        "EV-AVAIL-PARTIAL", "Up readings alone do not cover the window.", records
    )


def assess_process(evidence: dict[str, Any]) -> dict[str, Any]:
    """Use thresholded telemetry and documented process consequences."""
    telemetry = _of_type(evidence, "process_telemetry")
    events = _of_type(evidence, "process_event")
    limits: dict[str, list[dict[str, Any]]] = {}
    for record in _of_type(evidence, "process_threshold"):
        limits.setdefault(record["metric"], []).append(record)

    if not telemetry and not events:
        return _undecided("EV-PROC-NONE", "No telemetry or process event records.")

    every = telemetry + events
    readings: dict[tuple[str, datetime], set[float]] = {}
    for record in telemetry:
        key = (record["metric"], _parse_time(record["timestamp"]))
        readings.setdefault(key, set()).add(record["value"])
    thresholds_clash = any(
        len({tuple(t.get(k) for k in THRESHOLD_KEYS) for t in group}) > 1
        for group in limits.values()
    )
    if thresholds_clash or any(len(v) > 1 for v in readings.values()):
        return _undecided("EV-PROC-CONFLICT", "Telemetry or thresholds contradict.", every)

    levels, support, unevaluated = [], [], False
    for record in telemetry:
        if record["metric"] not in limits:
            unevaluated = True
            continue
        limit = limits[record["metric"]][0]
        value = record["value"]
        level = None
        if value < limit.get("safety_low", -math.inf) or value > limit.get("safety_high", math.inf):
            level = "safety_hazard"
        elif value < limit.get("low", -math.inf) or value > limit.get("high", math.inf):
            level = "minor"
        if level:
            levels.append(level)
            support += [record, *([limit] if limit not in support else [])]
    for record in events:
        levels.append(record["consequence"])
        support.append(record)

    if "none" in levels and any(level != "none" for level in levels):
        return _undecided(
            "EV-PROC-CONFLICT",
            "A 'no consequence' record contradicts other process evidence.", support,
        )
    worst = max(levels, key=CONSEQUENCES.index, default="none")
    if worst != "none":
        return _finding(
            worst, "EV-PROC-CONSEQUENCE",
            "Threshold excursion or documented process consequence.", support,
        )
    clean = not unevaluated and not _tainted(
        evidence, "process_telemetry", "process_event", "process_threshold"
    )
    if clean and events:
        return _finding("none", "EV-PROC-DOCUMENTED-NONE",
                        "Documented as having no process consequence.", every)
    if clean and _covered(evidence, "process_telemetry"):
        return _finding("none", "EV-PROC-WITHIN-LIMITS",
                        "Complete telemetry stayed within thresholds.", every)
    return _undecided(
        "EV-PROC-PARTIAL", "Telemetry is incomplete or lacks thresholds.", every
    )


# A rejected record of these types could contradict the factor's finding.
BLOCKING_TYPES = {
    "asset_criticality": ("asset",),
    "authorization_status": ("access_log", "change_ticket"),
    "integrity_impact": ("integrity_check",),
    "availability_impact": ("service_status",),
    "process_impact": (
        "process_telemetry", "process_event", "process_threshold",
    ),
}


EVIDENCE_ASSESSORS = {
    "asset_criticality": assess_criticality,
    "authorization_status": assess_authorization,
    "integrity_impact": assess_integrity,
    "availability_impact": assess_availability,
    "process_impact": assess_process,
}

# Record types an analyst may cite for each factor.
OVERRIDE_REF_TYPES = {
    "asset_criticality": {"asset"},
    "observed_behaviour": {"access_log", "integrity_check"},
    "authorization_status": {"access_log", "change_ticket"},
    "integrity_impact": {"integrity_check"},
    "availability_impact": {"service_status"},
    "process_impact": {"process_telemetry", "process_event"},
}


def _record_shows(
    value: str, record: dict[str, Any], evidence: dict[str, Any]
) -> bool:
    """True if one typed record establishes a behaviour value uncontradicted."""
    if value == "control_command_issued":
        if (
            record["type"] != "access_log"
            or record.get("action_type") != "control_command"
            or _tainted(evidence, "access_log")
        ):
            return False
        same_event = ("principal", "action")
        return all(
            other["access_decision"] == "allowed"
            for other in _of_type(evidence, "access_log")
            if all(other[k] == record[k] for k in same_event)
            and _parse_time(other["timestamp"]) == _parse_time(record["timestamp"])
        )

    objects = {"logic_modification": "logic", "configuration_change": "configuration"}
    if (
        value not in objects
        or record["type"] != "integrity_check"
        or record["object"] != objects[value]
        or _tainted(evidence, "integrity_check")
    ):
        return False
    return all(
        other["modified"]
        for other in _of_type(evidence, "integrity_check")
        if other["object"] == record["object"]
    )


def _override_is_supported(
    name: str,
    value: str,
    refs: list[str],
    previous: dict[str, Any],
    evidence: dict[str, Any] | None,
) -> bool:
    """Decide from typed records only whether an override may be applied."""
    if not evidence or not refs:
        return False
    if name == "observed_behaviour":
        return all(
            _record_shows(value, evidence["records"][ref], evidence) for ref in refs
        )
    # Other factors are fully rule-based: an override may only confirm the
    # finding, citing records that determined it.
    determining = {r.get("record_id") for r in previous["evidence_refs"]}
    return previous["value"] == value and set(refs) <= determining


def apply_analyst_context(
    factors: dict[str, dict[str, Any]],
    context: dict[str, Any],
    analysis: dict[str, Any],
    config: dict[str, Any],
    warnings: list[str],
    evidence_bundle: dict[str, Any] | None = None,
) -> None:
    """Apply justified, evidence-backed overrides; reject anything else."""
    if not isinstance(context, dict):
        raise RiskEngineError("Analyst context must be a JSON object.")
    if context.get("incident_id") != analysis["incident_id"]:
        raise RiskEngineError(
            f"Analyst context incident_id {context.get('incident_id')!r} does not "
            f"match RAG incident_id {analysis['incident_id']!r}."
        )
    assessed_by = context.get("assessed_by")
    if not isinstance(assessed_by, str) or not assessed_by.strip():
        raise RiskEngineError("Analyst context needs a non-empty 'assessed_by'.")
    supplied = context.get("factors")
    if not isinstance(supplied, dict):
        raise RiskEngineError("Analyst context needs a 'factors' object.")

    observed = set(analysis["observed_evidence"])
    records = evidence_bundle["records"] if evidence_bundle else {}

    for name in sorted(supplied):
        entry = supplied[name]
        if name not in factors:
            warnings.append(f"Unknown factor '{name}' in analyst context; ignored.")
            continue
        if not isinstance(entry, dict):
            warnings.append(f"'{name}' must be an object; ignored.")
            continue

        value = entry.get("value")
        if value == UNKNOWN:
            continue
        if not isinstance(value, str) or value not in config["factors"][name]:
            warnings.append(f"Invalid value {value!r} for '{name}'; ignored.")
            continue
        justification = entry.get("justification")
        if not _text(justification):
            warnings.append(f"'{name}' needs a 'justification'; ignored.")
            continue

        refs = entry.get("evidence_refs", [])
        if not isinstance(refs, list) or not all(
            isinstance(r, str)
            and r in records
            and records[r]["type"] in OVERRIDE_REF_TYPES[name]
            for r in refs
        ):
            warnings.append(
                f"'{name}' has an invalid or irrelevant evidence reference; ignored."
            )
            continue

        basis = entry.get("basis") if _text(entry.get("basis")) else None
        cited = entry.get("evidence", [])
        if not isinstance(cited, list) or not all(
            isinstance(c, str) and c.strip() in observed for c in cited
        ):
            warnings.append(
                f"'{name}' must cite statements copied exactly from "
                "observed_evidence; ignored."
            )
            continue
        # Quotes are kept as context only; they never establish a value.
        quotes = [c.strip() for c in cited]

        previous = factors[name]
        if not _override_is_supported(name, value, refs, previous, evidence_bundle):
            warnings.append(
                f"'{name}' override to '{value}' is not supported by typed "
                "evidence; ignored."
            )
            continue

        cited_records = [records[r] for r in refs]
        finding = {
            **_unknown_factor("Analyst override.", "ANALYST-OVERRIDE"),
            "value": value,
            "source": f"analyst:{assessed_by.strip()}",
            "evidence": quotes + _excerpts(cited_records),
            "evidence_refs": [
                {"type": "observed_evidence", "source": "rag.observed_evidence"}
                for _ in quotes
            ] + _refs(cited_records),
            "basis": basis,
            "justification": justification.strip(),
            "method": "analyst",
        }
        conflicted = previous["rule_id"].endswith("CONFLICT")
        if conflicted or previous["value"] not in (UNKNOWN, value):
            finding["overrode_automatic"] = {
                "value": previous["value"], "rule_id": previous["rule_id"],
            }
            warnings.append(
                f"Analyst override of '{name}' replaces automatic result "
                f"'{previous['value']}' ({previous['rule_id']})."
            )
        factors[name] = finding


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

def band_for(score: int, config: dict[str, Any]) -> str:
    """Map a score to its severity band."""
    return [label for label, start in config["severity_bands"] if score >= start][-1]


def score_factors(
    factors: dict[str, dict[str, Any]], config: dict[str, Any]
) -> dict[str, Any]:
    """Calculate score range, coverage, breakdown and severity."""
    breakdown = []
    floor = unknown_weight = 0

    for name, table in config["factors"].items():
        finding = factors[name]
        maximum = max(table.values())
        if finding["value"] == UNKNOWN:
            points = None
            unknown_weight += maximum
            effect = f"Unknown: adds nothing to the minimum, up to {maximum} to the maximum."
        else:
            points = table[finding["value"]]
            floor += points
            effect = f"'{finding['value']}' adds {points} of {maximum} points."
        breakdown.append({
            "factor": name, **finding,
            "points": points, "max_points": maximum, "effect": effect,
        })

    ceiling = floor + unknown_weight
    coverage = 100 - unknown_weight
    order = [label for label, _ in config["severity_bands"]]

    triggered = [
        rule for rule in config["escalation_rules"]
        if all(factors[f]["value"] in allowed for f, allowed in rule["when"].items())
    ]
    established = band_for(floor, config)
    for rule in triggered:
        established = max(established, rule["minimum_severity"], key=order.index)

    reasons = [
        f"Known factors give {floor}/100; unknowns allow up to {ceiling}/100. "
        f"Coverage is {coverage}%."
    ]
    reasons += [
        f"Rule {r['id']} requires at least {r['minimum_severity']}." for r in triggered
    ]

    highest_possible = max(band_for(ceiling, config), established, key=order.index)
    if unknown_weight == 0 or established == highest_possible:
        category, qualifier = established, "final"
        reasons.append(f"Unknown values cannot change the category {established}.")
    elif (
        coverage < config["minimum_coverage_percent"]
        and order.index(established) < order.index("HIGH")
    ):
        category, qualifier = UNDETERMINED, "insufficient_information"
        reasons.append(
            "Too little is known to assign a category. This is not a finding "
            "of safety or of compromise."
        )
    else:
        category, qualifier = established, "at_least"
        reasons.append(f"Severity is at least {established} and could be higher.")

    return {
        "risk_score": None if category == UNDETERMINED else floor,
        "score_range": {"minimum": floor, "maximum": ceiling},
        "coverage_percent": coverage,
        "severity": {
            "category": category,
            "qualifier": qualifier,
            "explanation": " ".join(reasons),
        },
        "score_breakdown": breakdown,
        "triggered_rules": [r["id"] for r in triggered],
    }


def assess_risk(
    rag_data: dict[str, Any],
    analyst_context: dict[str, Any] | None = None,
    config: dict[str, Any] | None = None,
    evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Produce a deterministic risk assessment without modifying any input."""
    config = copy.deepcopy(DEFAULT_CONFIG) if config is None else config
    validate_config(config)
    analysis = parse_rag_analysis(rag_data)
    warnings = list(analysis["warnings"])

    factors = {
        name: _unknown_factor("No supported information was supplied.")
        for name in config["factors"]
    }
    factors["observed_behaviour"] = classify_behaviour(
        analysis["observed_evidence"], config
    )
    parsed = None
    if evidence is not None:
        parsed = parse_evidence(evidence, analysis["incident_id"], warnings)
        for name, assessor in EVIDENCE_ASSESSORS.items():
            finding = assessor(parsed)
            blockers = BLOCKING_TYPES[name]
            if finding["value"] != UNKNOWN and _tainted(parsed, *blockers):
                finding = {
                    **_unknown_factor(
                        "A rejected record could contradict this finding.",
                        "EV-REJECTED-RECORD",
                    ),
                    "evidence": finding["evidence"],
                    "evidence_refs": finding["evidence_refs"],
                }
            # A custom config may not define every value the rules can emit.
            if finding["value"] not in (UNKNOWN, *config["factors"][name]):
                warnings.append(f"'{name}' value not in config; left unknown.")
                finding = _unknown_factor("Value not configured.", "CONFIG-MISMATCH")
            factors[name] = finding
    if analyst_context is not None:
        apply_analyst_context(
            factors, analyst_context, analysis, config, warnings, parsed
        )

    result = score_factors(factors, config)
    missing = [n for n, f in factors.items() if f["value"] == UNKNOWN]

    review_reasons = ["Scoring rules are uncalibrated heuristics for a simulation."]
    if missing:
        review_reasons.append(f"Missing factors: {', '.join(missing)}.")
    if result["severity"]["category"] in ("HIGH", "CRITICAL"):
        review_reasons.append("High or critical severity requires analyst sign-off.")
    if analysis["candidate_ids"]:
        review_reasons.append("Unverified MITRE candidates need evidence-based review.")
    if warnings:
        review_reasons.append("Some input was missing or rejected.")

    fingerprint = json.dumps(
        [rag_data, analyst_context, config, evidence],
        sort_keys=True, ensure_ascii=False
    )

    return {
        "status": "success",
        "engine": "rigshield-deterministic-risk",
        "engine_version": ENGINE_VERSION,
        "input_fingerprint": hashlib.sha256(
            fingerprint.encode("utf-8", errors="surrogatepass")
        ).hexdigest(),
        "incident_id": analysis["incident_id"],
        **result,
        "observed_evidence": analysis["observed_evidence"],
        "hypotheses_not_scored": analysis["initial_hypotheses"],
        "mitre_context": {
            "unverified_candidate_ids_not_scored": analysis["candidate_ids"],
            "confirmed_ids_not_scored": analysis["confirmed_ids"],
        },
        "uncertainties": analysis["unknowns"],
        "missing_information": missing,
        "human_review": {
            "required": True,
            "reasons": review_reasons,
            "autonomous_action_permitted": False,
        },
        "warnings": warnings,
    }


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    """Run the engine. Returns 0 on success and 1 on a handled error."""
    parser = argparse.ArgumentParser(description="RigShield deterministic risk engine")
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--context", type=Path, help="Analyst context JSON")
    parser.add_argument("--evidence", type=Path, help="Structured evidence JSON")
    parser.add_argument("--config", type=Path, help="Scoring config overrides JSON")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)

    try:
        protected = [p.resolve() for p in (
            args.input, args.context, args.config, args.evidence) if p]
        if args.output.resolve() in protected:
            raise RiskEngineError("--output must not overwrite an input file.")

        result = assess_risk(
            load_json_object(args.input),
            load_json_object(args.context) if args.context else None,
            load_config(args.config),
            load_json_object(args.evidence) if args.evidence else None,
        )
        text = json.dumps(result, indent=4)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text + "\n", encoding="utf-8")
    except (RiskEngineError, OSError) as error:
        print(json.dumps({"status": "error", "error": str(error)}, indent=4))
        return 1

    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())

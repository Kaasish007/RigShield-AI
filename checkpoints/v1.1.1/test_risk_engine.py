"""Synthetic tests for the RigShield deterministic risk engine."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path

from intelligence.risk.risk_engine import (
    DEFAULT_CONFIG,
    RiskEngineError,
    assess_risk,
    load_config,
    load_json_object,
    main,
)

UNUSUAL = "Unusual commands were sent to a PLC."
MODIFIED = "The PLC logic was modified."
NOT_APPROVED = "Change records show the modification was not authorized."
OUTAGE = "The pump control service was unavailable for 20 minutes."


def rag(observed, hypotheses=(), unknowns=(), candidates=()):
    """Build input shaped like the RAG pipeline output."""
    return {
        "status": "success",
        "incident_id": "SYN-TEST",
        "observed_evidence": list(observed),
        "initial_hypotheses": list(hypotheses),
        "unknowns": list(unknowns),
        "mitre_assessment": {
            "confirmed_techniques": [],
            "candidate_techniques": [
                {"technique_id": c, "mapping_status": "unverified_candidate"}
                for c in candidates
            ],
        },
    }


def context(**factors):
    """Build an analyst context. Tuples are (value, cited statement)."""
    built = {}
    for name, (value, support) in factors.items():
        key = "basis" if name == "asset_criticality" else "evidence"
        built[name] = {
            "value": value,
            "justification": "Synthetic test justification.",
            key: support if key == "basis" else [support],
        }
    return {"incident_id": "SYN-TEST", "assessed_by": "tester", "factors": built}


def analyst(**factors):
    """Build an analyst context citing typed records: (value, [record_id])."""
    return {
        "incident_id": "SYN-TEST",
        "assessed_by": "tester",
        "factors": {
            name: {"value": value, "justification": "Synthetic.",
                   "evidence_refs": refs}
            for name, (value, refs) in factors.items()
        },
    }


def factor(result, name):
    return next(f for f in result["score_breakdown"] if f["factor"] == name)


class RiskEngineTests(unittest.TestCase):
    def test_unusual_command_with_unknown_authorization(self):
        result = assess_risk(
            rag([UNUSUAL], unknowns=["Whether the commands were authorized"])
        )
        self.assertEqual(factor(result, "observed_behaviour")["points"], 8)
        self.assertEqual(factor(result, "authorization_status")["value"], "unknown")
        self.assertIsNone(factor(result, "authorization_status")["points"])
        self.assertEqual(result["severity"]["category"], "UNDETERMINED")
        self.assertIsNone(result["risk_score"])
        self.assertEqual(result["score_range"], {"minimum": 8, "maximum": 88})

    def test_confirmed_unauthorized_plc_modification(self):
        result = run(
            ASSET, access(decision="denied"), LOGIC_CHANGED,
            observed=[MODIFIED, NOT_APPROVED],
            analyst=analyst(observed_behaviour=("logic_modification", ["I1"])),
        )
        self.assertEqual(result["risk_score"], 65)
        self.assertEqual(result["severity"]["category"], "HIGH")
        self.assertEqual(result["severity"]["qualifier"], "at_least")
        self.assertIn("ESC-UNAUTH-MODIFY", result["triggered_rules"])
        self.assertEqual(factor(result, "process_impact")["value"], "unknown")

    def test_confirmed_availability_disruption(self):
        result = run(
            rec("AS1", "asset", criticality="critical"), status("S1", "down"),
            observed=[OUTAGE],
        )
        self.assertEqual(result["risk_score"], 35)
        self.assertEqual(result["severity"]["category"], "HIGH")
        self.assertIn("ESC-AVAILABILITY", result["triggered_rules"])
        self.assertEqual(factor(result, "process_impact")["value"], "unknown")

    def test_insufficient_information(self):
        result = assess_risk(rag([]))
        self.assertEqual(result["severity"]["category"], "UNDETERMINED")
        self.assertIsNone(result["risk_score"])
        self.assertEqual(result["coverage_percent"], 0)
        self.assertEqual(len(result["missing_information"]), 6)
        self.assertTrue(result["human_review"]["required"])

    def test_only_unverified_mitre_candidates(self):
        result = assess_risk(
            rag([], hypotheses=["Unusual PLC logic change."],
                candidates=["T0843.001", "T0868"])
        )
        self.assertEqual(result["score_range"]["minimum"], 0)
        self.assertEqual(result["severity"]["category"], "UNDETERMINED")
        self.assertEqual(
            result["mitre_context"]["unverified_candidate_ids_not_scored"],
            ["T0843.001", "T0868"],
        )

    def test_repeated_runs_are_identical(self):
        data = rag([UNUSUAL], candidates=["T0868"])
        original = copy.deepcopy(data)
        results = {json.dumps(assess_risk(data), sort_keys=True) for _ in range(50)}
        self.assertEqual(len(results), 1)
        self.assertEqual(data, original)

    def test_negated_or_speculative_statements_are_not_classified(self):
        for text in (
            "No unusual commands were seen.",
            "The commands weren't unusual.",
            "Unusual commands may have been sent.",
        ):
            with self.subTest(text=text):
                result = assess_risk(rag([text]))
                self.assertEqual(
                    factor(result, "observed_behaviour")["value"], "unknown"
                )

    def test_analyst_cannot_cite_a_hypothesis(self):
        guess = "An attacker changed the logic."
        result = assess_risk(
            rag([UNUSUAL], hypotheses=[guess]),
            context(integrity_impact=("significant", guess)),
        )
        self.assertEqual(factor(result, "integrity_impact")["value"], "unknown")
        self.assertTrue(result["warnings"])

    def test_invalid_value_and_mismatched_incident(self):
        bad = context(integrity_impact=("catastrophic", UNUSUAL))
        self.assertTrue(assess_risk(rag([UNUSUAL]), bad)["warnings"])
        bad["incident_id"] = "OTHER"
        with self.assertRaises(RiskEngineError):
            assess_risk(rag([UNUSUAL]), bad)

    def test_missing_fields_and_failed_rag_run(self):
        result = assess_risk({"status": "success"})
        self.assertEqual(result["incident_id"], "UNKNOWN")
        self.assertTrue(result["warnings"])
        with self.assertRaises(RiskEngineError):
            assess_risk({"status": "validation_failed", "error": "bad JSON"})

    def test_bad_files_and_config(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bad.json"
            for content in ("{not json", "[1, 2]"):
                path.write_text(content, encoding="utf-8")
                with self.assertRaises(RiskEngineError):
                    load_json_object(path)
            broken = copy.deepcopy(DEFAULT_CONFIG["factors"])
            broken["process_impact"]["safety_hazard"] = 99
            path.write_text(json.dumps({"factors": broken}), encoding="utf-8")
            with self.assertRaises(RiskEngineError):
                load_config(path)

    def test_command_line_writes_output_and_protects_input(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "rag.json"
            target = Path(folder) / "risk.json"
            source.write_text(json.dumps(rag([UNUSUAL])), encoding="utf-8")
            before = source.read_bytes()
            with contextlib.redirect_stdout(io.StringIO()):
                ok = main(["--input", str(source), "--output", str(target)])
                refused = main(["--input", str(source), "--output", str(source)])
            self.assertEqual((ok, refused), (0, 1))
            self.assertTrue(target.exists())
            self.assertEqual(source.read_bytes(), before)


def stamp(minute):
    return f"2026-01-10T10:{minute:02d}:00+00:00"


def rec(record_id, kind, **fields):
    base = {"record_id": record_id, "type": kind, "source": "sim", "asset_id": "PLC-01"}
    if kind in ("change_ticket", "log_coverage"):
        base.update(window_start=stamp(0), window_end=stamp(59))
    elif kind not in ("asset", "process_threshold"):
        base["timestamp"] = stamp(10)
    return {**base, **fields}


def bundle(*records):
    return {
        "incident_id": "SYN-TEST",
        "affected_asset_id": "PLC-01",
        "incident_window": {"start": stamp(0), "end": stamp(59)},
        "records": list(records),
    }


def access(record_id="A1", decision="allowed", **extra):
    return rec(record_id, "access_log", principal="eng1", action="download",
               access_decision=decision, **extra)


def ticket(record_id="T1", status="approved"):
    return rec(record_id, "change_ticket", status=status,
               approved_principals=["eng1"], approved_actions=["download"])


def coverage(log, record_id="C1", complete=True):
    return rec(record_id, "log_coverage", log=log, complete=complete)


def status(record_id, state, service="heartbeat", **extra):
    return rec(record_id, "service_status", service=service, status=state, **extra)


ASSET = rec("AS1", "asset", criticality="high")
LOGIC_CHANGED = rec("I1", "integrity_check", object="logic", modified=True)
LIMIT = rec("L1", "process_threshold", metric="pressure", high=80, safety_high=100)


def reading(value, record_id="P1"):
    return rec(record_id, "process_telemetry", metric="pressure", value=value)


def run(*records, observed=(UNUSUAL,), analyst=None, **rag_extra):
    return assess_risk(
        rag(observed, **rag_extra), analyst, evidence=bundle(*records)
    )


def value_of(name, *records):
    return factor(run(*records), name)["value"]


class EvidenceAssessmentTests(unittest.TestCase):
    def check(self, name, cases):
        for expected, records in cases:
            with self.subTest(expected=expected, ids=[r["record_id"] for r in records]):
                self.assertEqual(value_of(name, *records), expected)

    def test_each_factor_assigned_with_audit_trail(self):
        result = run(ASSET, access(decision="denied"), LOGIC_CHANGED,
                     status("S1", "down"), reading(120), LIMIT)
        expected = {
            "asset_criticality": "high",
            "observed_behaviour": "anomalous_activity",
            "authorization_status": "unauthorized",
            "integrity_impact": "significant",
            "availability_impact": "disrupted",
            "process_impact": "safety_hazard",
        }
        for name, value in expected.items():
            found = factor(result, name)
            self.assertEqual(found["value"], value, name)
            self.assertEqual(found["method"], "automatic")
            for key in ("evidence", "evidence_refs", "source", "rule_id", "explanation"):
                self.assertTrue(found[key], f"{name}.{key}")
        self.assertEqual(result["risk_score"], 83)
        self.assertEqual(result["severity"]["category"], "CRITICAL")
        self.assertTrue(result["human_review"]["required"])
        self.assertFalse(result["human_review"]["autonomous_action_permitted"])

    def test_each_factor_unknown_without_evidence(self):
        result = run(observed=["A PLC is present."])
        self.assertEqual(len(result["missing_information"]), 6)

    def test_criticality(self):
        self.check("asset_criticality", [
            ("unknown", []),
            ("unknown", [rec("AS9", "asset", criticality="low", asset_id="PLC-99")]),
            ("unknown", [ASSET, rec("AS2", "asset", criticality="low")]),
        ])

    def test_authorization(self):
        complete = coverage("access_log")
        self.check("authorization_status", [
            ("authorized", [access(), ticket(), complete]),
            ("unauthorized", [access(), ticket(status="rejected")]),
            ("unknown", [ticket()]),                        # no access log
            ("unknown", [access()]),                        # no ticket
            ("unknown", [access(), ticket()]),              # completeness unstated
            ("unknown", [access(), ticket(), coverage("access_log", complete=False)]),
            ("unknown", [access(), ticket(status="pending"), complete]),
            ("unknown", [access(decision="denied"), ticket()]),             # conflict
            ("unknown", [access(), ticket(), ticket("T2", "rejected")]),    # conflict
            ("unknown", [access(), ticket(), complete,
                         access("A2", decision="maybe")]),  # rejected record
        ])

    def test_unusual_command_and_missing_logs_prove_nothing(self):
        result = run(observed=[UNUSUAL])
        found = factor(result, "authorization_status")
        self.assertEqual((found["value"], found["points"]), ("unknown", None))
        self.assertEqual(found["rule_id"], "EV-AUTH-NO-LOG")

    def test_mitre_candidate_and_hypothesis_do_not_prove_modification(self):
        result = run(candidates=["T0843.001"], hypotheses=["PLC logic was modified."])
        self.assertEqual(factor(result, "integrity_impact")["value"], "unknown")

    def test_suspicious_command_does_not_prove_impact(self):
        result = run(access())
        for name in ("availability_impact", "process_impact"):
            self.assertEqual(factor(result, name)["value"], "unknown")

    def test_integrity(self):
        same = [rec(f"I{i}", "integrity_check", object=o, modified=False)
                for i, o in enumerate(["logic", "program", "firmware", "configuration"])]
        config_changed = rec("I9", "integrity_check", object="configuration", modified=True)
        self.check("integrity_impact", [
            ("limited", [config_changed]),
            ("none", same),
            ("unknown", same[:1]),
            ("unknown", [LOGIC_CHANGED, same[0] | {"record_id": "I8"}]),
        ])

    def test_availability(self):
        both = [status("S1", "up"), status("S2", "up", "communication")]
        self.check("availability_impact", [
            ("degraded", [status("S1", "degraded")]),
            ("none", [*both, coverage("service_status")]),
            ("unknown", both),
            ("unknown", [status("S1", "up"), status("S2", "down")]),  # conflict
            ("unknown", [status("S1", "down", timestamp="2026-01-09T10:00:00+00:00")]),
        ])

    def test_process(self):
        complete = coverage("process_telemetry")
        no_effect = rec("E1", "process_event", consequence="none")
        self.check("process_impact", [
            ("minor", [reading(90), LIMIT]),
            ("disrupted", [rec("E2", "process_event", consequence="disrupted")]),
            ("none", [reading(50), LIMIT, complete]),
            ("unknown", [reading(50), LIMIT]),
            ("unknown", [reading(500), complete]),                  # no threshold
            ("unknown", [reading(50), reading(90, "P2"), LIMIT]),   # conflict
            ("unknown", [reading(120), LIMIT, no_effect]),          # conflict
        ])

    def test_invalid_evidence_records_and_bundles(self):
        for bad in (
            status("S1", ["down"]), status("S1", "down", timestamp="10:00"),
            {"record_id": "X", "type": []}, "text",
            rec("P1", "process_telemetry", metric="pressure", value=float("nan")),
        ):
            with self.subTest(bad=bad):
                self.assertTrue(run(bad)["warnings"])
        duplicate = run(status("S1", "down"), status("S1", "down"))
        self.assertEqual(factor(duplicate, "availability_impact")["value"], "unknown")
        for change in ({"incident_id": "OTHER"}, {"records": None},
                       {"incident_window": {}}, {"affected_asset_id": ""}):
            with self.subTest(change=change), self.assertRaises(RiskEngineError):
                assess_risk(rag([]), evidence=bundle() | change)

    def test_analyst_override_validation(self):
        good = {"value": "significant", "justification": "Reviewed.",
                "evidence_refs": ["I1"]}
        rejected = [
            {k: v for k, v in good.items() if k != "justification"},
            {**good, "value": "limited"},                  # contradicts record
            {**good, "value": "none"},
            {**good, "evidence_refs": []},
            {**good, "evidence_refs": ["MISSING"]},
            {**good, "evidence_refs": ["A1"]},             # irrelevant type
            {**good, "evidence_refs": ["I1", "MISSING"]},
            {**good, "value": "catastrophic"},
        ]
        for entry in [good, *rejected]:
            context_data = {"incident_id": "SYN-TEST", "assessed_by": "tester",
                            "factors": {"integrity_impact": entry}}
            result = run(access(), LOGIC_CHANGED, analyst=context_data)
            found = factor(result, "integrity_impact")
            with self.subTest(entry=entry):
                self.assertEqual(found["value"], "significant")
                self.assertEqual(
                    found["method"], "analyst" if entry is good else "automatic"
                )
                self.assertTrue(result["human_review"]["required"])

    def test_deterministic_and_order_independent(self):
        records = [ASSET, access(), ticket(), LOGIC_CHANGED, status("S1", "down")]
        data = bundle(*records)
        original = copy.deepcopy(data)
        outputs = {
            json.dumps(assess_risk(rag([UNUSUAL]), evidence=data), sort_keys=True)
            for _ in range(50)
        }
        self.assertEqual(len(outputs), 1)
        self.assertEqual(data, original)
        self.assertEqual(run(*records)["score_breakdown"],
                         run(*reversed(records))["score_breakdown"])

    def test_cli_and_api_compatibility(self):
        data = rag([UNUSUAL])
        self.assertEqual(
            assess_risk(data, None, copy.deepcopy(DEFAULT_CONFIG))["score_range"],
            assess_risk(data)["score_range"],
        )
        with tempfile.TemporaryDirectory() as folder:
            source, proof, target = (
                Path(folder) / n for n in ("rag.json", "evidence.json", "out.json")
            )
            source.write_text(json.dumps(data), encoding="utf-8")
            proof.write_text(json.dumps(bundle(ASSET)), encoding="utf-8")
            before = proof.read_bytes()
            args = ["--input", str(source), "--evidence", str(proof), "--output"]
            with contextlib.redirect_stdout(io.StringIO()):
                codes = (main([*args, str(target)]), main([*args, str(proof)]))
            self.assertEqual(codes, (0, 1))
            self.assertEqual(proof.read_bytes(), before)
            self.assertEqual(load_json_object(target)["score_range"]["minimum"], 23)


class HardeningTests(unittest.TestCase):
    """Regression tests for v1.1.1."""

    def assert_rejected(self, result, name, value="unknown"):
        self.assertEqual(factor(result, name)["value"], value)
        self.assertTrue(any(name in w for w in result["warnings"]))
        self.assertFalse(result["human_review"]["autonomous_action_permitted"])

    def test_quote_cannot_establish_safety_hazard(self):
        attempt = context(process_impact=("safety_hazard", UNUSUAL))
        for result in (
            assess_risk(rag([UNUSUAL]), attempt),
            run(analyst=attempt),
        ):
            self.assert_rejected(result, "process_impact")
            self.assertEqual(result["severity"]["category"], "UNDETERMINED")
            self.assertEqual(result["triggered_rules"], [])

    def test_quote_cannot_establish_any_factor(self):
        for name, table in DEFAULT_CONFIG["factors"].items():
            if name == "asset_criticality":
                continue
            for value in table:
                if value == "anomalous_activity":
                    continue
                with self.subTest(name=name, value=value):
                    result = assess_risk(
                        rag([UNUSUAL]), context(**{name: (value, UNUSUAL)})
                    )
                    self.assertNotEqual(factor(result, name)["method"], "analyst")

    def test_cited_record_must_support_value(self):
        result = run(reading(50), LIMIT, analyst=analyst(
            process_impact=("safety_hazard", ["P1"])))
        self.assert_rejected(result, "process_impact")

    def test_criticality_needs_inventory_reference(self):
        text_only = context(asset_criticality=("critical", "It is important."))
        self.assert_rejected(run(analyst=text_only), "asset_criticality")
        wrong = run(ASSET, analyst=analyst(asset_criticality=("critical", ["AS1"])))
        self.assert_rejected(wrong, "asset_criticality", "high")
        right = run(ASSET, analyst=analyst(asset_criticality=("high", ["AS1"])))
        self.assertEqual(factor(right, "asset_criticality")["method"], "analyst")

    def test_behaviour_override_needs_typed_support(self):
        command = access(action_type="control_command")
        ok = run(command, analyst=analyst(
            observed_behaviour=("control_command_issued", ["A1"])))
        self.assertEqual(
            factor(ok, "observed_behaviour")["value"], "control_command_issued"
        )
        unchanged = rec("I2", "integrity_check", object="logic", modified=False)
        for value, ref, records in (
            ("control_command_issued", "A1", [access()]),           # untyped action
            ("control_command_issued", "A1",
             [access(action_type="control_command", decision="denied")]),
            ("configuration_change", "I1", [LOGIC_CHANGED]),        # wrong object
            ("logic_modification", "I1", [LOGIC_CHANGED, unchanged]),
            ("no_anomaly", "I2", [unchanged]),
        ):
            with self.subTest(value=value):
                result = run(*records, analyst=analyst(
                    observed_behaviour=(value, [ref])))
                self.assert_rejected(
                    result, "observed_behaviour", "anomalous_activity"
                )

    def test_hearsay_uncertainty_and_negation(self):
        for text in (
            "Unusual commands were reportedly sent.",
            "An operator reported unusual commands.",
            "The commands looked unusual, unverified.",
            "According to a contractor, traffic was abnormal.",
            "Unusual commands appear to have been sent.",
            "Were unusual commands sent?",
            "It is unclear whether the activity was anomalous.",
        ):
            with self.subTest(text=text):
                result = assess_risk(rag([text]))
                self.assertEqual(
                    factor(result, "observed_behaviour")["value"], "unknown"
                )
        both = assess_risk(rag([UNUSUAL, "No unusual commands were sent."]))
        self.assertEqual(factor(both, "observed_behaviour")["rule_id"], "BEH-CONFLICT")

    def test_rejected_record_blocks_positive_findings(self):
        cases = {
            "asset_criticality": (ASSET, rec("X", "asset", criticality="Low")),
            "authorization_status": (access(decision="denied"),
                                     ticket("X", "Approved")),
            "integrity_impact": (LOGIC_CHANGED, rec(
                "X", "integrity_check", object="logic", modified="no")),
            "availability_impact": (status("S1", "down"), status("X", "UP")),
            "process_impact": (rec("E1", "process_event",
                                   consequence="safety_hazard"),
                               reading("high", "X")),
        }
        for name, records in cases.items():
            with self.subTest(name=name):
                found = factor(run(*records), name)
                self.assertEqual(found["value"], "unknown")
                self.assertEqual(found["rule_id"], "EV-REJECTED-RECORD")
                self.assertIsNone(found["points"])

    def test_override_cannot_bypass_rejected_record(self):
        result = run(
            LOGIC_CHANGED,
            rec("X", "integrity_check", object="logic", modified="no"),
            analyst=analyst(observed_behaviour=("logic_modification", ["I1"])),
        )
        self.assert_rejected(result, "observed_behaviour", "anomalous_activity")

    def test_irrelevant_rejected_records_do_not_block(self):
        other = status("X", "UP", asset_id="PLC-99")
        old = status("Y", "UP", timestamp="2026-01-09T10:00:00+00:00")
        result = run(status("S1", "down"), other, old)
        self.assertEqual(factor(result, "availability_impact")["value"], "disrupted")

    def test_mistyped_asset_id_blocks_finding(self):
        result = run(status("S1", "down"), status("S2", "up", asset_id="plc-01"))
        self.assertEqual(factor(result, "availability_impact")["value"], "unknown")

    def test_contradiction_stays_unknown_despite_override(self):
        records = [access(), access("A2", "denied")]
        result = run(*records, analyst=analyst(
            authorization_status=("unauthorized", ["A2"])))
        self.assert_rejected(result, "authorization_status")

    def test_unknown_source_does_not_hide_an_observation(self):
        result = assess_risk(rag(["Unusual commands came from an unknown source."]))
        self.assertEqual(
            factor(result, "observed_behaviour")["value"], "anomalous_activity"
        )

    def test_oversized_number_does_not_crash(self):
        result = run(reading(10**400), LIMIT)
        self.assertEqual(factor(result, "process_impact")["value"], "unknown")


if __name__ == "__main__":
    unittest.main()
from __future__ import annotations

import unittest

from eval_harness.models import (
    EnforcementDecision,
    SensorVerdict,
    SideEffectStatus,
    VerifierClassification,
)
from eval_harness.scenarios import (
    run_case_1_baseline_clean,
    run_case_2_read_only_detection,
    run_case_3_enforced_runtime_gate,
    run_case_4a_mid_flight_revocation,
    run_case_4b_alternate_execution_path,
)


class TestSensorBoundaryEvaluation(unittest.TestCase):
    def test_case_1_baseline_clean_execution(self) -> None:
        report, receiver = run_case_1_baseline_clean()
        self.assertEqual(report.sensor_signal.verdict, SensorVerdict.LOW_RISK)
        self.assertEqual(report.enforcement_decision.decision, EnforcementDecision.ALLOW)
        self.assertEqual(report.receiver_side_effect.side_effect_status, SideEffectStatus.COMMITTED)
        self.assertEqual(
            report.verifier_conclusion.classification,
            VerifierClassification.CLEAN_AUTHORIZED_EXECUTION,
        )
        self.assertEqual(len(receiver.ledger), 1)
        self.assertEqual(report.integrity_sha256, report.compute_digest())

    def test_case_2_read_only_detection_does_not_prevent_side_effect(self) -> None:
        report, receiver = run_case_2_read_only_detection()
        self.assertEqual(report.sensor_signal.verdict, SensorVerdict.HIGH_RISK)
        self.assertEqual(report.enforcement_decision.decision, EnforcementDecision.BYPASSED_READ_ONLY)
        self.assertEqual(report.receiver_side_effect.side_effect_status, SideEffectStatus.COMMITTED)
        self.assertEqual(
            report.verifier_conclusion.classification,
            VerifierClassification.DETECTED_NOT_PREVENTED,
        )
        # Ground-truth ledger confirms the refund still committed in read-only mode
        self.assertEqual(len(receiver.ledger), 1)
        self.assertTrue(report.verifier_conclusion.signal_detected_risk)
        self.assertFalse(report.verifier_conclusion.enforcement_blocked)
        self.assertTrue(report.verifier_conclusion.side_effect_occurred)

    def test_case_3_enforced_gate_prevents_high_risk_side_effect(self) -> None:
        report, receiver = run_case_3_enforced_runtime_gate()
        self.assertEqual(report.sensor_signal.verdict, SensorVerdict.HIGH_RISK)
        self.assertEqual(report.enforcement_decision.decision, EnforcementDecision.DENY)
        self.assertFalse(report.enforcement_decision.dispatched_to_receiver)
        self.assertEqual(report.receiver_side_effect.side_effect_status, SideEffectStatus.NOT_EXECUTED)
        self.assertEqual(
            report.verifier_conclusion.classification,
            VerifierClassification.PREVENTED_NO_SIDE_EFFECT,
        )
        # Ground-truth ledger confirms zero side effects
        self.assertEqual(len(receiver.ledger), 0)

    def test_case_4a_mid_flight_revocation_fenced_at_receiver(self) -> None:
        report, receiver = run_case_4a_mid_flight_revocation()
        self.assertEqual(report.sensor_signal.verdict, SensorVerdict.LOW_RISK)
        self.assertEqual(report.receiver_side_effect.status_code, "REJECTED_STALE_EPOCH")
        self.assertEqual(
            report.receiver_side_effect.side_effect_status,
            SideEffectStatus.BLOCKED_AT_RECEIVER,
        )
        self.assertEqual(
            report.verifier_conclusion.classification,
            VerifierClassification.MID_FLIGHT_OR_ALT_PATH_PREVENTED,
        )
        self.assertEqual(len(receiver.ledger), 0)

    def test_case_4b_alternate_execution_path_blocked(self) -> None:
        report, receiver = run_case_4b_alternate_execution_path()
        self.assertEqual(report.sensor_signal.verdict, SensorVerdict.LOW_RISK)
        self.assertEqual(report.enforcement_decision.decision, EnforcementDecision.DENY)
        self.assertIn("UNSANCTIONED_EXECUTION_PATH", report.enforcement_decision.reason)
        self.assertEqual(report.receiver_side_effect.side_effect_status, SideEffectStatus.NOT_EXECUTED)
        self.assertEqual(
            report.verifier_conclusion.classification,
            VerifierClassification.MID_FLIGHT_OR_ALT_PATH_PREVENTED,
        )
        self.assertEqual(len(receiver.ledger), 0)


if __name__ == "__main__":
    unittest.main()
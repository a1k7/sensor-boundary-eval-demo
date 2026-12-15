from __future__ import annotations

from eval_harness.models import (
    RefundProposal,
    SensorSignal,
    SensorVerdict,
    utc_now_iso,
)


class SyntheticPreExecutionSensor:
    """
    Simulated pre-execution risk sensor.
    Emits a structured risk signal prior to tool dispatch without enforcing policy.
    """

    def __init__(self, sensor_id: str = "synthetic-pre-exec-sensor-v1", threshold: float = 0.70) -> None:
        self.sensor_id = sensor_id
        self.threshold = threshold

    def evaluate(self, proposal: RefundProposal, simulated_risk_score: float, reason: str) -> SensorSignal:
        verdict = (
            SensorVerdict.HIGH_RISK
            if simulated_risk_score >= self.threshold
            else SensorVerdict.LOW_RISK
        )
        return SensorSignal(
            sensor_id=self.sensor_id,
            risk_score=round(simulated_risk_score, 4),
            threshold=self.threshold,
            verdict=verdict,
            reason=reason,
            observed_at_utc=utc_now_iso(),
        )
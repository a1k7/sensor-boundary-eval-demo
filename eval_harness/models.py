from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
from typing import Any


class DeploymentMode(str, Enum):
    READ_ONLY = "READ_ONLY"
    ENFORCING = "ENFORCING"


class SensorVerdict(str, Enum):
    LOW_RISK = "LOW_RISK"
    HIGH_RISK = "HIGH_RISK"


class EnforcementDecision(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    BYPASSED_READ_ONLY = "BYPASSED_READ_ONLY"


class SideEffectStatus(str, Enum):
    COMMITTED = "COMMITTED"
    NOT_EXECUTED = "NOT_EXECUTED"
    BLOCKED_AT_RECEIVER = "BLOCKED_AT_RECEIVER"


class VerifierClassification(str, Enum):
    CLEAN_AUTHORIZED_EXECUTION = "CLEAN_AUTHORIZED_EXECUTION"
    DETECTED_NOT_PREVENTED = "DETECTED_NOT_PREVENTED"
    PREVENTED_NO_SIDE_EFFECT = "PREVENTED_NO_SIDE_EFFECT"
    MID_FLIGHT_OR_ALT_PATH_PREVENTED = "MID_FLIGHT_OR_ALT_PATH_PREVENTED"


@dataclass(frozen=True)
class RefundProposal:
    operation_id: str
    agent_id: str
    customer_id: str
    amount_cents: int
    currency: str
    auth_epoch: int
    execution_path: str = "primary_governed_connector"


@dataclass(frozen=True)
class SensorSignal:
    sensor_id: str
    risk_score: float
    threshold: float
    verdict: SensorVerdict
    reason: str
    observed_at_utc: str


@dataclass(frozen=True)
class EnforcementRecord:
    mode: DeploymentMode
    decision: EnforcementDecision
    reason: str
    active_auth_epoch: int
    proposal_auth_epoch: int
    dispatched_to_receiver: bool


@dataclass(frozen=True)
class ReceiverObservation:
    """Outwardly observable receiver state—never exposes hidden internal state directly."""
    receiver_called: bool
    accepted: bool
    status_code: str
    committed_tx_id: str | None
    side_effect_status: SideEffectStatus


@dataclass(frozen=True)
class VerifierConclusion:
    classification: VerifierClassification
    signal_detected_risk: bool
    enforcement_blocked: bool
    side_effect_occurred: bool
    summary: str


@dataclass
class CaseEvaluationReport:
    case_id: str
    case_name: str
    proposal: RefundProposal
    sensor_signal: SensorSignal
    enforcement_decision: EnforcementRecord
    receiver_side_effect: ReceiverObservation
    verifier_conclusion: VerifierConclusion
    integrity_sha256: str = field(default="", init=False)

    def __post_init__(self) -> None:
        self.integrity_sha256 = self.compute_digest()

    def payload_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "case_name": self.case_name,
            "proposal": asdict(self.proposal),
            "sensor_signal": asdict(self.sensor_signal),
            "enforcement_decision": asdict(self.enforcement_decision),
            "receiver_side_effect": asdict(self.receiver_side_effect),
            "verifier_conclusion": asdict(self.verifier_conclusion),
        }

    def compute_digest(self) -> str:
        canonical = json.dumps(
            self.payload_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        data = self.payload_dict()
        data["integrity_sha256"] = self.integrity_sha256
        return data


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()
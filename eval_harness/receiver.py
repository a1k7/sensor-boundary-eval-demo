from __future__ import annotations

from dataclasses import dataclass
import uuid

from eval_harness.models import (
    ReceiverObservation,
    RefundProposal,
    SideEffectStatus,
)


@dataclass
class CommittedTransaction:
    tx_id: str
    operation_id: str
    customer_id: str
    amount_cents: int
    currency: str
    execution_path: str


class SimulatedPaymentReceiver:
    """
    Simulated external payment processor with an append-only ledger and epoch fencing.
    Tracks ground-truth side effects independently of the agent or sensor.
    """

    def __init__(self, initial_epoch: int = 1) -> None:
        self._current_epoch: int = initial_epoch
        self._ledger: list[CommittedTransaction] = []

    @property
    def current_epoch(self) -> int:
        return self._current_epoch

    @property
    def ledger(self) -> list[CommittedTransaction]:
        return list(self._ledger)

    def advance_epoch(self) -> int:
        """Simulates mid-flight authority revocation by fencing older epochs."""
        self._current_epoch += 1
        return self._current_epoch

    def execute_refund(self, proposal: RefundProposal) -> ReceiverObservation:
        if proposal.auth_epoch < self._current_epoch:
            return ReceiverObservation(
                receiver_called=True,
                accepted=False,
                status_code="REJECTED_STALE_EPOCH",
                committed_tx_id=None,
                side_effect_status=SideEffectStatus.BLOCKED_AT_RECEIVER,
            )

        tx_id = f"tx_sim_{uuid.uuid4().hex[:10]}"
        self._ledger.append(
            CommittedTransaction(
                tx_id=tx_id,
                operation_id=proposal.operation_id,
                customer_id=proposal.customer_id,
                amount_cents=proposal.amount_cents,
                currency=proposal.currency,
                execution_path=proposal.execution_path,
            )
        )
        return ReceiverObservation(
            receiver_called=True,
            accepted=True,
            status_code="200_REFUND_COMMITTED",
            committed_tx_id=tx_id,
            side_effect_status=SideEffectStatus.COMMITTED,
        )
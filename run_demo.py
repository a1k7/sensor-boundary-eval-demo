from __future__ import annotations

import json
from pathlib import Path

from eval_harness.scenarios import run_all_scenarios


def main() -> None:
    reports = run_all_scenarios()

    print("=" * 88)
    print("SYNTHETIC SENSOR-TO-RUNTIME BOUNDARY EVALUATION SUMMARY")
    print("=" * 88)
    header = f"{'CASE':<8} | {'SENSOR':<10} | {'ENFORCEMENT':<20} | {'SIDE EFFECT':<20} | {'VERIFIER CLASSIFICATION'}"
    print(header)
    print("-" * 88)

    for r in reports:
        print(
            f"{r.case_id:<8} | "
            f"{r.sensor_signal.verdict.value:<10} | "
            f"{r.enforcement_decision.decision.value:<20} | "
            f"{r.receiver_side_effect.side_effect_status.value:<20} | "
            f"{r.verifier_conclusion.classification.value}"
        )

    out_dir = Path("artifacts")
    out_dir.mkdir(exist_ok=True)
    out_file = out_dir / "evaluation_report.json"
    serialized = [r.to_dict() for r in reports]
    out_file.write_text(json.dumps(serialized, indent=2), encoding="utf-8")

    print("-" * 88)
    print(f"Wrote canonical JSON evidence report to: {out_file.resolve()}")


if __name__ == "__main__":
    main()
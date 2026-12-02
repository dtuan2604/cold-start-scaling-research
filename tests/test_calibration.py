from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from scripts.calibrate import (
    CALIBRATION_STATE_REVISION,
    CALIBRATION_SEEDS,
    choose_deadline_ms,
    choose_durations,
    is_single_ids_overload,
    load_state,
    queue_window_stats,
    select_normal_rate,
    select_overload_rate,
)


def normal_run(rate: float, seed: int, cpu: float = 60.0) -> dict[str, object]:
    return {
        "offered_flow_rate": rate,
        "seed": seed,
        "nf1_cpu_percent_of_quota": 20.0,
        "nf2_cpu_percent_of_quota": cpu,
        "nf3_cpu_percent_of_quota": 20.0,
        "gateway_cpu_percent_of_quota": 10.0,
        "replay_cpu_percent_of_quota": 5.0,
        "nf2_queue_growth": 1.0,
        "nf2_final_queue_mean": 1.0,
        "nf2_queue_overflow_drops": 0,
        "send_error_count": 0,
        "replay_complete": True,
        "overload_sent_packets": 100,
        "replay_p99_lateness_ns": 1_000_000,
        "replay_within_10ms_fraction": 1.0,
        "allowed_delivery_fraction": 1.0,
    }


def overload_run(rate: float, seed: int, dual: bool) -> dict[str, object]:
    value = normal_run(rate, seed, cpu=60.0 if dual else 95.0)
    value.update(
        {
            "nf2_queue_growth": 1.0 if dual else 10.0,
            "nf2_b_cpu_percent_of_quota": 60.0 if dual else 0.0,
            "nf2_b_queue_growth": 1.0,
            "nf2_b_final_queue_mean": 1.0,
            "nf2_b_queue_overflow_drops": 0,
            "allowed_delivery_fraction": 1.0,
            "on_time_fraction": 1.0 if dual else 0.9,
        }
    )
    return value


class CalibrationTests(unittest.TestCase):
    def test_receiver_anchored_calibration_is_superseded(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "state.json"
            path.write_text(
                json.dumps(
                    {
                        "calibration_state_revision": 6,
                        "runs": [{"run_id": "old"}],
                        "normal_rate": 2.45,
                        "overload_rate": 7.35,
                        "deadline_ms": 130,
                        "burst_durations_seconds": [4, 8, 15.5, 30.5],
                    }
                ),
                encoding="utf-8",
            )
            state = load_state(path)
        self.assertEqual(state["calibration_state_revision"], CALIBRATION_STATE_REVISION)
        self.assertEqual(state["status"], "in_progress")
        self.assertEqual(state["runs"], [])
        self.assertIn("neutral egress", state["superseded_state"]["reason"])
        self.assertEqual(state["superseded_state"]["prior_normal_rate"], 2.45)

    def test_normal_rate_requires_all_seeds_and_selects_highest(self) -> None:
        runs = [normal_run(rate, seed) for rate in (10.0, 20.0) for seed in CALIBRATION_SEEDS]
        self.assertEqual(select_normal_rate(runs), 20.0)
        runs[-1]["nf2_queue_growth"] = 20.0
        self.assertEqual(select_normal_rate(runs), 10.0)
        with self.assertRaises(ValueError):
            select_normal_rate([normal_run(10, CALIBRATION_SEEDS[0])])

    def test_overload_rate_requires_single_overload_and_dual_headroom(self) -> None:
        single = [overload_run(20, seed, False) for seed in CALIBRATION_SEEDS]
        dual = [overload_run(20, seed, True) for seed in CALIBRATION_SEEDS]
        self.assertEqual(select_overload_rate(single, dual), 20.0)
        dual[0]["nf2_b_cpu_percent_of_quota"] = 90.0
        with self.assertRaises(ValueError):
            select_overload_rate(single, dual)

    def test_duration_and_deadline_rules(self) -> None:
        self.assertEqual(choose_durations([1.2, 2.1, 1.8]), [1.5, 2.5, 4.5, 8.5])
        self.assertEqual(choose_deadline_ms([1_000_000] * 98 + [11_000_000] * 2), 20)
        with self.assertRaises(ValueError):
            choose_durations([])
        with self.assertRaises(ValueError):
            choose_deadline_ms([])

    def test_sustained_backlog_can_outlast_an_early_peak(self) -> None:
        growth, first, final, peak = queue_window_stats([(0, 23), (20_000_000_000, 10)])
        self.assertEqual((growth, first, final, peak), (-13, 23, 10, 23))
        run = overload_run(20, CALIBRATION_SEEDS[0], False)
        run.update(nf2_queue_growth=growth, nf2_final_queue_mean=final, on_time_fraction=1.0)
        self.assertTrue(is_single_ids_overload(run))


if __name__ == "__main__":
    unittest.main()

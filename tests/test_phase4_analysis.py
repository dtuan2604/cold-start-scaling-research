import json
from pathlib import Path
import tempfile
import unittest

import pandas as pd

from analysis.phase4 import (
    SelectedRun,
    bootstrap_cluster,
    correctness_metrics,
    h2_metrics,
    parse_memory_bytes,
)


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


class Phase4AnalysisTests(unittest.TestCase):
    def test_memory_units(self) -> None:
        self.assertEqual(parse_memory_bytes("1KiB / 4MiB"), 1024)
        self.assertEqual(parse_memory_bytes("2kB / 4MB"), 2000)

    def test_cluster_bootstrap_is_deterministic(self) -> None:
        frame = pd.DataFrame({"seed": [1, 1, 2, 2, 3, 3], "value": [1, 2, 3, 4, 5, 6]})
        first = bootstrap_cluster(
            frame, "seed", lambda data: data["value"].mean(),
            label="test", base_seed=17, reps=1000,
        )
        second = bootstrap_cluster(
            frame, "seed", lambda data: data["value"].mean(),
            label="test", base_seed=17, reps=1000,
        )
        self.assertEqual(first, second)
        self.assertEqual(first[0], 3.5)

    def test_correctness_windows(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rows = [
                {"packet_id": 1, "send_phase": "normal", "expected_policy": "ALLOW", "correct": True,
                 "on_time": True, "latency_ns": 1_000_000},
                {"packet_id": 2, "send_phase": "overload", "expected_policy": "ALLOW", "correct": True,
                 "on_time": False, "latency_ns": 2_000_000},
                {"packet_id": 3, "send_phase": "recovery", "expected_policy": "BLOCK", "correct": True,
                 "on_time": True, "latency_ns": None},
            ]
            write_jsonl(root / "correctness.jsonl", rows)
            run = SelectedRun(
                {"condition_id": "c", "block_id": "b", "strategy": "S0", "target_rtt_ms": 2,
                 "trace": {"burst_duration_s": 4, "seed": 1}},
                {"attempt": 1}, root,
            )
            _rows, windows, offered = correctness_metrics(run)
            overload_recovery = next(row for row in windows if row["window"] == "overload_recovery")
            self.assertEqual(offered, {1, 2, 3})
            self.assertEqual(overload_recovery["correct_on_time_fraction"], 0.5)
            self.assertEqual(overload_recovery["allowed_on_time_fraction"], 0.0)

    def test_h2_uses_common_post_readiness_flows(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runs = []
            for strategy, unique_flow, crossings, latency in (
                ("S1", "only-s1", 2, 8_000_000),
                ("S2", "only-s2", 1, 3_000_000),
            ):
                run_dir = root / strategy
                run_dir.mkdir()
                rows = [
                    {"packet_id": 1, "flow_id": "common", "expected_policy": "ALLOW",
                     "flow_birth_offset_ns": 22_000_000_000, "path": "B", "latency_ns": latency,
                     "on_time": True, "observed_crossings": crossings},
                    {"packet_id": 2, "flow_id": unique_flow, "expected_policy": "ALLOW",
                     "flow_birth_offset_ns": 22_000_000_000, "path": "B", "latency_ns": latency,
                     "on_time": True, "observed_crossings": crossings},
                ]
                write_jsonl(run_dir / "correctness.jsonl", rows)
                condition = {
                    "condition_id": strategy, "block_id": "b", "strategy": strategy,
                    "target_rtt_ms": 5,
                    "trace": {"burst_duration_s": 31, "seed": 7,
                              "config": {"normal_duration_s": 10}},
                }
                runs.append(SelectedRun(condition, {"attempt": 1}, run_dir))
            run_frame = pd.DataFrame([
                {"condition_id": "S1", "steering_delay_s": 10, "measured_rtt_floor_ms": 5},
                {"condition_id": "S2", "steering_delay_s": 11, "measured_rtt_floor_ms": 5},
            ])
            flows, blocks = h2_metrics(runs, run_frame)
            self.assertEqual(flows["flow_id"].tolist(), ["common"])
            self.assertEqual(blocks.iloc[0]["unmatched_candidate_flows"], 2)
            self.assertEqual(blocks.iloc[0]["s1_crossings_mean"], 2)
            self.assertEqual(blocks.iloc[0]["s2_crossings_mean"], 1)


if __name__ == "__main__":
    unittest.main()

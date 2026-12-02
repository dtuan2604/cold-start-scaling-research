from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest

from scripts.calibrate import CalibrationRunner, read_jsonl


ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(
    os.environ.get("RUN_PHASE3_INTEGRATION") == "1", "set RUN_PHASE3_INTEGRATION=1"
)
class Phase3DockerIntegrationTests(unittest.TestCase):
    def test_low_volume_trace_replay_matches_reference(self) -> None:
        results = ROOT / "results"
        results.mkdir(exist_ok=True)
        state_root = Path(tempfile.mkdtemp(prefix="phase3-smoke-", dir=results))
        runner = CalibrationRunner(state_root, cpu_quota=0.5, work_profile="scan-1024")
        summary = runner.run_candidate(
            rate=5.0,
            seed=21001,
            strategy="S0",
            label="smoke",
            normal_duration_s=1.0,
            measurement_duration_s=2.0,
            recovery_duration_s=1.0,
            one_way_delay_ms=2.5,
            measure_rtt=True,
        )
        directory = Path(summary["results_dir"])
        trace_dir = state_root / "traces" / summary["run_id"]
        manifest = json.loads((trace_dir / "trace.manifest.json").read_text(encoding="utf-8"))
        replay = read_jsonl(directory / "replay.jsonl")
        receiver = read_jsonl(directory / "receiver.jsonl")
        nf1 = read_jsonl(directory / "nf1_a.jsonl")
        nf2 = read_jsonl(directory / "nf2_a.jsonl")
        nf3 = read_jsonl(directory / "nf3_a.jsonl")

        sent = [record for record in replay if record.get("event") == "packet_sent"]
        received = [record for record in receiver if record.get("event") == "packet_received"]
        blocked = [
            record
            for record in nf1
            if record.get("event") == "processing_completed" and not record.get("forward")
        ]
        alerts = [record for record in nf2 if record.get("event") == "ids_alert"]
        monitored = [
            record
            for record in nf3
            if record.get("event") == "processing_completed" and record.get("forward")
        ]
        allowed_ids = {record["packet_id"] for record in sent if record["category"] != "BLOCKED"}
        blocked_ids = {record["packet_id"] for record in sent if record["category"] == "BLOCKED"}
        ids_completions = {
            record["packet_id"]: record
            for record in nf2 if record["event"] == "processing_completed"
        }
        firewall_completions = {
            record["packet_id"]: record
            for record in nf1 if record["event"] == "processing_completed"
        }
        self.assertEqual(len(sent), manifest["packet_count"])
        self.assertEqual(len(blocked), manifest["expected"]["firewall_blocks"])
        self.assertEqual({record["packet_id"] for record in blocked}, blocked_ids)
        self.assertEqual(len(alerts), manifest["expected"]["ids_alerts"])
        self.assertEqual(len(monitored), manifest["expected"]["monitor_forwards"])
        self.assertEqual(len(received), manifest["expected"]["receiver_deliveries"])
        self.assertEqual({record["packet_id"] for record in received}, allowed_ids)
        self.assertEqual(set(ids_completions), allowed_ids)
        self.assertEqual({record["packet_id"] for record in monitored}, allowed_ids)
        for record in monitored:
            packet_id = record["packet_id"]
            self.assertLessEqual(
                firewall_completions[packet_id]["processing_end_ns"],
                ids_completions[packet_id]["processing_start_ns"],
            )
            self.assertLessEqual(
                ids_completions[packet_id]["processing_end_ns"], record["processing_start_ns"]
            )
        self.assertFalse(any(record["duplicate"] for record in received))
        self.assertEqual(summary["send_error_count"], 0)
        self.assertEqual(summary["allowed_delivery_fraction"], 1.0)
        self.assertEqual(len(summary["rtt_probe_samples_ns"]), 20)
        self.assertGreaterEqual(min(summary["rtt_probe_samples_ns"]), 5_000_000)


if __name__ == "__main__":
    unittest.main()

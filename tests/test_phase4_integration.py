from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from controller.phase4 import Phase4Trial, read_jsonl, sha256_file
from traffic.trace import TraceConfig, generate_trace, write_trace


ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(
    os.environ.get("RUN_PHASE4_INTEGRATION") == "1", "set RUN_PHASE4_INTEGRATION=1"
)
class Phase4DockerIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        subprocess.run(
            [
                "docker", "compose", "-f", "compose.yaml", "--profile", "phase3",
                "--profile", "phase4", "--profile", "replicas", "build",
            ],
            cwd=ROOT,
            check=True,
            timeout=600,
        )

    def test_synthetic_trace_exercises_all_trial_strategies(self) -> None:
        results = ROOT / "results"
        results.mkdir(exist_ok=True)
        base = Path(tempfile.mkdtemp(prefix="phase4-smoke-", dir=results))
        trace_dir = base / "trace"
        trace = trace_dir / "synthetic.jsonl"
        trace_manifest = trace_dir / "synthetic.manifest.json"
        packets, manifest = generate_trace(
            TraceConfig(
                seed=41001,
                normal_rate=5.0,
                overload_rate=10.0,
                burst_duration_s=1.0,
                normal_duration_s=0.5,
                recovery_duration_s=0.5,
            )
        )
        saved = write_trace(trace, trace_manifest, packets, manifest)
        trace_record = {
            "trace": str(trace.resolve()),
            "manifest": str(trace_manifest.resolve()),
            "trace_file": trace.name,
            "manifest_file": trace_manifest.name,
            "trace_sha256": saved["trace_sha256"],
            "manifest_sha256": sha256_file(trace_manifest),
            "seed": 41001,
            "burst_duration_s": 1.0,
            "packet_count": len(packets),
            "last_scheduled_offset_ns": saved["last_scheduled_offset_ns"],
            "config": saved["config"],
            "expected": saved["expected"],
        }
        calibration = {
            "path": "synthetic-phase4-smoke",
            "sha256": "synthetic-phase4-smoke",
            "revision": 7,
            "topology": "neutral-receiver-v1",
            "deadline_ms": 1_000,
            "normal_rate": 5.0,
            "overload_rate": 10.0,
            "work_profile": "off",
        }
        for strategy in ("S0", "S1", "S2"):
            condition = {
                "condition_id": f"phase4-smoke-{strategy.lower()}",
                "block_id": "phase4-smoke-block",
                "strategy": strategy,
                "target_rtt_ms": 2.0,
                "one_way_delay_ms": 1.0,
                "trace": trace_record,
            }
            attempt_dir = base / strategy.lower() / "attempt-01"
            result = Phase4Trial(
                root=ROOT,
                condition=condition,
                calibration=calibration,
                attempt_dir=attempt_dir,
                attempt=1,
                matrix_id="phase4-synthetic-smoke",
                source={"test": "synthetic"},
                images={"test": "locally-built"},
            ).run()
            self.assertEqual(result.status, "complete", result.validation)
            self.assertTrue((attempt_dir / "COMPLETE").exists())
            self.assertTrue((attempt_dir / "artifacts.sha256").exists())
            self.assertEqual(len(read_jsonl(attempt_dir / "correctness.jsonl")), len(packets))


if __name__ == "__main__":
    unittest.main()

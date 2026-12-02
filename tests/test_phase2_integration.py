from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.phase2_validation import validate_phase2_run


ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(
    os.environ.get("RUN_PHASE2_INTEGRATION") == "1", "set RUN_PHASE2_INTEGRATION=1"
)
class Phase2DockerIntegrationTests(unittest.TestCase):
    def test_s0_s1_s2_paths_affinity_and_delay(self) -> None:
        root = ROOT / "results"
        root.mkdir(exist_ok=True)
        base = Path(tempfile.mkdtemp(prefix="phase2-acceptance-", dir=root))
        outputs = {}
        for strategy, delay in (("S0", 0), ("S1", 5), ("S2", 5)):
            directory = base / strategy.lower()
            run_id = f"{base.name}-{strategy.lower()}"
            subprocess.run(
                [
                    os.sys.executable,
                    "-m",
                    "controller.run_one",
                    "--strategy",
                    strategy,
                    "--run-id",
                    run_id,
                    "--results-dir",
                    str(directory),
                    "--one-way-delay-ms",
                    str(delay),
                ],
                cwd=ROOT,
                check=True,
                text=True,
                capture_output=True,
                timeout=180,
            )
            outputs[strategy] = validate_phase2_run(directory, strategy)
        shared_allowed = set(outputs["S1"]["new_paths"]) & set(outputs["S2"]["new_paths"])
        for flow_id in shared_allowed:
            self.assertEqual(
                outputs["S1"]["new_paths"][flow_id],
                outputs["S2"]["new_paths"][flow_id],
                flow_id,
            )
        # Docker Desktop scheduling adds occasional large outliers. The minimum of five
        # serialized low-rate probes estimates the shaped propagation floor. With neutral
        # egress, S1 has one more shaped crossing than S2 (two versus one).
        s1_latency = min(outputs["S1"]["probe_latencies_ns"])
        s2_latency = min(outputs["S2"]["probe_latencies_ns"])
        self.assertGreater(s1_latency - s2_latency, 2_500_000)


if __name__ == "__main__":
    unittest.main()

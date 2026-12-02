from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from controller.resource_sampler import ResourceSampler


class ResourceSamplerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sampler = ResourceSampler(
            {"alpha": "aaaaaaaaaaaa1111", "beta": "bbbbbbbbbbbb2222"},
            Path("unused.jsonl"),
            cpu_quota=0.5,
            service_sides={"alpha": "A", "beta": "B"},
            periodic_cgroup_metrics=False,
        )

    @staticmethod
    def stats_result() -> SimpleNamespace:
        return SimpleNamespace(
            stdout=(
                '{"Container":"aaaaaaaaaaaa","CPUPerc":"25%","MemPerc":"1%"}\n'
                '{"Container":"bbbbbbbbbbbb","CPUPerc":"40%","MemPerc":"2%"}\n'
            )
        )

    @patch("controller.resource_sampler.subprocess.run")
    def test_light_sample_filters_services_and_skips_cgroup_exec(self, run) -> None:
        run.return_value = self.stats_result()
        with patch.object(
            self.sampler, "_cgroup_metrics", side_effect=AssertionError("must not run")
        ):
            records = self.sampler._sample(
                include_cgroup_metrics=False, services=("alpha",)
            )
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["service"], "alpha")
        self.assertEqual(records[0]["side"], "A")
        self.assertFalse(records[0]["cgroup_sample"])
        self.assertIsNone(records[0]["cumulative_cpu_seconds"])
        self.assertIn("aaaaaaaaaaaa1111", run.call_args.args[0])
        self.assertNotIn("bbbbbbbbbbbb2222", run.call_args.args[0])

    @patch("controller.resource_sampler.subprocess.run")
    def test_milestone_sample_keeps_cumulative_counters(self, run) -> None:
        run.return_value = self.stats_result()
        with patch.object(self.sampler, "_cgroup_metrics", return_value=(0.75, 4096)):
            records = self.sampler._sample(
                include_cgroup_metrics=True, services=("beta",)
            )
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["service"], "beta")
        self.assertTrue(records[0]["cgroup_sample"])
        self.assertEqual(records[0]["cumulative_cpu_seconds"], 0.75)
        self.assertEqual(records[0]["memory_peak_bytes"], 4096)


if __name__ == "__main__":
    unittest.main()

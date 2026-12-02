from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
from urllib.request import urlopen

from traffic.smoke_sender import make_packet, send_packets


ROOT = Path(__file__).resolve().parents[1]


def read_jsonl(path: Path) -> list[dict[str, object]]:
    if not path.exists():
        return []
    records: list[dict[str, object]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            # The final buffered line may be observed while its container is writing it.
            continue
    return records


@unittest.skipUnless(
    os.environ.get("RUN_DOCKER_INTEGRATION") == "1", "set RUN_DOCKER_INTEGRATION=1"
)
class DockerChainIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("docker") is None:
            raise unittest.SkipTest("docker command is unavailable")
        results_root = ROOT / "results"
        results_root.mkdir(exist_ok=True)
        cls.results_dir = Path(tempfile.mkdtemp(prefix="phase1-smoke-", dir=results_root))
        cls.results_dir.chmod(0o777)
        cls.env = os.environ.copy()
        cls.env.update(
            {
                "COMPOSE_PROJECT_NAME": f"sfc_phase1_test_{os.getpid()}",
                "RESULTS_DIR": str(cls.results_dir),
                "RUN_ID": "phase1-integration",
            }
        )
        try:
            cls._compose("up", "--build", "-d", "receiver", "nf3_a", "nf2_a", "nf1_a")
            cls._wait_for_health()
        except Exception:
            cls._compose("logs", check=False)
            cls._compose("down", "--volumes", "--remove-orphans", check=False)
            raise

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "env"):
            cls._compose("down", "--volumes", "--remove-orphans", check=False)

    @classmethod
    def _compose(cls, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["docker", "compose", "-f", "compose.phase1.yaml", *args],
            cwd=ROOT,
            env=cls.env,
            check=check,
            text=True,
            capture_output=True,
            timeout=600,
        )

    @classmethod
    def _health(cls, port: int) -> dict[str, object]:
        with urlopen(f"http://127.0.0.1:{port}/healthz", timeout=1) as response:
            return json.load(response)

    @classmethod
    def _wait_for_health(cls, timeout: float = 30.0) -> None:
        deadline = time.monotonic() + timeout
        last_error: Exception | None = None
        while time.monotonic() < deadline:
            try:
                payloads = [cls._health(port) for port in (18081, 18082, 18083)]
                if all(payload["status"] == "ready" for payload in payloads):
                    return
            except Exception as exc:
                last_error = exc
            time.sleep(0.2)
        raise AssertionError(f"services did not become healthy: {last_error}")

    def _wait_for_receiver_ids(self, expected: set[int], timeout: float = 10.0) -> list[dict[str, object]]:
        deadline = time.monotonic() + timeout
        path = self.results_dir / "receiver.jsonl"
        while time.monotonic() < deadline:
            records = read_jsonl(path)
            received = {
                int(record["packet_id"])
                for record in records
                if record.get("event") == "packet_received"
            }
            if expected <= received:
                return records
            time.sleep(0.1)
        self._compose("logs", check=False)
        self.fail(f"receiver did not observe expected IDs {sorted(expected)}")

    def test_phase1_chain_contract(self) -> None:
        births = {name: time.monotonic_ns() + index for index, name in enumerate(("normal", "suspicious", "blocked", "source"))}
        packets = []
        for index in range(2):
            packets.append(
                make_packet(
                    packet_id=index + 1,
                    flow_id="normal",
                    flow_seq=index,
                    category="NORMAL",
                    payload=b"ordinary phase1 packet",
                    flow_birth_ns=births["normal"],
                    run_id="phase1-integration",
                )
            )
        for index in range(6):
            packets.append(
                make_packet(
                    packet_id=index + 3,
                    flow_id="suspicious",
                    flow_seq=index,
                    category="SUSPICIOUS",
                    payload=b"prefix-MALWARE_TEST-suffix",
                    flow_birth_ns=births["suspicious"],
                    run_id="phase1-integration",
                )
            )
        for index in range(2):
            packets.append(
                make_packet(
                    packet_id=index + 9,
                    flow_id="blocked-port",
                    flow_seq=index,
                    category="BLOCKED",
                    payload=b"blocked by destination port",
                    dst_port=23,
                    flow_birth_ns=births["blocked"],
                    run_id="phase1-integration",
                )
            )
        packets.append(
            make_packet(
                packet_id=11,
                flow_id="blocked-source",
                flow_seq=0,
                category="BLOCKED",
                payload=b"blocked by source address",
                src_ip="192.0.2.66",
                flow_birth_ns=births["source"],
                run_id="phase1-integration",
            )
        )
        expected_allowed = set(range(1, 9))
        send_packets(packets)
        receiver_records = self._wait_for_receiver_ids(expected_allowed)
        time.sleep(0.3)

        logs = {
            name: read_jsonl(self.results_dir / f"{name}.jsonl")
            for name in ("nf1_a", "nf2_a", "nf3_a", "receiver")
        }
        completed = {
            name: {
                int(record["packet_id"]): record
                for record in records
                if record.get("event") in {"processing_completed", "packet_received"}
                and record.get("packet_id") is not None
            }
            for name, records in logs.items()
        }
        self.assertEqual(set(completed["nf1_a"]), set(range(1, 12)))
        self.assertEqual(set(completed["nf2_a"]), expected_allowed)
        self.assertEqual(set(completed["nf3_a"]), expected_allowed)
        self.assertEqual(set(completed["receiver"]), expected_allowed)

        alerts = [record for record in logs["nf2_a"] if record.get("event") == "ids_alert"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["packet_id"], 7)
        self.assertEqual(alerts[0]["signature_match_count"], 5)

        monitor_updates = [
            record
            for record in logs["nf3_a"]
            if record.get("event") == "processing_completed"
        ]
        normal_latest = [record for record in monitor_updates if record["flow_id"] == "normal"][-1]
        suspicious_latest = [
            record for record in monitor_updates if record["flow_id"] == "suspicious"
        ][-1]
        self.assertEqual((normal_latest["packet_count"], suspicious_latest["packet_count"]), (2, 6))
        self.assertTrue(all(not record["duplicate"] for record in receiver_records if record.get("event") == "packet_received"))

        expected_packets = {packet.packet_id: packet for packet in packets}
        for packet_id in expected_allowed:
            received = completed["receiver"][packet_id]
            expected = expected_packets[packet_id]
            self.assertEqual(received["flow_id"], expected.flow_id)
            self.assertEqual(received["flow_birth_ns"], expected.flow_birth_ns)
            self.assertEqual(received["payload_sha256"], hashlib.sha256(expected.payload).hexdigest())
            self.assertLessEqual(completed["nf1_a"][packet_id]["mono_ns"], completed["nf2_a"][packet_id]["mono_ns"])
            self.assertLessEqual(completed["nf2_a"][packet_id]["mono_ns"], completed["nf3_a"][packet_id]["mono_ns"])
            self.assertLessEqual(completed["nf3_a"][packet_id]["mono_ns"], received["mono_ns"])

        for port in (18081, 18082, 18083):
            health = self._health(port)
            self.assertEqual(health["queue_overflow_drops"], 0)
            self.assertEqual(health["decode_drops"], 0)
            self.assertEqual(health["log_records_dropped"], 0)

        ids = [self._compose("ps", "-q", name).stdout.strip() for name in ("nf1_a", "nf2_a", "nf3_a")]
        self.assertEqual(len(set(ids)), 3)
        self.assertTrue(all(ids))
        expected_images = {
            "nf1_a": "sfc-firewall:phase1",
            "nf2_a": "sfc-ids:phase1",
            "nf3_a": "sfc-monitor:phase1",
        }
        for service, container_id in zip(("nf1_a", "nf2_a", "nf3_a"), ids, strict=True):
            inspected = subprocess.run(
                ["docker", "inspect", "--format", "{{.Config.Image}}", container_id],
                cwd=ROOT,
                env=self.env,
                check=True,
                text=True,
                capture_output=True,
                timeout=10,
            ).stdout.strip()
            self.assertEqual(inspected, expected_images[service])

        probe = self._compose("--profile", "test", "run", "--rm", "clock_probe")
        self.assertEqual(len([line for line in probe.stdout.splitlines() if '"service"' in line]), 3)

        self._compose("restart", "nf2_a")
        self._wait_for_health()
        fresh = make_packet(
            packet_id=100,
            flow_id="after-nf2-restart",
            flow_seq=0,
            category="NORMAL",
            payload=b"restart verification",
            run_id="phase1-integration",
        )
        send_packets([fresh])
        self._wait_for_receiver_ids({100})


if __name__ == "__main__":
    unittest.main()

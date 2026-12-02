from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.request import urlopen

from traffic.smoke_sender import make_packet, send_packets


ROOT = Path(__file__).resolve().parents[1]


def read_events(path: Path) -> list[dict[str, object]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


@unittest.skipUnless(
    os.environ.get("RUN_HOST_INTEGRATION") == "1", "set RUN_HOST_INTEGRATION=1"
)
class HostUdpChainTests(unittest.TestCase):
    """Exercise the real UDP runtimes without substituting for Docker acceptance."""

    def test_allowed_suspicious_and_blocked_packets(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            log_dir = Path(directory)
            processes: list[subprocess.Popen[str]] = []

            def start(module: str, **environment: str) -> subprocess.Popen[str]:
                env = os.environ.copy()
                env.update(environment)
                process = subprocess.Popen(
                    [sys.executable, "-m", module],
                    cwd=ROOT,
                    env=env,
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                processes.append(process)
                return process

            try:
                start(
                    "traffic.receiver",
                    INSTANCE_ID="receiver",
                    RUN_ID="host-chain",
                    DATA_PORT="29003",
                    LOG_PATH=str(log_dir / "receiver.jsonl"),
                )
                start(
                    "nf.monitor",
                    INSTANCE_ID="nf3_a",
                    RUN_ID="host-chain",
                    DATA_PORT="29002",
                    HEALTH_PORT="28083",
                    NEXT_SERVICE="127.0.0.1:29003",
                    NEXT_SERVICE_NAME="receiver",
                    LOG_PATH=str(log_dir / "nf3.jsonl"),
                )
                start(
                    "nf.ids",
                    INSTANCE_ID="nf2_a",
                    RUN_ID="host-chain",
                    DATA_PORT="29001",
                    HEALTH_PORT="28082",
                    NEXT_SERVICE="127.0.0.1:29002",
                    NEXT_SERVICE_NAME="nf3_a",
                    LOG_PATH=str(log_dir / "nf2.jsonl"),
                    ALERT_THRESHOLD="2",
                )
                start(
                    "nf.firewall",
                    INSTANCE_ID="nf1_a",
                    RUN_ID="host-chain",
                    DATA_PORT="29000",
                    HEALTH_PORT="28081",
                    NEXT_SERVICE="127.0.0.1:29001",
                    NEXT_SERVICE_NAME="nf2_a",
                    LOG_PATH=str(log_dir / "nf1.jsonl"),
                    DENY_DST_PORTS="23",
                )
                deadline = time.monotonic() + 10
                while True:
                    try:
                        for port in (28081, 28082, 28083):
                            with urlopen(f"http://127.0.0.1:{port}/healthz", timeout=0.5) as response:
                                self.assertEqual(json.load(response)["status"], "ready")
                        break
                    except Exception:
                        if time.monotonic() >= deadline:
                            self.fail("host UDP services did not become healthy")
                        time.sleep(0.05)

                birth = time.monotonic_ns()
                packets = [
                    make_packet(
                        packet_id=1,
                        flow_id="normal-host",
                        flow_seq=0,
                        category="NORMAL",
                        payload=b"normal",
                        flow_birth_ns=birth,
                        run_id="host-chain",
                    ),
                    make_packet(
                        packet_id=2,
                        flow_id="suspicious-host",
                        flow_seq=0,
                        category="SUSPICIOUS",
                        payload=b"MALWARE_TEST",
                        flow_birth_ns=birth + 1,
                        run_id="host-chain",
                    ),
                    make_packet(
                        packet_id=3,
                        flow_id="suspicious-host",
                        flow_seq=1,
                        category="SUSPICIOUS",
                        payload=b"MALWARE_TEST",
                        flow_birth_ns=birth + 1,
                        run_id="host-chain",
                    ),
                    make_packet(
                        packet_id=4,
                        flow_id="blocked-host",
                        flow_seq=0,
                        category="BLOCKED",
                        payload=b"blocked",
                        dst_port=23,
                        flow_birth_ns=birth + 2,
                        run_id="host-chain",
                    ),
                ]
                send_packets(packets, port=29000)
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    received = [
                        event
                        for event in read_events(log_dir / "receiver.jsonl")
                        if event["event"] == "packet_received"
                    ]
                    if {event["packet_id"] for event in received} == {1, 2, 3}:
                        break
                    time.sleep(0.05)
                else:
                    self.fail("host receiver did not observe expected packets")
            finally:
                for process in reversed(processes):
                    process.terminate()
                for process in reversed(processes):
                    try:
                        process.communicate(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.communicate()

            nf2_events = read_events(log_dir / "nf2.jsonl")
            receiver_events = read_events(log_dir / "receiver.jsonl")
            self.assertEqual(
                [event["packet_id"] for event in nf2_events if event["event"] == "ids_alert"],
                [3],
            )
            self.assertEqual(
                {event["packet_id"] for event in receiver_events if event["event"] == "packet_received"},
                {1, 2, 3},
            )


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

from base64 import b64encode
import json
from pathlib import Path
import tempfile
import unittest

from common.protocol import MAX_PAYLOAD_BYTES
from controller.phase4 import BASELINE_SERVICES, build_matrix, validate_attempt
from traffic.trace import MANIFEST_SCHEMA_VERSION, TRACE_SCHEMA_VERSION, TracePacket, write_trace


def _calibration() -> dict:
    traces = []
    for duration in (4.0, 8.0, 15.5, 31.0):
        for seed in (31001, 31002, 31003, 31004, 31005):
            traces.append(
                {
                    "trace": f"/trace/d{duration}-s{seed}.jsonl",
                    "manifest": f"/trace/d{duration}-s{seed}.manifest.json",
                    "trace_sha256": f"sha-{duration}-{seed}",
                    "seed": seed,
                    "burst_duration_s": duration,
                    "packet_count": 100,
                    "last_scheduled_offset_ns": 1,
                    "config": {},
                    "expected": {},
                }
            )
    return {"traces": traces}


def _write_jsonl(path: Path, records: list[dict]) -> None:
    path.write_text(
        "".join(json.dumps(record, separators=(",", ":")) + "\n" for record in records),
        encoding="utf-8",
    )


class Phase4MatrixTests(unittest.TestCase):
    def test_matrix_is_deterministic_paired_and_complete(self) -> None:
        first = build_matrix(_calibration(), 12345)
        second = build_matrix(_calibration(), 12345)
        self.assertEqual(first, second)
        self.assertEqual(len(first), 180)
        self.assertEqual(len({item["condition_id"] for item in first}), 180)
        blocks = {item["block_id"] for item in first}
        self.assertEqual(len(blocks), 60)
        for block in blocks:
            members = [item for item in first if item["block_id"] == block]
            self.assertEqual({item["strategy"] for item in members}, {"S0", "S1", "S2"})
            self.assertEqual({item["trace"]["trace"] for item in members}, {members[0]["trace"]["trace"]})
            self.assertEqual({item["target_rtt_ms"] for item in members}, {members[0]["target_rtt_ms"]})


class Phase4ValidationTests(unittest.TestCase):
    def _attempt(self, directory: Path, *, downstream: bool, nf1_instance: str = "nf1_a") -> dict:
        payload = b64encode(b"N" * MAX_PAYLOAD_BYTES).decode()
        packet = TracePacket(
            trace_version=TRACE_SCHEMA_VERSION,
            packet_id=1,
            flow_id="flow-1",
            flow_seq=0,
            scheduled_offset_ns=0,
            flow_birth_offset_ns=0,
            src_ip="192.0.2.2",
            dst_ip="198.51.100.20",
            src_port=10001,
            dst_port=80,
            protocol="UDP",
            category="NORMAL",
            birth_phase="normal",
            send_phase="normal",
            payload_b64=payload,
        )
        trace = directory / "trace.jsonl"
        manifest = directory / "trace.manifest.json"
        saved = write_trace(
            trace,
            manifest,
            [packet],
            {
                "manifest_version": MANIFEST_SCHEMA_VERSION,
                "generator_revision": 2,
                "trace_version": TRACE_SCHEMA_VERSION,
                "packet_count": 1,
            },
        )
        _write_jsonl(
            directory / "replay.jsonl",
            [
                {"event": "packet_sent", "packet_id": 1, "actual_send_ns": 100},
                {
                    "event": "replay_completed",
                    "sent_count": 1,
                    "send_error_count": 0,
                    "p99_lateness_ns": 0,
                    "within_10ms_fraction": 1.0,
                },
            ],
        )
        _write_jsonl(
            directory / "dispatcher_ingress.jsonl",
            [{"event": "packet_forwarded", "packet_id": 1, "flow_id": "flow-1", "path": "A"}],
        )
        _write_jsonl(
            directory / "nf1_a.jsonl",
            [{
                "event": "processing_completed", "packet_id": 1, "flow_id": "flow-1",
                "instance_id": nf1_instance, "processing_start_ns": 110,
                "processing_end_ns": 120, "decision": "ALLOW",
            }],
        )
        _write_jsonl(
            directory / "resources.jsonl",
            [
                {
                    "event": "resource_sample",
                    "service": service,
                    "cgroup_sample": True,
                    "cumulative_cpu_seconds": 0.1 + sample_index,
                    "memory_peak_bytes": 1024,
                }
                for service in BASELINE_SERVICES
                for sample_index in (0, 1)
            ],
        )
        if downstream:
            _write_jsonl(
                directory / "nf2_a.jsonl",
                [{
                    "event": "processing_completed", "packet_id": 1, "flow_id": "flow-1",
                    "instance_id": "nf2_a", "processing_start_ns": 121,
                    "processing_end_ns": 130, "signature_match": False,
                    "alert_emitted": False,
                }],
            )
            _write_jsonl(
                directory / "nf3_a.jsonl",
                [{
                    "event": "processing_completed", "packet_id": 1, "flow_id": "flow-1",
                    "instance_id": "nf3_a", "processing_start_ns": 131,
                    "processing_end_ns": 140, "packet_count": 1,
                }],
            )
            _write_jsonl(
                directory / "receiver.jsonl",
                [{"event": "packet_received", "packet_id": 1, "flow_id": "flow-1", "receive_ns": 150}],
            )
        condition = {
            "strategy": "S0",
            "trace": {"trace": str(trace), "manifest": str(manifest), "trace_sha256": saved["trace_sha256"]},
        }
        return validate_attempt(directory, condition, 140)

    def test_complete_packet_is_valid_and_correct(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            result = self._attempt(Path(temporary), downstream=True)
        self.assertTrue(result["valid"])
        self.assertEqual(result["correct_packets"], 1)
        self.assertEqual(result["on_time_packets"], 1)

    def test_missing_downstream_packet_is_an_outcome_not_invalid_instrumentation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            result = self._attempt(Path(temporary), downstream=False)
        self.assertTrue(result["valid"])
        self.assertEqual(result["correct_packets"], 0)

    def test_wrong_nf_instance_invalidates_attempt(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            result = self._attempt(Path(temporary), downstream=True, nf1_instance="nf1_b")
        self.assertFalse(result["valid"])
        self.assertTrue(any("wrong_nf1_instance" in error for error in result["validation_errors"]))


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from common.protocol import DATAGRAM_SIZE, encode_packet
from traffic.trace import TraceConfig, generate_trace, load_trace, write_trace


class TraceTests(unittest.TestCase):
    def config(self, seed: int = 42) -> TraceConfig:
        return TraceConfig(
            seed=seed,
            normal_rate=50,
            overload_rate=100,
            normal_duration_s=0.2,
            burst_duration_s=0.2,
            recovery_duration_s=0.2,
        )

    def test_generation_is_deterministic_and_codec_valid(self) -> None:
        packets_a, manifest_a = generate_trace(self.config())
        packets_b, manifest_b = generate_trace(self.config())
        self.assertEqual(packets_a, packets_b)
        self.assertEqual(manifest_a, manifest_b)
        self.assertGreater(len(packets_a), 0)
        self.assertEqual([packet.packet_id for packet in packets_a], list(range(1, len(packets_a) + 1)))
        for trace_packet in packets_a:
            packet = trace_packet.packet(run_id="test", anchor_ns=1_000, send_ns=2_000)
            self.assertEqual(len(encode_packet(packet)), DATAGRAM_SIZE)
            self.assertEqual(len(packet.payload), 128)
            self.assertNotEqual(packet.src_ip, "192.0.2.66")
        self.assertEqual(
            manifest_a["expected"]["receiver_deliveries"],
            manifest_a["packet_counts"].get("NORMAL", 0)
            + manifest_a["packet_counts"].get("SUSPICIOUS", 0),
        )

    def test_seed_changes_schedule_and_manifest_hash_is_enforced(self) -> None:
        packets_a, _ = generate_trace(self.config(1))
        packets_b, _ = generate_trace(self.config(2))
        self.assertNotEqual(packets_a, packets_b)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            trace_path = root / "trace.jsonl"
            manifest_path = root / "trace.manifest.json"
            packets, manifest = generate_trace(self.config())
            written = write_trace(trace_path, manifest_path, packets, manifest)
            loaded, loaded_manifest = load_trace(trace_path, manifest_path)
            self.assertEqual(loaded, packets)
            self.assertEqual(loaded_manifest["trace_sha256"], written["trace_sha256"])
            trace_path.write_bytes(trace_path.read_bytes() + b"\n")
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                load_trace(trace_path, manifest_path)

    def test_manifest_and_input_validation(self) -> None:
        with self.assertRaises(ValueError):
            generate_trace(replace(self.config(), normal_rate=0))

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            trace_path = root / "trace.jsonl"
            manifest_path = root / "trace.manifest.json"
            packets, manifest = generate_trace(self.config())
            write_trace(trace_path, manifest_path, packets, manifest)
            value = json.loads(manifest_path.read_text())
            value["manifest_version"] = 99
            manifest_path.write_text(json.dumps(value))
            with self.assertRaisesRegex(ValueError, "manifest version"):
                load_trace(trace_path, manifest_path)


if __name__ == "__main__":
    unittest.main()

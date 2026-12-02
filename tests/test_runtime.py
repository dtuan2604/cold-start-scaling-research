from __future__ import annotations

import tempfile
from pathlib import Path
import unittest

from common.event_log import BufferedEventLogger
from nf.core import MonitorProcessor
from nf.runtime import NFServiceRuntime, RuntimeConfig, parse_endpoint
from tests.helpers import packet


class EventLoggerTests(unittest.TestCase):
    def test_bounded_logger_reports_overflow(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            logger = BufferedEventLogger(
                str(Path(directory) / "events.jsonl"),
                service="test",
                instance_id="test-1",
                run_id="run",
                max_queue=1,
                start_writer=False,
            )
            self.assertTrue(logger.log("first"))
            self.assertFalse(logger.log("second"))
            self.assertEqual(logger.dropped_total, 1)
            logger.close()


class RuntimeTests(unittest.TestCase):
    def test_parse_endpoint(self) -> None:
        self.assertEqual(parse_endpoint("nf2_a:9000"), ("nf2_a", 9000))
        with self.assertRaises(ValueError):
            parse_endpoint("nf2_a")

    def test_processing_queue_overflow_is_counted(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = RuntimeConfig(
                service="monitor",
                instance_id="monitor-test",
                run_id="run",
                data_port=19001,
                health_port=18091,
                next_host="receiver",
                next_port=9000,
                queue_max=1,
                log_queue_max=32,
                log_path=str(Path(directory) / "monitor.jsonl"),
                server_side="A",
                upstream_service="nf2_a",
            )
            runtime = NFServiceRuntime(
                config, MonitorProcessor(next_route="receiver", ttl_ns=1_000)
            )
            self.assertTrue(runtime._enqueue(packet(), 10))
            self.assertFalse(runtime._enqueue(packet(packet_id=2), 11))
            self.assertEqual(runtime.health_payload()["queue_overflow_drops"], 1)
            runtime.logger.close()
            runtime._data_socket.close()
            runtime._forward_socket.close()


if __name__ == "__main__":
    unittest.main()

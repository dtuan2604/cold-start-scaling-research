from __future__ import annotations

import unittest

from nf.core import MonitorProcessor
from tests.helpers import packet


class MonitorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.monitor = MonitorProcessor(next_route="receiver", ttl_ns=100)

    def test_exact_counts_and_independent_flows(self) -> None:
        first = self.monitor.process(packet(payload=b"123"), 10)
        second = self.monitor.process(packet(packet_id=2, flow_seq=1, payload=b"12345"), 20)
        other = self.monitor.process(packet(packet_id=3, flow_id="other", payload=b"x"), 30)
        self.assertEqual(first.details["packet_count"], 1)
        self.assertEqual(second.details["packet_count"], 2)
        self.assertEqual(second.details["byte_count"], 8)
        self.assertEqual(other.details["packet_count"], 1)
        self.assertEqual(second.packet.route_target, "receiver")

    def test_identity_mismatch_and_expiry(self) -> None:
        self.monitor.process(packet(), 10)
        mismatch = self.monitor.process(packet(src_port=54321), 20)
        self.assertFalse(mismatch.forward)
        self.assertEqual(mismatch.reason, "flow_identity_mismatch")
        reset = self.monitor.process(packet(), 110)
        self.assertTrue(reset.details["state_expired"])
        self.assertEqual(reset.details["packet_count"], 1)


if __name__ == "__main__":
    unittest.main()

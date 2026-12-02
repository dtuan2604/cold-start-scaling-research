from __future__ import annotations

import unittest

from nf.core import IdsProcessor
from nf.ids import work_patterns_from_profile
from tests.helpers import packet


class IdsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ids = IdsProcessor(next_route="nf3_a", ttl_ns=100, alert_threshold=5)

    def test_clean_packet_is_counted_without_alert(self) -> None:
        result = self.ids.process(packet(), 10)
        self.assertTrue(result.forward)
        self.assertFalse(result.details["signature_match"])
        self.assertFalse(result.details["alert_emitted"])
        self.assertEqual(result.details["byte_count"], len(packet().payload))

    def test_alerts_exactly_once_at_threshold(self) -> None:
        alerts = []
        for index in range(7):
            result = self.ids.process(
                packet(packet_id=index + 1, flow_seq=index, payload=b"xxMALWARE_TESTyy"),
                10 + index,
            )
            alerts.append(result.details["alert_emitted"])
        self.assertEqual(alerts, [False, False, False, False, True, False, False])
        self.assertEqual(self.ids.states["flow-1"].signature_match_count, 7)

    def test_independent_flows_and_identity_mismatch(self) -> None:
        self.ids.process(packet(), 10)
        self.ids.process(packet(flow_id="flow-2", packet_id=2), 11)
        mismatch = self.ids.process(packet(src_port=54321), 12)
        self.assertEqual(len(self.ids.states), 2)
        self.assertFalse(mismatch.forward)
        self.assertEqual(mismatch.reason, "flow_identity_mismatch")

    def test_expiry_resets_alert_state(self) -> None:
        for index in range(5):
            self.ids.process(
                packet(packet_id=index + 1, flow_seq=index, payload=b"MALWARE_TEST"), 10 + index
            )
        result = self.ids.process(packet(packet_id=10, payload=b"MALWARE_TEST"), 114)
        self.assertTrue(result.details["state_expired"])
        self.assertEqual(result.details["signature_match_count"], 1)
        self.assertFalse(result.details["alert_emitted"])

    def test_cpu_work_profile_is_deterministic_and_preserves_alert_semantics(self) -> None:
        first = work_patterns_from_profile("scan-8")
        self.assertEqual(first, work_patterns_from_profile("scan-8"))
        self.assertEqual(len(first), 8)
        processor = IdsProcessor(
            next_route="nf3_a", ttl_ns=100, alert_threshold=1, work_patterns=first
        )
        result = processor.process(packet(payload=b"MALWARE_TEST"), 10)
        self.assertTrue(result.details["signature_match"])
        self.assertTrue(result.details["alert_emitted"])
        self.assertEqual(result.details["work_rule_count"], 8)

    def test_cpu_work_profile_validation(self) -> None:
        self.assertEqual(work_patterns_from_profile("off"), ())
        for value in ("scan-0", "scan-3", "scan-16385", "heavy"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                work_patterns_from_profile(value)


if __name__ == "__main__":
    unittest.main()

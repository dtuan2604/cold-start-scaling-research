from __future__ import annotations

import unittest

from traffic.replay import ReplayEngine, ReplayEventStore
from traffic.trace import TraceConfig, generate_trace


class FakeClock:
    def __init__(self) -> None:
        self.value = 1_000_000

    def now(self) -> int:
        return self.value

    def sleep(self, seconds: float) -> None:
        self.value += int(seconds * 1_000_000_000)


class ReplayTests(unittest.TestCase):
    def test_open_loop_replay_and_durable_events(self) -> None:
        packets, manifest = generate_trace(
            TraceConfig(
                seed=10,
                normal_rate=100,
                overload_rate=200,
                normal_duration_s=0.05,
                burst_duration_s=0.05,
                recovery_duration_s=0.05,
                packets_per_flow=2,
                packet_interval_ms=10,
            )
        )
        clock = FakeClock()
        sent: list[bytes] = []
        records: list[tuple[str, object, dict[str, object]]] = []
        events = ReplayEventStore(run_id="replay-test", clock=clock.now)
        engine = ReplayEngine(
            packets,
            {**manifest, "trace_sha256": "abc"},
            run_id="replay-test",
            send_datagram=sent.append,
            events=events,
            record=lambda event, packet, fields: records.append((event, packet, fields)),
            clock=clock.now,
            sleep=clock.sleep,
            start_delay_ns=0,
            busy_wait=False,
        )
        summary = engine.run()
        self.assertEqual(summary.packet_count, len(packets))
        self.assertEqual(summary.sent_count, len(packets))
        self.assertEqual(summary.send_error_count, 0)
        self.assertEqual(summary.p99_lateness_ns, 0)
        self.assertEqual(len(sent), len(packets))
        event_names = [event["event"] for event in events.after(0)]
        self.assertEqual(event_names, ["replay_started", "burst_start", "run_complete"])
        burst = events.after(0)[1]
        self.assertFalse(burst["acknowledged"])
        self.assertTrue(events.acknowledge(burst["sequence"])["acknowledged"])
        self.assertEqual(len(events.after(0)), 3)
        self.assertEqual(sum(event == "packet_sent" for event, _, _ in records), len(packets))

    def test_send_errors_do_not_change_pacing_or_stop_replay(self) -> None:
        packets, manifest = generate_trace(
            TraceConfig(
                seed=11,
                normal_rate=100,
                overload_rate=100,
                normal_duration_s=0.05,
                burst_duration_s=0.05,
                recovery_duration_s=0.05,
                packets_per_flow=1,
            )
        )
        clock = FakeClock()

        def fail(_datagram: bytes) -> None:
            raise OSError("test failure")

        summary = ReplayEngine(
            packets,
            {**manifest, "trace_sha256": "def"},
            run_id="replay-test",
            send_datagram=fail,
            events=ReplayEventStore(run_id="replay-test", clock=clock.now),
            record=lambda _event, _packet, _fields: None,
            clock=clock.now,
            sleep=clock.sleep,
            start_delay_ns=0,
            busy_wait=False,
        ).run()
        self.assertEqual(summary.send_error_count, len(packets))
        self.assertEqual(summary.sent_count, 0)


if __name__ == "__main__":
    unittest.main()

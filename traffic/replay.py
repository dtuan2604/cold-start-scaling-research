"""Open-loop paced replay service for immutable Phase 3 schedules."""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import signal
import socket
import threading
import time
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

from common.event_log import BufferedEventLogger
from common.protocol import Packet, encode_packet
from traffic.trace import TracePacket, load_trace


Record = Callable[[str, Packet | None, dict[str, Any]], None]


def parse_endpoint(value: str) -> tuple[str, int]:
    host, separator, port_text = value.rpartition(":")
    if not separator or not host:
        raise ValueError("endpoint must use host:port")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ValueError("endpoint port must be between 1 and 65535")
    return host, port


def percentile(values: list[int], percentile_value: float) -> int:
    if not values:
        return 0
    ordered = sorted(values)
    index = max(0, math.ceil(percentile_value * len(ordered)) - 1)
    return ordered[index]


@dataclass(frozen=True, slots=True)
class ReplaySummary:
    packet_count: int
    sent_count: int
    send_error_count: int
    p99_lateness_ns: int
    within_10ms_fraction: float
    max_lateness_ns: int
    anchor_ns: int
    completed_ns: int


class ReplayEventStore:
    def __init__(self, *, run_id: str, clock: Callable[[], int] = time.monotonic_ns) -> None:
        self.run_id = run_id
        self.clock = clock
        self._lock = threading.Lock()
        self._events: list[dict[str, Any]] = []

    def emit(self, event: str, **fields: Any) -> dict[str, Any]:
        with self._lock:
            item = {
                "sequence": len(self._events) + 1,
                "event": event,
                "run_id": self.run_id,
                "replay_mono_ns": self.clock(),
                "acknowledged": False,
                **fields,
            }
            self._events.append(item)
            return dict(item)

    def after(self, sequence: int) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(event) for event in self._events if event["sequence"] > sequence]

    def acknowledge(self, sequence: int) -> dict[str, Any]:
        with self._lock:
            if sequence < 1 or sequence > len(self._events):
                raise ValueError("unknown event sequence")
            self._events[sequence - 1]["acknowledged"] = True
            return dict(self._events[sequence - 1])


class ReplayEngine:
    def __init__(
        self,
        packets: list[TracePacket],
        manifest: dict[str, Any],
        *,
        run_id: str,
        send_datagram: Callable[[bytes], None],
        events: ReplayEventStore,
        record: Record,
        clock: Callable[[], int] = time.monotonic_ns,
        sleep: Callable[[float], None] = time.sleep,
        start_delay_ns: int = 200_000_000,
        min_spin_ns: int = 500_000,
        max_spin_ns: int = 2_000_000,
        spin_interval_fraction: float = 0.10,
        busy_wait: bool = True,
    ) -> None:
        if start_delay_ns < 0:
            raise ValueError("start_delay_ns must be nonnegative")
        self.packets = packets
        self.manifest = manifest
        self.run_id = run_id
        self.send_datagram = send_datagram
        self.events = events
        self.record = record
        self.clock = clock
        self.sleep = sleep
        self.start_delay_ns = start_delay_ns
        self.min_spin_ns = min_spin_ns
        self.max_spin_ns = max_spin_ns
        self.spin_interval_fraction = spin_interval_fraction
        self.busy_wait = busy_wait

    def _wait_until(self, target_ns: int, spin_threshold_ns: int | None = None) -> int:
        spin_ns = self.max_spin_ns if spin_threshold_ns is None else spin_threshold_ns
        while True:
            now = self.clock()
            remaining = target_ns - now
            if remaining <= 0:
                return now
            if remaining > spin_ns:
                coarse_ns = remaining - spin_ns
                self.sleep(min(coarse_ns / 1_000_000_000, 0.05))
            elif self.busy_wait:
                # A bounded final spin avoids millisecond-scale Docker wake-up
                # overshoot without coupling pacing to downstream behavior.
                continue
            else:
                self.sleep(remaining / 1_000_000_000)

    def run(self) -> ReplaySummary:
        anchor_ns = self.clock() + self.start_delay_ns
        burst_offset_ns = int(self.manifest["phase_boundaries_ns"]["burst_start"])
        burst_target_ns = anchor_ns + burst_offset_ns
        burst_emitted = False
        previous_packet_target_ns: int | None = None
        lateness: list[int] = []
        sent_count = 0
        send_error_count = 0
        self.record(
            "replay_started",
            None,
            {
                "anchor_ns": anchor_ns,
                "packet_count": len(self.packets),
                "trace_sha256": self.manifest["trace_sha256"],
                "trigger_policy": "scheduled_ideal",
            },
        )
        self.events.emit(
            "replay_started",
            anchor_ns=anchor_ns,
            start_delay_ns=self.start_delay_ns,
            trace_sha256=self.manifest["trace_sha256"],
        )
        for trace_packet in self.packets:
            target_ns = anchor_ns + trace_packet.scheduled_offset_ns
            if not burst_emitted and target_ns >= burst_target_ns:
                actual_event_ns = self._wait_until(burst_target_ns)
                event = self.events.emit(
                    "burst_start",
                    scheduled_mono_ns=burst_target_ns,
                    actual_mono_ns=actual_event_ns,
                    detection_delay_ns=0,
                    trigger_policy="scheduled_ideal",
                )
                self.record(
                    "control_event",
                    None,
                    {
                        "event_name": "burst_start",
                        "sequence": event["sequence"],
                        "scheduled_mono_ns": burst_target_ns,
                        "actual_mono_ns": actual_event_ns,
                        "detection_delay_ns": 0,
                        "trigger_policy": "scheduled_ideal",
                    },
                )
                burst_emitted = True
            interval_ns = (
                target_ns - previous_packet_target_ns
                if previous_packet_target_ns is not None
                else self.max_spin_ns / self.spin_interval_fraction
            )
            spin_ns = max(
                self.min_spin_ns,
                min(self.max_spin_ns, int(interval_ns * self.spin_interval_fraction)),
            )
            actual_ns = self._wait_until(target_ns, spin_ns)
            previous_packet_target_ns = target_ns
            schedule_error_ns = actual_ns - target_ns
            positive_lateness_ns = max(0, schedule_error_ns)
            packet = trace_packet.packet(run_id=self.run_id, anchor_ns=anchor_ns, send_ns=actual_ns)
            try:
                datagram = encode_packet(packet)
                self.send_datagram(datagram)
                sent_count += 1
                self.record(
                    "packet_sent",
                    packet,
                    {
                        "scheduled_offset_ns": trace_packet.scheduled_offset_ns,
                        "scheduled_send_ns": target_ns,
                        "actual_send_ns": actual_ns,
                        "schedule_error_ns": schedule_error_ns,
                        "positive_lateness_ns": positive_lateness_ns,
                        "bytes": len(datagram),
                        "birth_phase": trace_packet.birth_phase,
                        "send_phase": trace_packet.send_phase,
                        "category": trace_packet.category,
                        "flow_seq": trace_packet.flow_seq,
                    },
                )
            except OSError as exc:
                send_error_count += 1
                self.record(
                    "packet_send_failed",
                    packet,
                    {
                        "scheduled_send_ns": target_ns,
                        "actual_send_ns": actual_ns,
                        "error_type": type(exc).__name__,
                        "error": str(exc),
                    },
                )
            lateness.append(positive_lateness_ns)
        if not burst_emitted:
            actual_event_ns = self._wait_until(burst_target_ns)
            event = self.events.emit(
                "burst_start",
                scheduled_mono_ns=burst_target_ns,
                actual_mono_ns=actual_event_ns,
                detection_delay_ns=0,
                trigger_policy="scheduled_ideal",
            )
            self.record(
                "control_event",
                None,
                {
                    "event_name": "burst_start",
                    "sequence": event["sequence"],
                    "scheduled_mono_ns": burst_target_ns,
                    "actual_mono_ns": actual_event_ns,
                    "detection_delay_ns": 0,
                    "trigger_policy": "scheduled_ideal",
                },
            )
        completed_ns = self.clock()
        summary = ReplaySummary(
            packet_count=len(self.packets),
            sent_count=sent_count,
            send_error_count=send_error_count,
            p99_lateness_ns=percentile(lateness, 0.99),
            within_10ms_fraction=(
                sum(value <= 10_000_000 for value in lateness) / len(lateness) if lateness else 1.0
            ),
            max_lateness_ns=max(lateness, default=0),
            anchor_ns=anchor_ns,
            completed_ns=completed_ns,
        )
        event = self.events.emit("run_complete", summary=asdict(summary))
        self.record("replay_completed", None, {**asdict(summary), "event_sequence": event["sequence"]})
        return summary


class ReplayService:
    def __init__(self, trace: Path | None = None, manifest: Path | None = None) -> None:
        self.instance_id = os.environ.get("INSTANCE_ID", "phase3_replay")
        self.run_id = os.environ.get("RUN_ID", "phase3-replay")
        self.control_port = int(os.environ.get("CONTROL_PORT", "8082"))
        self.ingress = parse_endpoint(os.environ.get("INGRESS_SERVICE", "ingress_dispatcher:9000"))
        self.packets, self.manifest = load_trace(
            trace or Path(os.environ.get("TRACE_FILE", "/traces/trace.jsonl")),
            manifest or Path(os.environ.get("TRACE_MANIFEST", "/traces/trace.manifest.json")),
        )
        self.logger = BufferedEventLogger(
            os.environ.get("LOG_PATH", "/results/replay.jsonl"),
            service="phase3_replay",
            instance_id=self.instance_id,
            run_id=self.run_id,
            max_queue=int(os.environ.get("LOG_QUEUE_MAX", "65536")),
        )
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.events = ReplayEventStore(run_id=self.run_id)
        self.started = False
        self.completed = False
        self.summary: ReplaySummary | None = None
        self.thread: threading.Thread | None = None
        self.http: ThreadingHTTPServer | None = None
        self._lock = threading.Lock()

    def _record(self, event: str, packet: Packet | None, fields: dict[str, Any]) -> None:
        self.logger.log(event, packet, **fields)

    def _send(self, datagram: bytes) -> None:
        self.socket.sendto(datagram, self.ingress)

    def _run(self) -> None:
        try:
            engine = ReplayEngine(
                self.packets,
                self.manifest,
                run_id=self.run_id,
                send_datagram=self._send,
                events=self.events,
                record=self._record,
            )
            self.summary = engine.run()
        except Exception as exc:
            event = self.events.emit(
                "run_failed", error_type=type(exc).__name__, error=str(exc)
            )
            self.logger.log(
                "replay_failed",
                error_type=type(exc).__name__,
                error=str(exc),
                event_sequence=event["sequence"],
            )
        finally:
            self.completed = True

    def start(self) -> None:
        with self._lock:
            if self.started:
                raise ValueError("replay already started")
            self.started = True
            self.thread = threading.Thread(target=self._run, name="phase3-replay", daemon=True)
            self.thread.start()

    def handler(self) -> type[BaseHTTPRequestHandler]:
        service = self

        class Handler(BaseHTTPRequestHandler):
            def _write(self, status: int, value: Any) -> None:
                body = json.dumps(value, separators=(",", ":"), sort_keys=True).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _read(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length", "0"))
                if length < 2 or length > 65536:
                    raise ValueError("invalid request body length")
                value = json.loads(self.rfile.read(length))
                if not isinstance(value, dict):
                    raise ValueError("request body must be an object")
                return value

            def do_GET(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                if parsed.path == "/healthz":
                    self._write(
                        200,
                        {
                            "status": "ready",
                            "run_id": service.run_id,
                            "started": service.started,
                            "completed": service.completed,
                            "packet_count": len(service.packets),
                            "trace_sha256": service.manifest["trace_sha256"],
                            "mono_ns": time.monotonic_ns(),
                        },
                    )
                    return
                if parsed.path == "/events":
                    try:
                        after = int(parse_qs(parsed.query).get("after", ["0"])[0])
                    except ValueError:
                        self._write(400, {"error": "after must be an integer"})
                        return
                    self._write(200, service.events.after(after))
                    return
                self._write(404, {"error": "not found"})

            def do_POST(self) -> None:  # noqa: N802
                try:
                    request = self._read()
                    if self.path == "/start":
                        service.start()
                        self._write(202, {"started": True, "run_id": service.run_id})
                    elif self.path == "/ack":
                        if set(request) != {"sequence"} or type(request["sequence"]) is not int:
                            raise ValueError("ack requires integer sequence")
                        self._write(200, service.events.acknowledge(request["sequence"]))
                    else:
                        self._write(404, {"error": "not found"})
                except (ValueError, json.JSONDecodeError) as exc:
                    self._write(409 if "already started" in str(exc) else 400, {"error": str(exc)})

            def log_message(self, format: str, *args: Any) -> None:
                return

        return Handler

    def serve(self) -> None:
        self.http = ThreadingHTTPServer(("0.0.0.0", self.control_port), self.handler())

        def stop(*_args: Any) -> None:
            if self.http is not None:
                threading.Thread(target=self.http.shutdown, daemon=True).start()

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        try:
            self.http.serve_forever()
        finally:
            if self.thread is not None:
                self.thread.join(timeout=5)
            self.socket.close()
            self.logger.close()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="validate a trace or run the replay service")
    parser.add_argument("--validate", nargs=2, metavar=("TRACE", "MANIFEST"))
    parser.add_argument("--trace", type=Path)
    parser.add_argument("--manifest", type=Path)
    args = parser.parse_args()
    if bool(args.trace) != bool(args.manifest):
        parser.error("--trace and --manifest must be supplied together")
    if args.validate and args.trace:
        parser.error("--validate cannot be combined with --trace and --manifest")
    return args


def main() -> None:
    args = parse_args()
    if args.validate:
        packets, manifest = load_trace(Path(args.validate[0]), Path(args.validate[1]))
        print(json.dumps({"packet_count": len(packets), "trace_sha256": manifest["trace_sha256"]}))
        return
    ReplayService(args.trace, args.manifest).serve()


if __name__ == "__main__":
    main()

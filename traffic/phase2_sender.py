"""Low-rate deterministic sender used only for Phase 2 functional acceptance."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import signal
import socket
import threading
import time
import zlib
from typing import Any

from common.event_log import BufferedEventLogger
from common.protocol import Packet, SCHEMA_VERSION, encode_packet


def parse_endpoint(value: str) -> tuple[str, int]:
    host, separator, port_text = value.rpartition(":")
    if not separator or not host:
        raise ValueError("endpoint must use host:port")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ValueError("endpoint port must be between 1 and 65535")
    return host, port


class Phase2Sender:
    def __init__(self) -> None:
        self.instance_id = os.environ.get("INSTANCE_ID", "phase2_sender")
        self.run_id = os.environ.get("RUN_ID", "phase2-smoke")
        self.control_port = int(os.environ.get("CONTROL_PORT", "8082"))
        self.ingress = parse_endpoint(os.environ.get("INGRESS_SERVICE", "ingress_dispatcher:9000"))
        self.gateway = parse_endpoint(os.environ.get("GATEWAY_SERVICE", "link_gateway:9000"))
        self.logger = BufferedEventLogger(
            os.environ.get("LOG_PATH", "/results/sender.jsonl"),
            service="phase2_sender",
            instance_id=self.instance_id,
            run_id=self.run_id,
            max_queue=int(os.environ.get("LOG_QUEUE_MAX", "8192")),
        )
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.events: list[dict[str, Any]] = []
        self.events_lock = threading.Lock()
        self.steering_ready = threading.Event()
        self.stop = threading.Event()
        self.started = False
        self.strategy = "S0"
        self.thread: threading.Thread | None = None
        self.next_packet_id = 1
        self.http: ThreadingHTTPServer | None = None

    def _event(self, event: str, **fields: Any) -> dict[str, Any]:
        with self.events_lock:
            item = {
                "sequence": len(self.events) + 1,
                "event": event,
                "run_id": self.run_id,
                "sender_mono_ns": time.monotonic_ns(),
                "acknowledged": False,
                **fields,
            }
            self.events.append(item)
        self.logger.log("control_event", event_name=event, sequence=item["sequence"], **fields)
        return item

    def _packet(
        self,
        *,
        flow_id: str,
        flow_seq: int,
        birth_ns: int,
        category: str = "NORMAL",
        dst_port: int = 80,
        payload: bytes = b"phase2-normal",
        route_target: str = "ingress_dispatcher",
        packet_id: int | None = None,
    ) -> Packet:
        if packet_id is None:
            packet_id = self.next_packet_id
            self.next_packet_id += 1
        now = time.monotonic_ns()
        return Packet(
            v=SCHEMA_VERSION,
            run_id=self.run_id,
            packet_id=packet_id,
            flow_id=flow_id,
            flow_seq=flow_seq,
            flow_birth_ns=birth_ns,
            send_ns=now,
            src_ip="192.0.2.10",
            dst_ip="198.51.100.20",
            src_port=10000 + zlib.crc32(flow_id.encode()) % 1000,
            dst_port=dst_port,
            protocol="UDP",
            category=category,
            route_target=route_target,
            payload=payload,
        )

    def _send(self, packet: Packet, destination: tuple[str, int], phase: str) -> None:
        actual_ns = time.monotonic_ns()
        packet = Packet(
            v=packet.v,
            run_id=packet.run_id,
            packet_id=packet.packet_id,
            flow_id=packet.flow_id,
            flow_seq=packet.flow_seq,
            flow_birth_ns=packet.flow_birth_ns,
            send_ns=actual_ns,
            src_ip=packet.src_ip,
            dst_ip=packet.dst_ip,
            src_port=packet.src_port,
            dst_port=packet.dst_port,
            protocol=packet.protocol,
            category=packet.category,
            route_target=packet.route_target,
            payload=packet.payload,
        )
        self.socket.sendto(encode_packet(packet), destination)
        self.logger.log(
            "packet_sent",
            packet,
            phase=phase,
            actual_send_ns=actual_ns,
            flow_seq=packet.flow_seq,
            flow_birth_ns=packet.flow_birth_ns,
            category=packet.category,
            payload_bytes=len(packet.payload),
            destination=f"{destination[0]}:{destination[1]}",
        )

    def _run(self) -> None:
        old_birth = time.monotonic_ns()
        old_flows = ["old-normal", "old-suspicious"]
        self._send(self._packet(flow_id=old_flows[0], flow_seq=0, birth_ns=old_birth), self.ingress, "pre")
        self._send(
            self._packet(
                flow_id=old_flows[1],
                flow_seq=0,
                birth_ns=old_birth + 1,
                category="SUSPICIOUS",
                payload=b"MALWARE_TEST",
            ),
            self.ingress,
            "pre",
        )
        time.sleep(0.25)
        burst_ns = time.monotonic_ns()
        self._event("burst_start", scheduled_mono_ns=burst_ns, actual_mono_ns=burst_ns)
        delayed_flows = [(f"during-{index}", burst_ns - 1) for index in range(8)]
        for flow_id, birth in delayed_flows:
            self._send(self._packet(flow_id=flow_id, flow_seq=0, birth_ns=birth), self.ingress, "starting")
            time.sleep(0.02)
        while not self.steering_ready.wait(0.05):
            if self.stop.is_set():
                return
        self._event("steering_observed")
        self._send(self._packet(flow_id=old_flows[0], flow_seq=1, birth_ns=old_birth), self.ingress, "post_ready_existing")
        for flow_id, birth in delayed_flows:
            self._send(self._packet(flow_id=flow_id, flow_seq=1, birth_ns=birth), self.ingress, "post_ready_existing")
        for index in range(40):
            flow_id = f"new-{index:02d}"
            birth = time.monotonic_ns()
            category = "BLOCKED" if index % 13 == 0 else ("SUSPICIOUS" if index % 11 == 0 else "NORMAL")
            dst_port = 23 if category == "BLOCKED" else 80
            count = 5 if category == "SUSPICIOUS" else 2
            payload = b"MALWARE_TEST" if category == "SUSPICIOUS" else b"phase2-normal"
            for seq in range(count):
                self._send(
                    self._packet(
                        flow_id=flow_id,
                        flow_seq=seq,
                        birth_ns=birth,
                        category=category,
                        dst_port=dst_port,
                        payload=payload,
                    ),
                    self.ingress,
                    "post_ready_new",
                )
        self._event("run_complete", final_packet_id=self.next_packet_id - 1)

    def start_run(self, strategy: str) -> None:
        if strategy not in {"S0", "S1", "S2"}:
            raise ValueError("strategy must be S0, S1, or S2")
        if self.started:
            raise ValueError("sender run already started")
        self.started = True
        self.strategy = strategy
        self.thread = threading.Thread(target=self._run, name="phase2-schedule", daemon=True)
        self.thread.start()

    def send_probe(self, packet_id: int, route_target: str) -> None:
        birth = time.monotonic_ns()
        self._send(
            self._packet(
                packet_id=packet_id,
                flow_id=f"__probe__-{packet_id}",
                flow_seq=0,
                birth_ns=birth,
                route_target=route_target,
                payload=b"phase2-functional-probe",
            ),
            self.gateway,
            "functional_probe",
        )

    def handler(self) -> type[BaseHTTPRequestHandler]:
        sender = self

        class Handler(BaseHTTPRequestHandler):
            def _read(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length", "0"))
                if length < 2 or length > 65536:
                    raise ValueError("invalid request body length")
                value = json.loads(self.rfile.read(length))
                if not isinstance(value, dict):
                    raise ValueError("body must be an object")
                return value

            def _write(self, status: int, value: dict[str, Any] | list[dict[str, Any]]) -> None:
                body = json.dumps(value, separators=(",", ":"), sort_keys=True).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/healthz":
                    self._write(200, {"status": "ready", "run_id": sender.run_id, "mono_ns": time.monotonic_ns(), "started": sender.started})
                    return
                if self.path.startswith("/events"):
                    try:
                        after = int(self.path.partition("after=")[2] or "0")
                    except ValueError:
                        self._write(400, {"error": "invalid after"})
                        return
                    with sender.events_lock:
                        events = [dict(item) for item in sender.events if item["sequence"] > after]
                    self._write(200, events)
                    return
                self._write(404, {"error": "not_found"})

            def do_POST(self) -> None:  # noqa: N802
                try:
                    body = self._read()
                    if self.path == "/start":
                        sender.start_run(body["strategy"])
                    elif self.path == "/ack":
                        sequence = int(body["sequence"])
                        with sender.events_lock:
                            event = next(item for item in sender.events if item["sequence"] == sequence)
                            event["acknowledged"] = True
                    elif self.path == "/probe":
                        sender.send_probe(int(body["packet_id"]), str(body["route_target"]))
                    elif self.path == "/steering-ready":
                        sender.steering_ready.set()
                    else:
                        self._write(404, {"error": "not_found"})
                        return
                    self._write(200, {"ok": True})
                except (KeyError, ValueError, StopIteration, json.JSONDecodeError) as exc:
                    self._write(400, {"error": str(exc)})

            def log_message(self, format: str, *args: Any) -> None:
                return

        return Handler

    def request_stop(self, *_args: Any) -> None:
        self.stop.set()
        if self.http is not None:
            threading.Thread(target=self.http.shutdown, daemon=True).start()

    def serve(self) -> None:
        signal.signal(signal.SIGTERM, self.request_stop)
        signal.signal(signal.SIGINT, self.request_stop)
        self.http = ThreadingHTTPServer(("0.0.0.0", self.control_port), self.handler())
        self.logger.log("service_started", control_port=self.control_port)
        try:
            self.http.serve_forever()
        finally:
            self.http.server_close()
            if self.thread is not None:
                self.thread.join(timeout=2)
            self.socket.close()
            self.logger.log("service_stopped")
            self.logger.close()


def main() -> None:
    Phase2Sender().serve()


if __name__ == "__main__":
    main()

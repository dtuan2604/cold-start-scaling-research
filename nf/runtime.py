"""Bounded UDP runtime and health endpoint for one stateful NF process."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import queue
import signal
import socket
import threading
import time
from typing import Any

from common.event_log import BufferedEventLogger
from common.protocol import DATAGRAM_SIZE, Packet, ProtocolError, decode_packet, encode_packet
from nf.core import Processor


@dataclass(frozen=True, slots=True)
class RuntimeConfig:
    service: str
    instance_id: str
    run_id: str
    data_port: int
    health_port: int
    next_host: str
    next_port: int
    queue_max: int
    log_queue_max: int
    log_path: str
    server_side: str
    upstream_service: str


def parse_endpoint(value: str) -> tuple[str, int]:
    host, separator, port_text = value.rpartition(":")
    if not separator or not host:
        raise ValueError("NEXT_SERVICE must use host:port")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ValueError("NEXT_SERVICE port must be between 1 and 65535")
    return host, port


def config_from_env(service: str) -> RuntimeConfig:
    next_host, next_port = parse_endpoint(os.environ["NEXT_SERVICE"])
    return RuntimeConfig(
        service=service,
        instance_id=os.environ.get("INSTANCE_ID", service),
        run_id=os.environ.get("RUN_ID", "phase1"),
        data_port=int(os.environ.get("DATA_PORT", "9000")),
        health_port=int(os.environ.get("HEALTH_PORT", "8081")),
        next_host=next_host,
        next_port=next_port,
        queue_max=int(os.environ.get("QUEUE_MAX", "1024")),
        log_queue_max=int(os.environ.get("LOG_QUEUE_MAX", "8192")),
        log_path=os.environ.get("LOG_PATH", f"/results/{service}.jsonl"),
        server_side=os.environ.get("SERVER_SIDE", "A"),
        upstream_service=os.environ.get("UPSTREAM_SERVICE", "unknown"),
    )


class _HealthHandler(BaseHTTPRequestHandler):
    runtime: "NFServiceRuntime"

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler API
        if self.path != "/healthz":
            self.send_error(404)
            return
        payload = self.runtime.health_payload()
        body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        self.send_response(200 if payload["status"] == "ready" else 503)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        return


class NFServiceRuntime:
    def __init__(self, config: RuntimeConfig, processor: Processor) -> None:
        if config.queue_max < 1 or config.log_queue_max < 1:
            raise ValueError("queue sizes must be positive")
        if not 1 <= config.data_port <= 65535 or not 1 <= config.health_port <= 65535:
            raise ValueError("data and health ports must be between 1 and 65535")
        self.config = config
        self.processor = processor
        self.logger = BufferedEventLogger(
            config.log_path,
            service=config.service,
            instance_id=config.instance_id,
            run_id=config.run_id,
            max_queue=config.log_queue_max,
        )
        self._processing_queue: queue.Queue[tuple[Packet, int]] = queue.Queue(
            maxsize=config.queue_max
        )
        self._pending: Counter[str] = Counter()
        self._pending_lock = threading.Lock()
        self._stop_intake = threading.Event()
        self._stop_worker = threading.Event()
        self._counters: Counter[str] = Counter()
        self._worker = threading.Thread(target=self._worker_loop, name="nf-worker", daemon=True)
        self._data_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._data_socket.settimeout(0.1)
        self._forward_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._health_server: ThreadingHTTPServer | None = None
        self._health_thread: threading.Thread | None = None
        self._bound = False

    def _pending_flows(self) -> frozenset[str]:
        with self._pending_lock:
            return frozenset(flow_id for flow_id, count in self._pending.items() if count > 0)

    def health_payload(self) -> dict[str, Any]:
        ready = (
            self._bound
            and self._worker.is_alive()
            and self.logger.is_alive
            and not self._stop_intake.is_set()
        )
        return {
            "status": "ready" if ready else "not_ready",
            "service": self.config.service,
            "instance_id": self.config.instance_id,
            "run_id": self.config.run_id,
            "server_side": self.config.server_side,
            "upstream_service": self.config.upstream_service,
            "udp_ready": self._bound,
            "worker_alive": self._worker.is_alive(),
            "logger_alive": self.logger.is_alive,
            "processing_queue_depth": self._processing_queue.qsize(),
            "log_queue_depth": self.logger.queue_depth,
            "queue_overflow_drops": self._counters["queue_overflow_drops"],
            "decode_drops": self._counters["decode_drops"],
            "processing_drops": self._counters["processing_drops"],
            "packets_arrived": self._counters["packets_arrived"],
            "packets_processed": self._counters["packets_processed"],
            "packets_forwarded": self._counters["forwarded"],
            "log_records_dropped": self.logger.dropped_total,
            "mono_ns": time.monotonic_ns(),
        }

    def _start_health(self) -> None:
        handler = type(
            f"{self.config.service.title()}HealthHandler",
            (_HealthHandler,),
            {"runtime": self},
        )
        self._health_server = ThreadingHTTPServer(("0.0.0.0", self.config.health_port), handler)
        self._health_thread = threading.Thread(
            target=self._health_server.serve_forever, name="health-server", daemon=True
        )
        self._health_thread.start()

    def _worker_loop(self) -> None:
        while not self._stop_worker.is_set() or not self._processing_queue.empty():
            try:
                packet, arrival_ns = self._processing_queue.get(timeout=0.1)
            except queue.Empty:
                expired = self.processor.expire(time.monotonic_ns(), self._pending_flows())
                if expired:
                    self.logger.log("flow_states_expired", expired_count=expired)
                continue
            start_ns = time.monotonic_ns()
            self.logger.log(
                "processing_started",
                packet,
                queue_depth=self._processing_queue.qsize(),
                arrival_ns=arrival_ns,
                processing_start_ns=start_ns,
            )
            try:
                outcome = self.processor.process(packet, arrival_ns)
                self._counters["packets_processed"] += 1
                end_ns = time.monotonic_ns()
                self.logger.log(
                    "processing_completed",
                    packet,
                    queue_depth=self._processing_queue.qsize(),
                    arrival_ns=arrival_ns,
                    processing_start_ns=start_ns,
                    processing_end_ns=end_ns,
                    forward=outcome.forward,
                    reason=outcome.reason,
                    **outcome.details,
                )
                if outcome.details.get("alert_emitted"):
                    self.logger.log(
                        "ids_alert",
                        packet,
                        signature_match_count=outcome.details["signature_match_count"],
                        threshold=getattr(self.processor, "alert_threshold", None),
                    )
                if outcome.forward and outcome.packet is not None:
                    datagram = encode_packet(outcome.packet)
                    self._forward_socket.sendto(
                        datagram, (self.config.next_host, self.config.next_port)
                    )
                    self._counters["forwarded"] += 1
                    self.logger.log(
                        "packet_forwarded",
                        outcome.packet,
                        destination=f"{self.config.next_host}:{self.config.next_port}",
                        bytes=len(datagram),
                    )
                else:
                    self._counters["processing_drops"] += 1
                    self.logger.log("packet_dropped", packet, reason=outcome.reason)
            except Exception as exc:  # keep one bad packet from killing the worker
                self._counters["processing_drops"] += 1
                self.logger.log(
                    "packet_dropped",
                    packet,
                    reason="processing_error",
                    error_type=type(exc).__name__,
                    error=str(exc),
                )
            finally:
                with self._pending_lock:
                    self._pending[packet.flow_id] -= 1
                    if self._pending[packet.flow_id] <= 0:
                        del self._pending[packet.flow_id]
                self._processing_queue.task_done()

    def request_stop(self, *_args: Any) -> None:
        self._stop_intake.set()

    def _enqueue(self, packet: Packet, arrival_ns: int) -> bool:
        try:
            with self._pending_lock:
                self._processing_queue.put_nowait((packet, arrival_ns))
                self._pending[packet.flow_id] += 1
            return True
        except queue.Full:
            self._counters["queue_overflow_drops"] += 1
            self.logger.log(
                "packet_dropped",
                packet,
                reason="queue_overflow",
                queue_depth=self._processing_queue.qsize(),
            )
            return False

    def serve(self) -> None:
        self._data_socket.bind(("0.0.0.0", self.config.data_port))
        self._bound = True
        self._worker.start()
        self._start_health()
        self.logger.log(
            "service_started",
            data_port=self.config.data_port,
            health_port=self.config.health_port,
            next_service=f"{self.config.next_host}:{self.config.next_port}",
            upstream_service=self.config.upstream_service,
        )
        signal.signal(signal.SIGTERM, self.request_stop)
        signal.signal(signal.SIGINT, self.request_stop)
        try:
            while not self._stop_intake.is_set():
                try:
                    datagram, source = self._data_socket.recvfrom(DATAGRAM_SIZE + 1)
                except socket.timeout:
                    continue
                arrival_ns = time.monotonic_ns()
                try:
                    packet = decode_packet(datagram)
                except ProtocolError as exc:
                    self._counters["decode_drops"] += 1
                    self.logger.log(
                        "packet_decode_failed",
                        error_type=type(exc).__name__,
                        error=str(exc),
                        readable_packet_id=exc.packet_id,
                        source=f"{source[0]}:{source[1]}",
                        datagram_bytes=len(datagram),
                    )
                    continue
                if packet.route_target != self.config.instance_id:
                    self._counters["processing_drops"] += 1
                    self.logger.log(
                        "packet_dropped",
                        packet,
                        reason="wrong_route_target",
                        expected_route_target=self.config.instance_id,
                    )
                    continue
                self._counters["packets_arrived"] += 1
                self.logger.log(
                    "packet_arrived",
                    packet,
                    arrival_ns=arrival_ns,
                    source=f"{source[0]}:{source[1]}",
                    queue_depth=self._processing_queue.qsize(),
                )
                self._enqueue(packet, arrival_ns)
        finally:
            self._bound = False
            self._data_socket.close()
            deadline = time.monotonic() + 5.0
            while self._processing_queue.unfinished_tasks and time.monotonic() < deadline:
                time.sleep(0.01)
            self._stop_worker.set()
            self._worker.join(timeout=1.0)
            if self._health_server is not None:
                self._health_server.shutdown()
                self._health_server.server_close()
            if self._health_thread is not None:
                self._health_thread.join(timeout=1.0)
            self._forward_socket.close()
            self.logger.log(
                "service_stopped",
                forwarded=self._counters["forwarded"],
                decode_drops=self._counters["decode_drops"],
                queue_overflow_drops=self._counters["queue_overflow_drops"],
                processing_drops=self._counters["processing_drops"],
            )
            self.logger.close()

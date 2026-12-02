"""Stateful flow dispatcher used for ingress and IDS steering."""

from __future__ import annotations

from collections import Counter, OrderedDict
from dataclasses import dataclass
import hashlib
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
from nf.runtime import parse_endpoint


VALID_MODES = frozenset({"S0", "S1", "S2"})


class PolicyError(ValueError):
    pass


@dataclass(slots=True)
class FlowMapping:
    identity: tuple[str, str, int, int, str]
    path: str
    destination: str
    assigned_at_ns: int
    flow_birth_ns: int
    last_seen_ns: int
    policy_version: int


@dataclass(slots=True)
class DispatchDecision:
    forward: bool
    packet: Packet | None
    path: str | None
    destination: str | None
    state_created: bool
    reason: str
    policy_version: int


class DispatcherCore:
    def __init__(
        self,
        *,
        role: str,
        a_destination: str,
        b_destination: str,
        ttl_ns: int,
        clock=time.monotonic_ns,
    ) -> None:
        if role not in {"ingress", "ids"}:
            raise ValueError("role must be ingress or ids")
        if ttl_ns <= 0:
            raise ValueError("ttl_ns must be positive")
        self.role = role
        self.a_destination = a_destination
        self.b_destination = b_destination
        self.ttl_ns = ttl_ns
        self.clock = clock
        self.mode = "S0"
        self.enabled = False
        self.offload_fraction = 0.5
        self.assignment_seed = 0
        self.enabled_at_mono_ns: int | None = None
        self.policy_version = 0
        self.mappings: dict[str, FlowMapping] = {}
        self._requests: OrderedDict[str, tuple[str, dict[str, Any]]] = OrderedDict()
        self._lock = threading.RLock()

    @staticmethod
    def hash_to_b(flow_id: str, seed: int, fraction: float) -> bool:
        digest = hashlib.sha256(f"{seed}:{flow_id}".encode("utf-8")).digest()
        value = int.from_bytes(digest[:8], "big")
        threshold = int(fraction * (1 << 64))
        return value < threshold

    def _offload_mode(self) -> str:
        return "S2" if self.role == "ingress" else "S1"

    def policy_response(self, request_id: str) -> dict[str, Any]:
        return {
            "request_id": request_id,
            "role": self.role,
            "mode": self.mode,
            "enabled": self.enabled,
            "offload_fraction": self.offload_fraction,
            "assignment_seed": self.assignment_seed,
            "enabled_at_mono_ns": self.enabled_at_mono_ns,
            "policy_version": self.policy_version,
            "mapping_count": len(self.mappings),
        }

    def apply_policy(self, request: dict[str, Any]) -> dict[str, Any]:
        required = {"request_id", "mode", "enabled", "offload_fraction", "assignment_seed"}
        if set(request) != required:
            raise PolicyError(f"policy fields must be exactly {sorted(required)}")
        request_id = request["request_id"]
        mode = request["mode"]
        enabled = request["enabled"]
        fraction = request["offload_fraction"]
        seed = request["assignment_seed"]
        if not isinstance(request_id, str) or not request_id or len(request_id) > 128:
            raise PolicyError("request_id must be a non-empty string up to 128 characters")
        if mode not in VALID_MODES:
            raise PolicyError("mode must be S0, S1, or S2")
        if type(enabled) is not bool:
            raise PolicyError("enabled must be boolean")
        if type(fraction) not in {int, float} or isinstance(fraction, bool):
            raise PolicyError("offload_fraction must be numeric")
        fraction = float(fraction)
        if not 0.0 <= fraction < 1.0:
            raise PolicyError("offload_fraction must be >= 0 and < 1")
        if type(seed) is not int:
            raise PolicyError("assignment_seed must be an integer")
        canonical = json.dumps(request, separators=(",", ":"), sort_keys=True)
        with self._lock:
            cached = self._requests.get(request_id)
            if cached is not None:
                if cached[0] != canonical:
                    raise PolicyError("request_id was already used with a different policy")
                return dict(cached[1])
            if mode != self.mode and self.mappings:
                raise PolicyError("mode cannot change while flow mappings exist")
            changed = (
                mode != self.mode
                or enabled != self.enabled
                or fraction != self.offload_fraction
                or seed != self.assignment_seed
            )
            if changed:
                self.policy_version += 1
                self.mode = mode
                self.enabled = enabled
                self.offload_fraction = fraction
                self.assignment_seed = seed
                self.enabled_at_mono_ns = self.clock() if enabled else None
            response = self.policy_response(request_id)
            self._requests[request_id] = (canonical, dict(response))
            while len(self._requests) > 32:
                self._requests.popitem(last=False)
            return response

    def process(self, packet: Packet, arrival_ns: int) -> DispatchDecision:
        with self._lock:
            mapping = self.mappings.get(packet.flow_id)
            if mapping is not None and arrival_ns - mapping.last_seen_ns >= self.ttl_ns:
                del self.mappings[packet.flow_id]
                mapping = None
            if mapping is not None and mapping.identity != packet.flow_identity:
                return DispatchDecision(
                    False, None, None, None, False, "flow_identity_mismatch", self.policy_version
                )
            created = mapping is None
            if created:
                eligible = (
                    self.enabled
                    and self.mode == self._offload_mode()
                    and self.enabled_at_mono_ns is not None
                    and packet.flow_birth_ns > self.enabled_at_mono_ns
                )
                path = (
                    "B"
                    if eligible
                    and self.hash_to_b(packet.flow_id, self.assignment_seed, self.offload_fraction)
                    else "A"
                )
                destination = self.b_destination if path == "B" else self.a_destination
                mapping = FlowMapping(
                    identity=packet.flow_identity,
                    path=path,
                    destination=destination,
                    assigned_at_ns=arrival_ns,
                    flow_birth_ns=packet.flow_birth_ns,
                    last_seen_ns=arrival_ns,
                    policy_version=self.policy_version,
                )
                self.mappings[packet.flow_id] = mapping
            else:
                mapping.last_seen_ns = arrival_ns
            return DispatchDecision(
                True,
                packet.with_route(mapping.destination),
                mapping.path,
                mapping.destination,
                created,
                "assigned" if created else "sticky",
                mapping.policy_version,
            )

    def expire(self, now_ns: int, pending: frozenset[str] = frozenset()) -> int:
        with self._lock:
            expired = [
                flow_id
                for flow_id, mapping in self.mappings.items()
                if flow_id not in pending and now_ns - mapping.last_seen_ns >= self.ttl_ns
            ]
            for flow_id in expired:
                del self.mappings[flow_id]
            return len(expired)


@dataclass(frozen=True, slots=True)
class DispatcherConfig:
    instance_id: str
    run_id: str
    role: str
    data_port: int
    health_port: int
    a_host: str
    a_port: int
    a_destination: str
    gateway_host: str
    gateway_port: int
    b_destination: str
    queue_max: int
    log_queue_max: int
    log_path: str
    ttl_ns: int


def config_from_env() -> DispatcherConfig:
    a_host, a_port = parse_endpoint(os.environ["A_SERVICE"])
    gateway_host, gateway_port = parse_endpoint(os.environ["GATEWAY_SERVICE"])
    ttl_ns = int(float(os.environ.get("FLOW_IDLE_TTL_SEC", "15")) * 1_000_000_000)
    return DispatcherConfig(
        instance_id=os.environ["INSTANCE_ID"],
        run_id=os.environ.get("RUN_ID", "phase2"),
        role=os.environ["DISPATCHER_ROLE"],
        data_port=int(os.environ.get("DATA_PORT", "9000")),
        health_port=int(os.environ.get("HEALTH_PORT", "8081")),
        a_host=a_host,
        a_port=a_port,
        a_destination=os.environ["A_DESTINATION"],
        gateway_host=gateway_host,
        gateway_port=gateway_port,
        b_destination=os.environ["B_DESTINATION"],
        queue_max=int(os.environ.get("QUEUE_MAX", "1024")),
        log_queue_max=int(os.environ.get("LOG_QUEUE_MAX", "8192")),
        log_path=os.environ["LOG_PATH"],
        ttl_ns=ttl_ns,
    )


class DispatcherService:
    def __init__(self, config: DispatcherConfig) -> None:
        self.config = config
        self.core = DispatcherCore(
            role=config.role,
            a_destination=config.a_destination,
            b_destination=config.b_destination,
            ttl_ns=config.ttl_ns,
        )
        self.logger = BufferedEventLogger(
            config.log_path,
            service="dispatcher",
            instance_id=config.instance_id,
            run_id=config.run_id,
            max_queue=config.log_queue_max,
        )
        self.queue: queue.Queue[tuple[Packet, int]] = queue.Queue(config.queue_max)
        self.stop = threading.Event()
        self.worker_stop = threading.Event()
        self.counters: Counter[str] = Counter()
        self.pending: Counter[str] = Counter()
        self.pending_lock = threading.Lock()
        self.data_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.data_socket.settimeout(0.1)
        self.forward_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.worker = threading.Thread(target=self._worker, daemon=True)
        self.http: ThreadingHTTPServer | None = None
        self.http_thread: threading.Thread | None = None
        self.bound = False

    def health(self) -> dict[str, Any]:
        return {
            "status": "ready" if self.bound and self.worker.is_alive() and self.logger.is_alive else "not_ready",
            "instance_id": self.config.instance_id,
            "role": self.config.role,
            "run_id": self.config.run_id,
            "mono_ns": time.monotonic_ns(),
            "queue_depth": self.queue.qsize(),
            "mapping_count": len(self.core.mappings),
            "mode": self.core.mode,
            "enabled": self.core.enabled,
            "policy_version": self.core.policy_version,
            "enabled_at_mono_ns": self.core.enabled_at_mono_ns,
            "queue_drops": self.counters["queue_drops"],
            "decode_drops": self.counters["decode_drops"],
            "forward_errors": self.counters["forward_errors"],
            "log_records_dropped": self.logger.dropped_total,
        }

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        service = self

        class Handler(BaseHTTPRequestHandler):
            def _json(self, status: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                if self.path != "/healthz":
                    self._json(404, {"error": "not_found"})
                    return
                payload = service.health()
                self._json(200 if payload["status"] == "ready" else 503, payload)

            def do_POST(self) -> None:  # noqa: N802
                if self.path != "/policy":
                    self._json(404, {"error": "not_found"})
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length < 2 or length > 4096:
                        raise PolicyError("invalid request body length")
                    request = json.loads(self.rfile.read(length))
                    if not isinstance(request, dict):
                        raise PolicyError("request body must be an object")
                    response = service.core.apply_policy(request)
                    service.logger.log("policy_applied", **response)
                    self._json(200, response)
                except (PolicyError, json.JSONDecodeError) as exc:
                    self._json(409 if "request_id was already" in str(exc) or "mode cannot" in str(exc) else 400, {"error": str(exc)})

            def log_message(self, format: str, *args: Any) -> None:
                return

        return Handler

    def _worker(self) -> None:
        while not self.worker_stop.is_set() or not self.queue.empty():
            try:
                packet, arrival_ns = self.queue.get(timeout=0.1)
            except queue.Empty:
                with self.pending_lock:
                    pending = frozenset(self.pending)
                expired = self.core.expire(time.monotonic_ns(), pending)
                if expired:
                    self.logger.log("flow_mappings_expired", expired_count=expired)
                continue
            try:
                decision = self.core.process(packet, arrival_ns)
                if decision.forward and decision.packet is not None:
                    target = (
                        (self.config.a_host, self.config.a_port)
                        if decision.path == "A"
                        else (self.config.gateway_host, self.config.gateway_port)
                    )
                    self.forward_socket.sendto(encode_packet(decision.packet), target)
                    self.logger.log(
                        "packet_forwarded",
                        decision.packet,
                        path=decision.path,
                        destination=decision.destination,
                        state_created=decision.state_created,
                        reason=decision.reason,
                        policy_version=decision.policy_version,
                        physical_destination=f"{target[0]}:{target[1]}",
                    )
                else:
                    self.counters["processing_drops"] += 1
                    self.logger.log("packet_dropped", packet, reason=decision.reason)
            except Exception as exc:
                self.counters["forward_errors"] += 1
                self.logger.log("packet_dropped", packet, reason="forward_error", error=str(exc))
            finally:
                with self.pending_lock:
                    self.pending[packet.flow_id] -= 1
                    if self.pending[packet.flow_id] <= 0:
                        del self.pending[packet.flow_id]
                self.queue.task_done()

    def request_stop(self, *_args: Any) -> None:
        self.stop.set()

    def serve(self) -> None:
        self.data_socket.bind(("0.0.0.0", self.config.data_port))
        self.bound = True
        self.worker.start()
        self.http = ThreadingHTTPServer(("0.0.0.0", self.config.health_port), self._handler())
        self.http_thread = threading.Thread(target=self.http.serve_forever, daemon=True)
        self.http_thread.start()
        signal.signal(signal.SIGTERM, self.request_stop)
        signal.signal(signal.SIGINT, self.request_stop)
        self.logger.log("service_started", role=self.config.role)
        try:
            while not self.stop.is_set():
                try:
                    datagram, source = self.data_socket.recvfrom(DATAGRAM_SIZE + 1)
                except socket.timeout:
                    continue
                arrival_ns = time.monotonic_ns()
                try:
                    packet = decode_packet(datagram)
                except ProtocolError as exc:
                    self.counters["decode_drops"] += 1
                    self.logger.log("packet_decode_failed", error=str(exc), source=str(source))
                    continue
                if packet.route_target != self.config.instance_id:
                    self.counters["processing_drops"] += 1
                    self.logger.log("packet_dropped", packet, reason="wrong_route_target")
                    continue
                try:
                    with self.pending_lock:
                        self.queue.put_nowait((packet, arrival_ns))
                        self.pending[packet.flow_id] += 1
                except queue.Full:
                    self.counters["queue_drops"] += 1
                    self.logger.log("packet_dropped", packet, reason="queue_overflow")
        finally:
            self.bound = False
            self.data_socket.close()
            deadline = time.monotonic() + 5
            while self.queue.unfinished_tasks and time.monotonic() < deadline:
                time.sleep(0.01)
            self.worker_stop.set()
            self.worker.join(timeout=1)
            if self.http is not None:
                self.http.shutdown()
                self.http.server_close()
            if self.http_thread is not None:
                self.http_thread.join(timeout=1)
            self.forward_socket.close()
            self.logger.log("service_stopped", **self.health())
            self.logger.close()


def main() -> None:
    DispatcherService(config_from_env()).serve()


if __name__ == "__main__":
    main()

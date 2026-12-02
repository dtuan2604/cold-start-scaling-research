"""Dual-homed UDP relay and tc-netem setup for the A/B data path."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
import queue
import select
import signal
import socket
import subprocess
import threading
import time
from typing import Any

from common.event_log import BufferedEventLogger
from common.protocol import DATAGRAM_SIZE, Packet, ProtocolError, decode_packet, encode_packet
from nf.runtime import parse_endpoint


class GatewayError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Route:
    host: str
    port: int
    side: str


class GatewayCore:
    def __init__(self, routes: dict[str, Route]) -> None:
        self.routes = routes

    def resolve(self, source_side: str, packet: Packet) -> Route:
        if source_side not in {"A", "B"}:
            raise GatewayError("invalid_source_side")
        route = self.routes.get(packet.route_target)
        if route is None:
            raise GatewayError("unknown_route_target")
        if route.side == source_side:
            raise GatewayError("same_side_route_rejected")
        return route


@dataclass(frozen=True, slots=True)
class GatewayConfig:
    instance_id: str
    run_id: str
    a_port: int
    b_port: int
    health_port: int
    a_network: ipaddress.IPv4Network
    b_network: ipaddress.IPv4Network
    one_way_delay_ms: float
    routes: dict[str, Route]
    queue_max: int
    log_queue_max: int
    log_path: str
    drop_uid: int | None
    drop_gid: int | None


def _routes_from_json(value: str) -> dict[str, Route]:
    raw = json.loads(value)
    if not isinstance(raw, dict):
        raise ValueError("ROUTE_TABLE_JSON must be an object")
    routes: dict[str, Route] = {}
    for target, item in raw.items():
        if not isinstance(target, str) or not isinstance(item, dict) or set(item) != {"endpoint", "side"}:
            raise ValueError("invalid route table entry")
        host, port = parse_endpoint(item["endpoint"])
        side = item["side"]
        if side not in {"A", "B"}:
            raise ValueError("route side must be A or B")
        routes[target] = Route(host, port, side)
    return routes


def config_from_env() -> GatewayConfig:
    delay = float(os.environ.get("ONE_WAY_DELAY_MS", "0"))
    if delay < 0:
        raise ValueError("ONE_WAY_DELAY_MS must be nonnegative")
    drop_uid_text = os.environ.get("DROP_UID", "10001")
    drop_gid_text = os.environ.get("DROP_GID", "10001")
    return GatewayConfig(
        instance_id=os.environ.get("INSTANCE_ID", "link_gateway"),
        run_id=os.environ.get("RUN_ID", "phase2"),
        a_port=int(os.environ.get("A_DATA_PORT", "9000")),
        b_port=int(os.environ.get("B_DATA_PORT", "9001")),
        health_port=int(os.environ.get("HEALTH_PORT", "8081")),
        a_network=ipaddress.ip_network(os.environ["NET_A_CIDR"]),
        b_network=ipaddress.ip_network(os.environ["NET_B_CIDR"]),
        one_way_delay_ms=delay,
        routes=_routes_from_json(os.environ["ROUTE_TABLE_JSON"]),
        queue_max=int(os.environ.get("QUEUE_MAX", "2048")),
        log_queue_max=int(os.environ.get("LOG_QUEUE_MAX", "8192")),
        log_path=os.environ["LOG_PATH"],
        drop_uid=int(drop_uid_text) if drop_uid_text else None,
        drop_gid=int(drop_gid_text) if drop_gid_text else None,
    )


def _interfaces_for_networks(
    a_network: ipaddress.IPv4Network, b_network: ipaddress.IPv4Network
) -> tuple[str, str]:
    output = subprocess.run(
        ["ip", "-o", "-4", "addr", "show"], check=True, text=True, capture_output=True
    ).stdout
    found: dict[str, str] = {}
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        interface = fields[1]
        address = ipaddress.ip_interface(fields[3]).ip
        if address in a_network:
            found["A"] = interface
        if address in b_network:
            found["B"] = interface
    if set(found) != {"A", "B"} or found["A"] == found["B"]:
        raise RuntimeError(f"could not map A/B interfaces: {found}")
    return found["A"], found["B"]


def configure_netem(config: GatewayConfig) -> tuple[tuple[str, str], dict[str, str]]:
    a_interface, b_interface = _interfaces_for_networks(config.a_network, config.b_network)
    for interface in (a_interface, b_interface):
        subprocess.run(
            [
                "tc",
                "qdisc",
                "replace",
                "dev",
                interface,
                "root",
                "netem",
                "delay",
                f"{config.one_way_delay_ms}ms",
            ],
            check=True,
            text=True,
            capture_output=True,
        )
    states = {
        interface: subprocess.run(
            ["tc", "qdisc", "show", "dev", interface],
            check=True,
            text=True,
            capture_output=True,
        ).stdout.strip()
        for interface in (a_interface, b_interface)
    }
    return (a_interface, b_interface), states


class GatewayService:
    def __init__(
        self, config: GatewayConfig, interfaces: tuple[str, str], qdisc_state: dict[str, str]
    ) -> None:
        self.config = config
        self.interfaces = interfaces
        self.qdisc_state = qdisc_state
        self.core = GatewayCore(config.routes)
        self.logger = BufferedEventLogger(
            config.log_path,
            service="link_gateway",
            instance_id=config.instance_id,
            run_id=config.run_id,
            max_queue=config.log_queue_max,
        )
        self.queue: queue.Queue[tuple[str, Packet, int]] = queue.Queue(config.queue_max)
        self.stop = threading.Event()
        self.worker_stop = threading.Event()
        self.counters: Counter[str] = Counter()
        self.a_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.b_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for sock in (self.a_socket, self.b_socket):
            sock.setblocking(False)
        self.forward_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.worker = threading.Thread(target=self._worker, daemon=True)
        self.http: ThreadingHTTPServer | None = None
        self.http_thread: threading.Thread | None = None
        self.bound = False

    def health(self) -> dict[str, Any]:
        return {
            "status": "ready" if self.bound and self.worker.is_alive() and self.logger.is_alive else "not_ready",
            "instance_id": self.config.instance_id,
            "run_id": self.config.run_id,
            "mono_ns": time.monotonic_ns(),
            "one_way_delay_ms": self.config.one_way_delay_ms,
            "a_interface": self.interfaces[0],
            "b_interface": self.interfaces[1],
            "qdisc_state": self.qdisc_state,
            "queue_depth": self.queue.qsize(),
            "forwarded_a_to_b": self.counters["A_to_B"],
            "forwarded_b_to_a": self.counters["B_to_A"],
            "drops": self.counters["drops"],
            "log_records_dropped": self.logger.dropped_total,
        }

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        service = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path != "/healthz":
                    self.send_error(404)
                    return
                payload = service.health()
                body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
                self.send_response(200 if payload["status"] == "ready" else 503)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:
                return

        return Handler

    def _worker(self) -> None:
        while not self.worker_stop.is_set() or not self.queue.empty():
            try:
                source_side, packet, received_ns = self.queue.get(timeout=0.1)
            except queue.Empty:
                continue
            try:
                route = self.core.resolve(source_side, packet)
                self.forward_socket.sendto(
                    # Gateway never mutates the packet.
                    encode_packet(packet),
                    (route.host, route.port),
                )
                crossing = f"{source_side}_to_{route.side}"
                self.counters[crossing] += 1
                self.logger.log(
                    "packet_forwarded",
                    packet,
                    from_side=source_side,
                    to_side=route.side,
                    destination=f"{route.host}:{route.port}",
                    received_ns=received_ns,
                    forwarded_ns=time.monotonic_ns(),
                    bytes=DATAGRAM_SIZE,
                    configured_delay_ms=self.config.one_way_delay_ms,
                )
            except (GatewayError, OSError) as exc:
                self.counters["drops"] += 1
                self.logger.log("packet_dropped", packet, from_side=source_side, reason=str(exc))
            finally:
                self.queue.task_done()

    def request_stop(self, *_args: Any) -> None:
        self.stop.set()

    def serve(self) -> None:
        self.a_socket.bind(("0.0.0.0", self.config.a_port))
        self.b_socket.bind(("0.0.0.0", self.config.b_port))
        self.bound = True
        self.worker.start()
        self.http = ThreadingHTTPServer(("127.0.0.1", self.config.health_port), self._handler())
        self.http_thread = threading.Thread(target=self.http.serve_forever, daemon=True)
        self.http_thread.start()
        signal.signal(signal.SIGTERM, self.request_stop)
        signal.signal(signal.SIGINT, self.request_stop)
        self.logger.log(
            "service_started",
            a_interface=self.interfaces[0],
            b_interface=self.interfaces[1],
            configured_delay_ms=self.config.one_way_delay_ms,
            qdisc_state=self.qdisc_state,
        )
        sockets = {self.a_socket: "A", self.b_socket: "B"}
        networks = {"A": self.config.a_network, "B": self.config.b_network}
        try:
            while not self.stop.is_set():
                readable, _, _ = select.select(list(sockets), [], [], 0.1)
                for sock in readable:
                    datagram, source = sock.recvfrom(DATAGRAM_SIZE + 1)
                    source_side = sockets[sock]
                    if ipaddress.ip_address(source[0]) not in networks[source_side]:
                        self.counters["drops"] += 1
                        self.logger.log(
                            "packet_decode_failed",
                            reason="source_subnet_mismatch",
                            from_side=source_side,
                            source_ip=source[0],
                        )
                        continue
                    try:
                        packet = decode_packet(datagram)
                    except ProtocolError as exc:
                        self.counters["drops"] += 1
                        self.logger.log("packet_decode_failed", reason=str(exc), from_side=source_side)
                        continue
                    try:
                        self.queue.put_nowait((source_side, packet, time.monotonic_ns()))
                    except queue.Full:
                        self.counters["drops"] += 1
                        self.logger.log("packet_dropped", packet, reason="queue_overflow")
        finally:
            self.bound = False
            self.a_socket.close()
            self.b_socket.close()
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
    config = config_from_env()
    interfaces, qdisc_state = configure_netem(config)
    if config.drop_gid is not None:
        os.setgid(config.drop_gid)
    if config.drop_uid is not None:
        os.setuid(config.drop_uid)
    GatewayService(config, interfaces, qdisc_state).serve()


if __name__ == "__main__":
    main()

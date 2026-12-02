"""Minimal UDP receiver used by the Phase 1 correctness harness."""

from __future__ import annotations

import os
import hashlib
import signal
import socket
import threading
import time
from typing import Any

from common.event_log import BufferedEventLogger
from common.protocol import DATAGRAM_SIZE, ProtocolError, decode_packet


def main() -> None:
    instance_id = os.environ.get("INSTANCE_ID", "receiver")
    run_id = os.environ.get("RUN_ID", "phase1")
    data_port = int(os.environ.get("DATA_PORT", "9000"))
    logger = BufferedEventLogger(
        os.environ.get("LOG_PATH", "/results/receiver.jsonl"),
        service="receiver",
        instance_id=instance_id,
        run_id=run_id,
        max_queue=int(os.environ.get("LOG_QUEUE_MAX", "8192")),
    )
    stop = threading.Event()
    seen: set[int] = set()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(0.1)
    sock.bind(("0.0.0.0", data_port))

    def request_stop(*_args: Any) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    logger.log("service_started", data_port=data_port)
    try:
        while not stop.is_set():
            try:
                datagram, source = sock.recvfrom(DATAGRAM_SIZE + 1)
            except socket.timeout:
                continue
            receive_ns = time.monotonic_ns()
            try:
                packet = decode_packet(datagram)
            except ProtocolError as exc:
                logger.log(
                    "packet_decode_failed",
                    error_type=type(exc).__name__,
                    error=str(exc),
                    readable_packet_id=exc.packet_id,
                    source=f"{source[0]}:{source[1]}",
                    datagram_bytes=len(datagram),
                )
                continue
            if packet.route_target != instance_id:
                logger.log(
                    "packet_dropped",
                    packet,
                    reason="wrong_route_target",
                    expected_route_target=instance_id,
                )
                continue
            duplicate = packet.packet_id in seen
            seen.add(packet.packet_id)
            logger.log(
                "packet_received",
                packet,
                receive_ns=receive_ns,
                bytes=len(datagram),
                payload_bytes=len(packet.payload),
                payload_sha256=hashlib.sha256(packet.payload).hexdigest(),
                flow_seq=packet.flow_seq,
                flow_birth_ns=packet.flow_birth_ns,
                send_ns=packet.send_ns,
                category=packet.category,
                duplicate=duplicate,
                route_target=packet.route_target,
                source=f"{source[0]}:{source[1]}",
            )
    finally:
        sock.close()
        logger.log("service_stopped", unique_packets=len(seen))
        logger.close()


if __name__ == "__main__":
    main()

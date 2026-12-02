"""Bounded, buffered JSONL logging for packet-processing services."""

from __future__ import annotations

import json
from pathlib import Path
import queue
import threading
import time
from typing import Any

from common.protocol import Packet


class BufferedEventLogger:
    def __init__(
        self,
        path: str,
        *,
        service: str,
        instance_id: str,
        run_id: str,
        max_queue: int = 8192,
        clock=time.monotonic_ns,
        start_writer: bool = True,
    ) -> None:
        if max_queue < 1:
            raise ValueError("max_queue must be positive")
        self.path = Path(path)
        self.service = service
        self.instance_id = instance_id
        self.run_id = run_id
        self._clock = clock
        self._queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=max_queue)
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._dropped_total = 0
        self._dropped_pending = 0
        self._thread = threading.Thread(target=self._writer, name=f"{service}-logger", daemon=True)
        if start_writer:
            self._thread.start()

    @property
    def dropped_total(self) -> int:
        with self._lock:
            return self._dropped_total

    @property
    def queue_depth(self) -> int:
        return self._queue.qsize()

    @property
    def is_alive(self) -> bool:
        return self._thread.is_alive()

    def _base(self, event: str, packet: Packet | None, fields: dict[str, Any]) -> dict[str, Any]:
        record: dict[str, Any] = {
            "event_version": 1,
            "event": event,
            "service": self.service,
            "instance_id": self.instance_id,
            "run_id": packet.run_id if packet is not None else self.run_id,
            "packet_id": packet.packet_id if packet is not None else None,
            "flow_id": packet.flow_id if packet is not None else None,
            "mono_ns": self._clock(),
        }
        record.update(fields)
        return record

    def log(self, event: str, packet: Packet | None = None, **fields: Any) -> bool:
        pending = 0
        with self._lock:
            if self._dropped_pending:
                pending = self._dropped_pending
                self._dropped_pending = 0
        if pending:
            summary = self._base("log_records_dropped", None, {"dropped_count": pending})
            try:
                self._queue.put_nowait(summary)
            except queue.Full:
                with self._lock:
                    self._dropped_pending += pending

        record = self._base(event, packet, fields)
        try:
            self._queue.put_nowait(record)
            return True
        except queue.Full:
            with self._lock:
                self._dropped_total += 1
                self._dropped_pending += 1
            return False

    def _writer(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8", buffering=65536) as handle:
            written_since_flush = 0
            last_flush = time.monotonic()
            while not self._stop.is_set() or not self._queue.empty():
                try:
                    record = self._queue.get(timeout=0.1)
                except queue.Empty:
                    if written_since_flush:
                        handle.flush()
                        written_since_flush = 0
                    continue
                handle.write(json.dumps(record, separators=(",", ":"), sort_keys=True) + "\n")
                self._queue.task_done()
                written_since_flush += 1
                now = time.monotonic()
                if written_since_flush >= 100 or now - last_flush >= 0.1:
                    handle.flush()
                    written_since_flush = 0
                    last_flush = now
            handle.flush()

    def close(self, timeout: float = 5.0) -> None:
        self._stop.set()
        if self._thread.ident is not None:
            self._thread.join(timeout=timeout)

"""Periodic container-level resource sampling for calibration runs."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import threading
import time
from typing import Any, Iterable


def _percent(value: str) -> float:
    return float(value.strip().removesuffix("%"))


class ResourceSampler:
    def __init__(
        self,
        containers: dict[str, str],
        output: Path,
        *,
        cpu_quota: float,
        service_cpu_quotas: dict[str, float | None] | None = None,
        service_sides: dict[str, str] | None = None,
        periodic_cgroup_metrics: bool = True,
        interval_s: float = 1.0,
    ) -> None:
        if cpu_quota <= 0 or interval_s <= 0:
            raise ValueError("cpu_quota and interval_s must be positive")
        self.containers = dict(containers)
        self.output = output
        self.cpu_quota = cpu_quota
        self.service_cpu_quotas = dict(service_cpu_quotas or {})
        self.service_sides = dict(service_sides or {})
        self.periodic_cgroup_metrics = periodic_cgroup_metrics
        self.interval_s = interval_s
        self._stop = threading.Event()
        self._containers_lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._thread = threading.Thread(target=self._run, name="resource-sampler", daemon=True)

    def start(self) -> None:
        self.output.parent.mkdir(parents=True, exist_ok=True)
        self._thread.start()

    def stop(self, timeout: float = 10) -> None:
        self._stop.set()
        self._thread.join(timeout=timeout)
        if self._thread.is_alive():
            raise TimeoutError("resource sampler did not stop")

    def add_containers(
        self, containers: dict[str, str], *, service_sides: dict[str, str] | None = None
    ) -> None:
        """Register cold-started containers without restarting the sampling thread."""
        with self._containers_lock:
            self.containers.update({name: value for name, value in containers.items() if value})
            if service_sides:
                self.service_sides.update(service_sides)

    def sample_once(
        self,
        *,
        include_cgroup_metrics: bool = True,
        services: Iterable[str] | None = None,
    ) -> None:
        """Persist an immediate sample at an experiment milestone."""
        try:
            records = self._sample(
                include_cgroup_metrics=include_cgroup_metrics,
                services=services,
            )
        except Exception as exc:
            records = [
                {
                    "event": "resource_sample_failed",
                    "host_mono_ns": time.monotonic_ns(),
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                }
            ]
        self._append(records)

    def _sample(
        self,
        *,
        include_cgroup_metrics: bool = True,
        services: Iterable[str] | None = None,
    ) -> list[dict[str, Any]]:
        with self._containers_lock:
            containers = dict(self.containers)
            sides = dict(self.service_sides)
        if services is not None:
            selected = set(services)
            containers = {
                service: container_id
                for service, container_id in containers.items()
                if service in selected
            }
        ids = [container_id for container_id in containers.values() if container_id]
        if not ids:
            return []
        result = subprocess.run(
            ["docker", "stats", "--no-stream", "--format", "{{json .}}", *ids],
            check=True,
            text=True,
            capture_output=True,
            timeout=15,
        )
        raw = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
        host_ns = time.monotonic_ns()
        cgroup_metrics: dict[str, tuple[float | None, int | None]] = {}
        if include_cgroup_metrics:
            with ThreadPoolExecutor(max_workers=min(4, len(containers))) as executor:
                cgroup_metrics = dict(zip(
                    containers,
                    executor.map(self._cgroup_metrics, containers.values()),
                ))
        records: list[dict[str, Any]] = []
        for service, container_id in containers.items():
            item = next(
                (
                    value
                    for value in raw
                    if container_id.startswith(str(value.get("Container", "")))
                    or str(value.get("Container", "")).startswith(container_id[:12])
                ),
                None,
            )
            if item is None:
                continue
            raw_cpu = _percent(str(item["CPUPerc"]))
            quota = self.service_cpu_quotas.get(service, self.cpu_quota)
            cumulative_cpu_seconds, memory_peak_bytes = cgroup_metrics.get(
                service, (None, None)
            )
            records.append(
                {
                    "event": "resource_sample",
                    "host_mono_ns": host_ns,
                    "service": service,
                    "side": sides.get(service, "infrastructure"),
                    "container_id": container_id,
                    "cpu_percent_host": raw_cpu,
                    "cpu_percent_of_quota": raw_cpu / quota if quota else None,
                    "cpu_quota_cores": quota,
                    "cgroup_sample": include_cgroup_metrics,
                    "cumulative_cpu_seconds": cumulative_cpu_seconds,
                    "memory_usage": item.get("MemUsage"),
                    "memory_peak_bytes": memory_peak_bytes,
                    "memory_percent": _percent(str(item.get("MemPerc", "0%"))),
                    "network_io": item.get("NetIO"),
                    "block_io": item.get("BlockIO"),
                    "pids": item.get("PIDs"),
                    "running_status": True,
                }
            )
        return records

    def _append(self, records: list[dict[str, Any]]) -> None:
        self.output.parent.mkdir(parents=True, exist_ok=True)
        with self._write_lock, self.output.open("a", encoding="utf-8", buffering=65536) as handle:
            for record in records:
                handle.write(json.dumps(record, separators=(",", ":"), sort_keys=True) + "\n")

    @staticmethod
    def _cgroup_metrics(container_id: str) -> tuple[float | None, int | None]:
        result = subprocess.run(
            [
                "docker",
                "exec",
                container_id,
                "sh",
                "-c",
                "cat /sys/fs/cgroup/cpu.stat; printf 'memory_peak '; cat /sys/fs/cgroup/memory.peak",
            ],
            text=True,
            capture_output=True,
            timeout=5,
        )
        if result.returncode:
            return None, None
        cpu_seconds: float | None = None
        memory_peak: int | None = None
        for line in result.stdout.splitlines():
            key, _, value = line.partition(" ")
            if key == "usage_usec" and value.isdigit():
                cpu_seconds = int(value) / 1_000_000
            elif key == "memory_peak" and value.isdigit():
                memory_peak = int(value)
        return cpu_seconds, memory_peak

    def _run(self) -> None:
        while not self._stop.is_set():
            started = time.monotonic()
            self.sample_once(include_cgroup_metrics=self.periodic_cgroup_metrics)
            remaining = self.interval_s - (time.monotonic() - started)
            if remaining > 0:
                self._stop.wait(remaining)

"""Run one low-rate Phase 2 S0/S1/S2 functional trial."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import time
from typing import Any
from urllib.request import Request, urlopen


BASELINE_SERVICES = (
    "receiver",
    "link_gateway",
    "phase2_sender",
    "ingress_dispatcher",
    "ids_dispatcher",
    "nf1_a",
    "nf2_a",
    "nf3_a",
)


def http_json(url: str, payload: dict[str, Any] | None = None) -> Any:
    data = None if payload is None else json.dumps(payload, separators=(",", ":")).encode()
    request = Request(url, data=data, headers={"Content-Type": "application/json"})
    with urlopen(request, timeout=3) as response:
        return json.load(response)


class Phase2Controller:
    def __init__(
        self,
        *,
        root: Path,
        strategy: str,
        run_id: str,
        results_dir: Path,
        delay_ms: float,
        seed: int,
        fraction: float,
    ) -> None:
        self.root = root
        self.strategy = strategy
        self.run_id = run_id
        self.results_dir = results_dir.resolve()
        self.results_dir.mkdir(parents=True, exist_ok=True)
        self.results_dir.chmod(0o777)
        self.log_path = self.results_dir / "controller.jsonl"
        self.milestones: dict[str, int] = {}
        self.env = os.environ.copy()
        self.env.update(
            {
                "COMPOSE_PROJECT_NAME": f"sfc_{run_id.replace('-', '_')}",
                "RUN_ID": run_id,
                "RESULTS_DIR": str(self.results_dir),
                "ONE_WAY_DELAY_MS": str(delay_ms),
                "NF_CPU_LIMIT": "0.50",
            }
        )
        if strategy == "S1":
            self.env.update(
                {
                    "NF2_B_UPSTREAM_SERVICE": "ids_dispatcher",
                    "NF2_B_NEXT_SERVICE": "link_gateway:9001",
                    "NF2_B_NEXT_SERVICE_NAME": "nf3_a",
                }
            )
        self.seed = seed
        self.fraction = fraction
        self.sender_url = "http://127.0.0.1:18200"
        self.dispatcher_urls = {
            "ingress": "http://127.0.0.1:18101",
            "ids": "http://127.0.0.1:18102",
        }

    def record(self, event: str, **fields: Any) -> None:
        now = time.monotonic_ns()
        self.milestones.setdefault(event, now)
        record = {"event": event, "host_mono_ns": now, "run_id": self.run_id, "strategy": self.strategy, **fields}
        with self.log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, separators=(",", ":"), sort_keys=True) + "\n")

    def compose(self, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            ["docker", "compose", "-f", "compose.yaml", *args],
            cwd=self.root,
            env=self.env,
            text=True,
            capture_output=True,
            timeout=120,
        )
        if check and result.returncode:
            raise RuntimeError(f"docker compose {' '.join(args)} failed: {result.stderr}")
        return result

    def container_id(self, service: str) -> str:
        return self.compose("ps", "-q", service).stdout.strip()

    def wait_services(self, services: tuple[str, ...], timeout: float = 30) -> None:
        deadline = time.monotonic() + timeout
        pending = set(services)
        running_recorded: set[str] = set()
        while pending and time.monotonic() < deadline:
            for service in tuple(pending):
                container_id = self.container_id(service)
                if not container_id:
                    continue
                inspect = subprocess.run(
                    ["docker", "inspect", "--format", "{{json .State}}", container_id],
                    check=True,
                    text=True,
                    capture_output=True,
                    timeout=5,
                )
                state = json.loads(inspect.stdout)
                if state.get("Running") and service not in running_recorded:
                    self.record("service_running", service=service, container_id=container_id)
                    running_recorded.add(service)
                healthy = state.get("Health", {}).get("Status") == "healthy"
                running_without_health = state.get("Running") and "Health" not in state
                if healthy or running_without_health:
                    self.record("service_ready", service=service, container_id=container_id)
                    pending.remove(service)
            if pending:
                time.sleep(0.1)
        if pending:
            raise TimeoutError(f"services did not become ready: {sorted(pending)}")

    def policy(self, role: str, *, enabled: bool, suffix: str) -> dict[str, Any]:
        request = {
            "request_id": f"{self.run_id}-{role}-{suffix}",
            "mode": self.strategy,
            "enabled": enabled,
            "offload_fraction": self.fraction,
            "assignment_seed": self.seed,
        }
        response = http_json(f"{self.dispatcher_urls[role]}/policy", request)
        self.record("policy_response", role=role, response=response)
        return response

    def wait_sender_event(self, name: str, after: int = 0, timeout: float = 30) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            events = http_json(f"{self.sender_url}/events?after={after}")
            for event in events:
                if event["event"] == name:
                    http_json(f"{self.sender_url}/ack", {"sequence": event["sequence"]})
                    self.record("sender_event", sender_event=event)
                    return event
            time.sleep(0.05)
        raise TimeoutError(f"sender event {name} not received")

    def wait_receiver_packet(self, packet_id: int, timeout: float = 10) -> None:
        path = self.results_dir / "receiver.jsonl"
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if path.exists():
                for line in path.read_text(encoding="utf-8").splitlines():
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if record.get("event") == "packet_received" and record.get("packet_id") == packet_id:
                        self.record("functional_probe_received", packet_id=packet_id)
                        return
            time.sleep(0.05)
        raise TimeoutError(f"functional probe {packet_id} did not reach receiver")

    def topology_snapshot(self, services: tuple[str, ...]) -> dict[str, Any]:
        snapshot: dict[str, Any] = {}
        for service in services:
            container_id = self.container_id(service)
            if not container_id:
                snapshot[service] = {"container_id": None, "networks": []}
                continue
            result = subprocess.run(
                ["docker", "inspect", container_id],
                check=True,
                text=True,
                capture_output=True,
                timeout=5,
            )
            inspected = json.loads(result.stdout)[0]
            snapshot[service] = {
                "container_id": container_id,
                "image_id": inspected["Image"],
                "networks": sorted(inspected["NetworkSettings"]["Networks"]),
            }
        return snapshot

    def resource_snapshot(self, services: tuple[str, ...]) -> dict[str, Any]:
        service_ids: dict[str, str] = {}
        for service in services:
            container_id = self.container_id(service)
            if container_id:
                service_ids[service] = container_id
        if not service_ids:
            return {}
        result = subprocess.run(
            [
                "docker",
                "stats",
                "--no-stream",
                "--format",
                "{{json .}}",
                *service_ids.values(),
            ],
            check=True,
            text=True,
            capture_output=True,
            timeout=15,
        )
        by_id = {
            str(record["Container"]): record
            for line in result.stdout.splitlines()
            if line.strip()
            for record in [json.loads(line)]
        }
        snapshot: dict[str, Any] = {}
        for service, container_id in service_ids.items():
            match = next(
                (record for short_id, record in by_id.items() if container_id.startswith(short_id)),
                None,
            )
            if match is not None:
                snapshot[service] = match
        return snapshot

    def run(self) -> dict[str, Any]:
        self.record("reset_started")
        self.compose("--profile", "replicas", "down", "--volumes", "--remove-orphans", check=False)
        try:
            self.record("baseline_start_command")
            self.compose("up", "-d", *BASELINE_SERVICES)
            self.wait_services(BASELINE_SERVICES)
            baseline_replica_ids = {
                service: self.container_id(service) for service in ("nf1_b", "nf2_b", "nf3_b")
            }
            self.record("baseline_ready")
            self.policy("ingress", enabled=False, suffix="initial")
            self.policy("ids", enabled=False, suffix="initial")
            http_json(f"{self.sender_url}/start", {"strategy": self.strategy})
            self.record("sender_started")
            self.wait_sender_event("burst_start")
            self.record("burst_trigger")

            replicas: tuple[str, ...] = ()
            functional_probe_ids: list[int] = []
            if self.strategy == "S1":
                replicas = ("nf2_b",)
            elif self.strategy == "S2":
                replicas = ("nf1_b", "nf2_b", "nf3_b")
            if replicas:
                self.record("replica_start_command", replicas=list(replicas))
                self.compose("up", "-d", *replicas)
                self.wait_services(replicas)
                self.record("replicas_health_ready", replicas=list(replicas))
                probe_target = "nf2_b" if self.strategy == "S1" else "nf1_b"
                probe_base = 9_000_010 if self.strategy == "S1" else 9_000_020
                functional_probe_ids = list(range(probe_base, probe_base + 5))
                for probe_id in functional_probe_ids:
                    http_json(
                        f"{self.sender_url}/probe",
                        {"packet_id": probe_id, "route_target": probe_target},
                    )
                    self.record("functional_probe_sent", packet_id=probe_id, target=probe_target)
                    self.wait_receiver_packet(probe_id)

            if self.strategy == "S1":
                self.policy("ids", enabled=True, suffix="enable")
            elif self.strategy == "S2":
                self.policy("ingress", enabled=True, suffix="enable")
            self.record("steering_enabled")
            http_json(f"{self.sender_url}/steering-ready", {"ready": True})
            completed = self.wait_sender_event("run_complete", timeout=30)
            self.record("sender_complete", sender_event=completed)
            time.sleep(1.0)
            if self.strategy == "S1":
                self.policy("ids", enabled=False, suffix="disable")
            elif self.strategy == "S2":
                self.policy("ingress", enabled=False, suffix="disable")
            self.record("drain_complete")
            summary = {
                "run_id": self.run_id,
                "strategy": self.strategy,
                "assignment_seed": self.seed,
                "offload_fraction": self.fraction,
                "one_way_delay_ms": float(self.env["ONE_WAY_DELAY_MS"]),
                "replica_container_ids": {service: self.container_id(service) for service in replicas},
                "functional_probe_ids": functional_probe_ids,
                "baseline_replica_ids": baseline_replica_ids,
                "topology": self.topology_snapshot(BASELINE_SERVICES + replicas),
                "resource_snapshot": self.resource_snapshot(BASELINE_SERVICES + replicas),
                "milestones": self.milestones,
            }
            (self.results_dir / "summary.json").write_text(
                json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            return summary
        finally:
            self.record("cleanup_started")
            self.compose("--profile", "replicas", "down", "--volumes", "--remove-orphans", check=False)
            self.record("cleanup_complete")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--strategy", required=True, choices=("S0", "S1", "S2"))
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--results-dir", required=True, type=Path)
    parser.add_argument("--one-way-delay-ms", type=float, default=0.0)
    parser.add_argument("--assignment-seed", type=int, default=20261115)
    parser.add_argument("--offload-fraction", type=float, default=0.5)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    root = Path(__file__).resolve().parents[1]
    controller = Phase2Controller(
        root=root,
        strategy=args.strategy,
        run_id=args.run_id,
        results_dir=args.results_dir,
        delay_ms=args.one_way_delay_ms,
        seed=args.assignment_seed,
        fraction=args.offload_fraction,
    )
    print(json.dumps(controller.run(), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

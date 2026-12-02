from __future__ import annotations

from collections import Counter, defaultdict
import json
from pathlib import Path
from typing import Any


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            records.append(json.loads(line))
    return records


def validate_phase2_run(directory: Path, strategy: str) -> dict[str, Any]:
    sender = read_jsonl(directory / "sender.jsonl")
    receiver = read_jsonl(directory / "receiver.jsonl")
    link = read_jsonl(directory / "link_gateway.jsonl")
    summary = json.loads((directory / "summary.json").read_text(encoding="utf-8"))
    sent = {
        int(record["packet_id"]): record
        for record in sender
        if record.get("event") == "packet_sent"
    }
    received_records = [record for record in receiver if record.get("event") == "packet_received"]
    received = {int(record["packet_id"]): record for record in received_records}
    assert len(received) == len(received_records), "receiver observed duplicate packet IDs"
    expected_allowed = {
        packet_id for packet_id, record in sent.items() if record.get("category") != "BLOCKED"
    }
    assert set(received) == expected_allowed, (
        f"receiver mismatch missing={sorted(expected_allowed - set(received))} "
        f"unexpected={sorted(set(received) - expected_allowed)}"
    )
    assert all(not record["duplicate"] for record in received_records)

    dispatcher_file = "dispatcher_ids.jsonl" if strategy == "S1" else "dispatcher_ingress.jsonl"
    dispatcher = read_jsonl(directory / dispatcher_file)
    flow_paths: dict[str, str] = {}
    for record in dispatcher:
        if record.get("event") == "packet_forwarded" and record.get("state_created"):
            flow_paths[str(record["flow_id"])] = str(record["path"])
    for flow_id in ("old-normal", "old-suspicious", *(f"during-{index}" for index in range(8))):
        assert flow_paths.get(flow_id) == "A", f"existing/delayed flow moved: {flow_id}"

    crossings: Counter[int] = Counter()
    for record in link:
        if record.get("event") == "packet_forwarded":
            assert record.get("route_target") != "receiver", "receiver traffic used A-B gateway"
            crossings[int(record["packet_id"])] += 1
    for packet_id, record in sent.items():
        category = record.get("category")
        flow_id = str(record["flow_id"])
        if category == "BLOCKED":
            expected = 1 if strategy == "S2" and flow_paths.get(flow_id) == "B" else 0
        else:
            path = flow_paths.get(flow_id, "B" if flow_id.startswith("__probe__") else "A")
            expected = (
                2 if strategy == "S1" and path == "B"
                else 1 if strategy == "S2" and path == "B"
                else 0
            )
        assert crossings[packet_id] == expected, (
            f"packet {packet_id} flow={flow_id} crossings={crossings[packet_id]} expected={expected}"
        )

    monitor_records: list[dict[str, Any]] = []
    for name in ("nf3_a.jsonl", "nf3_b.jsonl"):
        path = directory / name
        if path.exists():
            monitor_records.extend(read_jsonl(path))
    monitored = Counter(
        int(record["packet_id"])
        for record in monitor_records
        if record.get("event") == "processing_completed" and record.get("forward")
    )
    assert set(monitored) == expected_allowed
    assert all(count == 1 for count in monitored.values())

    alerts: list[dict[str, Any]] = []
    for name in ("nf2_a.jsonl", "nf2_b.jsonl"):
        path = directory / name
        if path.exists():
            alerts.extend(
                record for record in read_jsonl(path) if record.get("event") == "ids_alert"
            )
    assert Counter(record["flow_id"] for record in alerts) == Counter(
        {"new-11": 1, "new-22": 1, "new-33": 1}
    )

    link_stop = next(record for record in reversed(link) if record["event"] == "service_stopped")
    assert link_stop["drops"] == 0
    assert link_stop["log_records_dropped"] == 0
    assert all(not value for value in summary["baseline_replica_ids"].values())
    topology = summary["topology"]
    for service, item in topology.items():
        expected_networks = 2 if service in {"link_gateway", "nf3_a", "nf3_b"} else 1
        assert len(item["networks"]) == expected_networks, f"{service} network attachments"
        neutral = [name for name in item["networks"] if name.endswith("_net_receiver")]
        if service == "receiver":
            assert len(neutral) == 1, "receiver is not isolated on neutral egress"
        elif service in {"nf3_a", "nf3_b"}:
            assert len(neutral) == 1, f"{service} lacks direct neutral egress"
        else:
            assert not neutral, f"{service} must not attach to neutral egress"

    probe_latencies_ns = []
    for packet_id in summary.get("functional_probe_ids", []):
        probe_latencies_ns.append(
            int(received[packet_id]["receive_ns"]) - int(sent[packet_id]["actual_send_ns"])
        )
    new_paths = {
        flow_id: path for flow_id, path in flow_paths.items() if flow_id.startswith("new-")
    }
    return {
        "new_paths": new_paths,
        "probe_latencies_ns": probe_latencies_ns,
        "crossings": dict(crossings),
        "received_count": len(received),
    }

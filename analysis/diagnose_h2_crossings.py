"""Diagnose why the 31-second S1/S2 matched-flow latency is non-monotonic.

This is a descriptive, post-collection diagnostic.  It does not modify the frozen
Phase 4 analysis.  For the already-matched 31-second path-B packets, it decomposes
mean end-to-end latency into:

* time inside NF1/NF2/NF3 (queue plus processing),
* time from gateway receipt to destination-NF arrival for every A/B crossing, and
* the remaining dispatcher, local-hop, forwarding, and receiver time.

The packet-mean decomposition is exactly additive.  It is used to explain, but not
replace, the primary block median of per-flow p95 latency, which is not additive.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Iterable

import numpy as np
import pandas as pd


COMPONENTS = (
    "e2e_ms",
    "gateway_path_ms",
    "gateway_a_to_b_ms",
    "gateway_b_to_a_ms",
    "gateway_internal_ms",
    "gateway_delivery_ms",
    "nf1_total_ms",
    "nf2_total_ms",
    "nf3_total_ms",
    "nf_queue_ms",
    "nf_processing_ms",
    "non_gateway_ms",
    "residual_ms",
)


def read_jsonl(path: Path) -> Iterable[dict[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def completion_records(path: Path, packet_ids: set[int]) -> dict[int, dict[str, Any]]:
    records: dict[int, dict[str, Any]] = {}
    for event in read_jsonl(path):
        if event.get("event") != "processing_completed":
            continue
        packet_id = int(event["packet_id"])
        if packet_id in packet_ids:
            records[packet_id] = event
    return records


def correctness_records(path: Path, flow_ids: set[str]) -> dict[int, dict[str, Any]]:
    return {
        int(row["packet_id"]): row
        for row in read_jsonl(path)
        if row.get("expected_policy") == "ALLOW"
        and row.get("path") == "B"
        and row.get("latency_ns") is not None
        and str(row.get("flow_id")) in flow_ids
    }


def gateway_records(path: Path, packet_ids: set[int]) -> dict[int, list[dict[str, Any]]]:
    records: dict[int, list[dict[str, Any]]] = {packet_id: [] for packet_id in packet_ids}
    for event in read_jsonl(path):
        if event.get("event") != "packet_forwarded" or event.get("packet_id") is None:
            continue
        packet_id = int(event["packet_id"])
        if packet_id in packet_ids:
            records[packet_id].append(event)
    for values in records.values():
        values.sort(key=lambda row: int(row["received_ns"]))
    return records


def packet_components(
    attempt_dir: Path,
    strategy: str,
    correctness: dict[int, dict[str, Any]],
) -> pd.DataFrame:
    packet_ids = set(correctness)
    services = {
        "S1": ("nf1_a", "nf2_b", "nf3_a"),
        "S2": ("nf1_b", "nf2_b", "nf3_b"),
    }[strategy]
    completions = {
        service: completion_records(attempt_dir / f"{service}.jsonl", packet_ids)
        for service in services
    }
    crossings = gateway_records(attempt_dir / "link_gateway.jsonl", packet_ids)
    expected_crossings = 2 if strategy == "S1" else 1
    rows: list[dict[str, Any]] = []
    for packet_id in sorted(packet_ids):
        missing = [service for service in services if packet_id not in completions[service]]
        if missing:
            raise RuntimeError(f"{attempt_dir.name} packet {packet_id} missing {missing}")
        packet_crossings = crossings[packet_id]
        if len(packet_crossings) != expected_crossings:
            raise RuntimeError(
                f"{attempt_dir.name} packet {packet_id} has {len(packet_crossings)} crossings"
            )

        service_rows = [completions[service][packet_id] for service in services]
        nf_totals = [
            (int(row["processing_end_ns"]) - int(row["arrival_ns"])) / 1e6
            for row in service_rows
        ]
        nf_queues = [
            (int(row["processing_start_ns"]) - int(row["arrival_ns"])) / 1e6
            for row in service_rows
        ]
        nf_processing = [
            (int(row["processing_end_ns"]) - int(row["processing_start_ns"])) / 1e6
            for row in service_rows
        ]

        gateway_internal_ms = 0.0
        gateway_delivery_ms = 0.0
        gateway_a_to_b_ms = 0.0
        gateway_b_to_a_ms = 0.0
        for crossing in packet_crossings:
            destination = str(crossing["destination"]).split(":", 1)[0]
            if destination not in completions:
                raise RuntimeError(
                    f"{attempt_dir.name} packet {packet_id} crossed to unexpected {destination}"
                )
            destination_arrival = int(completions[destination][packet_id]["arrival_ns"])
            received = int(crossing["received_ns"])
            forwarded = int(crossing["forwarded_ns"])
            # forwarded_ns is sampled after sendto() returns.  At the smallest
            # netem delay the receiving container can therefore timestamp arrival
            # just before the gateway samples forwarded_ns.  The robust crossing
            # interval is receipt-to-destination-arrival; the two subcomponents
            # below are retained only because they add to that interval.
            if not received <= destination_arrival or forwarded < received:
                raise RuntimeError(
                    f"{attempt_dir.name} packet {packet_id} has invalid crossing timestamps"
                )
            gateway_internal_ms += (forwarded - received) / 1e6
            gateway_delivery_ms += (destination_arrival - forwarded) / 1e6
            crossing_ms = (destination_arrival - received) / 1e6
            if crossing["from_side"] == "A" and crossing["to_side"] == "B":
                gateway_a_to_b_ms += crossing_ms
            elif crossing["from_side"] == "B" and crossing["to_side"] == "A":
                gateway_b_to_a_ms += crossing_ms
            else:
                raise RuntimeError(
                    f"{attempt_dir.name} packet {packet_id} has invalid crossing direction"
                )

        e2e_ms = int(correctness[packet_id]["latency_ns"]) / 1e6
        gateway_path_ms = gateway_internal_ms + gateway_delivery_ms
        nf_total_ms = sum(nf_totals)
        residual_ms = e2e_ms - gateway_path_ms - nf_total_ms
        if residual_ms < -1e-6:
            raise RuntimeError(
                f"{attempt_dir.name} packet {packet_id} has negative residual {residual_ms}"
            )
        rows.append(
            {
                "packet_id": packet_id,
                "flow_id": str(correctness[packet_id]["flow_id"]),
                "strategy": strategy,
                "e2e_ms": e2e_ms,
                "gateway_path_ms": gateway_path_ms,
                "gateway_a_to_b_ms": gateway_a_to_b_ms,
                "gateway_b_to_a_ms": gateway_b_to_a_ms,
                "gateway_internal_ms": gateway_internal_ms,
                "gateway_delivery_ms": gateway_delivery_ms,
                "nf1_total_ms": nf_totals[0],
                "nf2_total_ms": nf_totals[1],
                "nf3_total_ms": nf_totals[2],
                "nf_queue_ms": sum(nf_queues),
                "nf_processing_ms": sum(nf_processing),
                "non_gateway_ms": e2e_ms - gateway_path_ms,
                "residual_ms": residual_ms,
            }
        )
    return pd.DataFrame(rows)


def slope_by_seed(blocks: pd.DataFrame, column: str) -> tuple[float, float]:
    slopes = []
    for _seed, group in blocks.groupby("seed"):
        ordered = group.sort_values("measured_rtt_ms")
        if len(ordered) != 3:
            raise RuntimeError("31-second RTT triplet is incomplete")
        slopes.append(float(np.polyfit(ordered["measured_rtt_ms"], ordered[column], 1)[0]))
    return float(np.mean(slopes)), float(np.std(slopes, ddof=1))


def analyze(matrix_root: Path) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, float]]:
    analysis_root = matrix_root / "analysis"
    runs = pd.read_csv(analysis_root / "run_metrics.csv")
    matched = pd.read_csv(analysis_root / "matched_flow_metrics.csv")
    h2_blocks = pd.read_csv(analysis_root / "h2_block_metrics.csv")
    matched = matched[matched["duration_s"] == 31.0].copy()
    h2_blocks = h2_blocks[h2_blocks["duration_s"] == 31.0].copy()
    if len(matched) != 958 or len(h2_blocks) != 15:
        raise RuntimeError("expected 958 matched flows in 15 31-second blocks")

    block_rows: list[dict[str, Any]] = []
    for block in h2_blocks.itertuples(index=False):
        flow_ids = set(matched.loc[matched["block_id"] == block.block_id, "flow_id"].astype(str))
        frames: dict[str, pd.DataFrame] = {}
        for strategy in ("S1", "S2"):
            run = runs[(runs["block_id"] == block.block_id) & (runs["strategy"] == strategy)]
            if len(run) != 1:
                raise RuntimeError(f"missing selected {strategy} run for {block.block_id}")
            attempt_dir = Path(str(run.iloc[0]["attempt_directory"]))
            correctness = correctness_records(attempt_dir / "correctness.jsonl", flow_ids)
            frames[strategy] = packet_components(attempt_dir, strategy, correctness)

        common_packets = set(frames["S1"]["packet_id"]) & set(frames["S2"]["packet_id"])
        expected_packets = int(
            matched.loc[matched["block_id"] == block.block_id, "latency_packet_count"].sum()
        )
        if len(common_packets) != expected_packets:
            raise RuntimeError(
                f"{block.block_id} has {len(common_packets)} packets, expected {expected_packets}"
            )
        means = {
            strategy: frame[frame["packet_id"].isin(common_packets)].set_index("packet_id")
            for strategy, frame in frames.items()
        }
        per_flow: dict[str, pd.DataFrame] = {}
        tail_packets: dict[str, dict[str, tuple[int, set[int]]]] = {}
        for strategy, frame in means.items():
            reset = frame.reset_index()
            grouped = reset.groupby("flow_id")["e2e_ms"]
            per_flow[strategy] = pd.DataFrame(
                {
                    "mean": grouped.mean(),
                    "p50": grouped.quantile(0.50),
                    "p95": grouped.quantile(0.95),
                }
            )
            tail_packets[strategy] = {}
            for flow_id, flow_packets in reset.groupby("flow_id"):
                ordered = flow_packets.sort_values(["e2e_ms", "packet_id"], ascending=[False, True])
                top_two = tuple(int(value) for value in ordered["packet_id"].head(2))
                if len(top_two) != 2:
                    raise RuntimeError(f"flow {flow_id} has fewer than two latency samples")
                tail_packets[strategy][str(flow_id)] = (top_two[1], set(top_two))
        common_flow_ids = per_flow["S1"].index.intersection(per_flow["S2"].index)
        row: dict[str, Any] = {
            "block_id": block.block_id,
            "target_rtt_ms": float(block.target_rtt_ms),
            "measured_rtt_ms": float(block.measured_rtt_ms),
            "seed": int(block.seed),
            "matched_flows": len(flow_ids),
            "matched_packets": len(common_packets),
            "flow_p95_gap_ms": float(block.median_flow_p95_latency_gap_ms),
            "flow_mean_gap_ms": float(
                (
                    per_flow["S1"].loc[common_flow_ids, "mean"]
                    - per_flow["S2"].loc[common_flow_ids, "mean"]
                ).median()
            ),
            "flow_p50_gap_ms": float(
                (
                    per_flow["S1"].loc[common_flow_ids, "p50"]
                    - per_flow["S2"].loc[common_flow_ids, "p50"]
                ).median()
            ),
            "same_second_highest_packet_fraction": float(
                np.mean(
                    [
                        tail_packets["S1"][str(flow_id)][0]
                        == tail_packets["S2"][str(flow_id)][0]
                        for flow_id in common_flow_ids
                    ]
                )
            ),
            "top_two_packet_overlap_fraction": float(
                np.mean(
                    [
                        bool(
                            tail_packets["S1"][str(flow_id)][1]
                            & tail_packets["S2"][str(flow_id)][1]
                        )
                        for flow_id in common_flow_ids
                    ]
                )
            ),
            "configured_extra_crossing_ms": float(block.target_rtt_ms) / 2.0,
        }
        recomputed_flow_p95_gap = float(
            (
                per_flow["S1"].loc[common_flow_ids, "p95"]
                - per_flow["S2"].loc[common_flow_ids, "p95"]
            ).median()
        )
        if not np.isclose(recomputed_flow_p95_gap, row["flow_p95_gap_ms"], atol=1e-9):
            raise RuntimeError(f"p95 mismatch in {block.block_id}")
        for component in (
            "gateway_path_ms",
            "nf2_total_ms",
            "nf_queue_ms",
            "nf_processing_ms",
            "non_gateway_ms",
            "residual_ms",
        ):
            flow_p95 = {
                strategy: frame.reset_index().groupby("flow_id")[component].quantile(0.95)
                for strategy, frame in means.items()
            }
            row[f"flow_p95_{component}_gap"] = float(
                (
                    flow_p95["S1"].loc[common_flow_ids]
                    - flow_p95["S2"].loc[common_flow_ids]
                ).median()
            )
        for component in COMPONENTS:
            row[f"s1_{component}"] = float(means["S1"][component].mean())
            row[f"s2_{component}"] = float(means["S2"][component].mean())
            row[f"{component}_gap"] = row[f"s1_{component}"] - row[f"s2_{component}"]
        if not np.isclose(
            row["e2e_ms_gap"],
            row["gateway_path_ms_gap"]
            + row["nf1_total_ms_gap"]
            + row["nf2_total_ms_gap"]
            + row["nf3_total_ms_gap"]
            + row["residual_ms_gap"],
            atol=1e-9,
        ):
            raise RuntimeError(f"non-additive decomposition in {block.block_id}")
        block_rows.append(row)

    blocks = pd.DataFrame(block_rows).sort_values(["target_rtt_ms", "seed"])
    summary_rows: list[dict[str, Any]] = []
    gap_columns = [f"{component}_gap" for component in COMPONENTS]
    for target_rtt, group in blocks.groupby("target_rtt_ms"):
        row = {
            "target_rtt_ms": target_rtt,
            "measured_rtt_ms_mean": group["measured_rtt_ms"].mean(),
            "blocks": len(group),
            "matched_flows": group["matched_flows"].sum(),
            "matched_packets": group["matched_packets"].sum(),
            "configured_extra_crossing_ms": group["configured_extra_crossing_ms"].mean(),
            "flow_p95_gap_ms_mean": group["flow_p95_gap_ms"].mean(),
            "flow_p95_gap_ms_sd": group["flow_p95_gap_ms"].std(ddof=1),
            "flow_mean_gap_ms_mean": group["flow_mean_gap_ms"].mean(),
            "flow_mean_gap_ms_sd": group["flow_mean_gap_ms"].std(ddof=1),
            "flow_p50_gap_ms_mean": group["flow_p50_gap_ms"].mean(),
            "flow_p50_gap_ms_sd": group["flow_p50_gap_ms"].std(ddof=1),
            "same_second_highest_packet_fraction_mean": group[
                "same_second_highest_packet_fraction"
            ].mean(),
            "top_two_packet_overlap_fraction_mean": group[
                "top_two_packet_overlap_fraction"
            ].mean(),
        }
        for column in gap_columns:
            row[f"{column}_mean"] = group[column].mean()
            row[f"{column}_sd"] = group[column].std(ddof=1)
        summary_rows.append(row)
    summary = pd.DataFrame(summary_rows)

    correlations = {
        column: float(blocks["flow_p95_gap_ms"].corr(blocks[column]))
        for column in (
            "e2e_ms_gap",
            "gateway_path_ms_gap",
            "gateway_a_to_b_ms_gap",
            "gateway_b_to_a_ms_gap",
            "nf2_total_ms_gap",
            "nf_processing_ms_gap",
            "nf_queue_ms_gap",
            "residual_ms_gap",
            "non_gateway_ms_gap",
            "measured_rtt_ms",
            "flow_p95_gateway_path_ms_gap",
            "flow_p95_nf2_total_ms_gap",
            "flow_p95_nf_queue_ms_gap",
            "flow_p95_nf_processing_ms_gap",
            "flow_p95_non_gateway_ms_gap",
            "flow_p95_residual_ms_gap",
        )
    }
    for column in (
        "flow_mean_gap_ms",
        "flow_p50_gap_ms",
        "flow_p95_gap_ms",
        "e2e_ms_gap",
        "gateway_path_ms_gap",
        "non_gateway_ms_gap",
    ):
        mean, sd = slope_by_seed(blocks, column)
        correlations[f"{column}_slope_mean"] = mean
        correlations[f"{column}_slope_sd"] = sd
    return blocks, summary, correlations


def write_report(
    path: Path,
    blocks: pd.DataFrame,
    summary: pd.DataFrame,
    diagnostics: dict[str, float],
) -> None:
    lines = [
        "# Exploratory diagnosis: 31-second matched-flow latency",
        "",
        "This post-collection diagnostic explains the published 958-flow descriptive subset. "
        "It does not replace the frozen primary analysis.",
        "",
        "## What was measured",
        "",
        "For every already-matched path-B packet, gateway-path time is measured from each "
        "gateway receipt to the destination NF's recorded arrival. NF time is measured from "
        "NF arrival through processing completion. The residual contains dispatchers, local "
        "UDP hops, NF forwarding after processing, and final receiver delivery. Packet-mean "
        "components add exactly to packet-mean end-to-end latency; the published per-flow p95 "
        "statistic is kept separate because percentiles are not additive.",
        "",
        "## RTT-level results",
        "",
        "| Nominal RTT (ms) | Measured floor (ms) | Expected extra S1 crossing (ms) | "
        "Observed extra B-to-A crossing (ms) | Same-direction A-to-B run gap (ms) | "
        "Observed gateway-path gap (ms) | Non-gateway gap (ms) | End-to-end mean gap (ms) | "
        "Flow-mean gap (ms) | Flow-p50 gap (ms) | Published flow-p95 gap (ms) |",
        "|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in summary.itertuples(index=False):
        lines.append(
            f"| {row.target_rtt_ms:.1f} | {row.measured_rtt_ms_mean:.3f} | "
            f"{row.configured_extra_crossing_ms:.3f} | {row.gateway_b_to_a_ms_gap_mean:.3f} | "
            f"{row.gateway_a_to_b_ms_gap_mean:.3f} | {row.gateway_path_ms_gap_mean:.3f} | "
            f"{row.non_gateway_ms_gap_mean:.3f} | {row.e2e_ms_gap_mean:.3f} | "
            f"{row.flow_mean_gap_ms_mean:.3f} | {row.flow_p50_gap_ms_mean:.3f} | "
            f"{row.flow_p95_gap_ms_mean:.3f} |"
        )
    lines.extend(
        [
            "",
            "Values are means across five seed blocks at each RTT. Positive gaps mean S1 was "
            "slower than S2.",
            "",
            "## Diagnostic result",
            "",
            f"Across the 15 blocks, the published flow-p95 gap correlated {diagnostics['gateway_path_ms_gap']:.3f} "
            "with the measured gateway-path gap but "
            f"{diagnostics['non_gateway_ms_gap']:.3f} with the non-gateway gap. Its correlation "
            f"with measured RTT was {diagnostics['measured_rtt_ms']:.3f}. The mean within-seed "
            f"RTT slope was {diagnostics['flow_p95_gap_ms_slope_mean']:.3f} ms/ms "
            f"(sample SD {diagnostics['flow_p95_gap_ms_slope_sd']:.3f}), while the gateway-path "
            f"gap slope was {diagnostics['gateway_path_ms_gap_slope_mean']:.3f} ms/ms "
            f"(sample SD {diagnostics['gateway_path_ms_gap_slope_sd']:.3f}).",
            "",
            "The extra S1 crossing is real and its configured cost increases with RTT, but the "
            "increment is only one one-way delay. The matched end-to-end statistic also includes "
            "independent-run NF queueing/processing and local scheduling variation. Those "
            "non-gateway differences are larger and change direction across seeds, so they mask "
            "the small monotonic crossing term in this RTT range. Per-flow p95 further emphasizes "
            "rare scheduling/queueing spikes. This supports a bounded finding of insufficient "
            "signal-to-noise and RTT range, not a claim that the second crossing has no cost.",
            "",
            "A stronger diagnostic is that the paired per-flow p50 gap rises monotonically from "
            f"{summary.iloc[0]['flow_p50_gap_ms_mean']:.3f} to "
            f"{summary.iloc[1]['flow_p50_gap_ms_mean']:.3f} to "
            f"{summary.iloc[2]['flow_p50_gap_ms_mean']:.3f} ms. Its mean within-seed slope is "
            f"{diagnostics['flow_p50_gap_ms_slope_mean']:.3f} ms/ms (sample SD "
            f"{diagnostics['flow_p50_gap_ms_slope_sd']:.3f}). In contrast, the p95-driving "
            "second-highest packet is the same packet in S1 and S2 for only "
            f"{100 * summary['same_second_highest_packet_fraction_mean'].min():.1f}--"
            f"{100 * summary['same_second_highest_packet_fraction_mean'].max():.1f}% of flows; "
            "even the top-two packet sets overlap in only "
            f"{100 * summary['top_two_packet_overlap_fraction_mean'].min():.1f}--"
            f"{100 * summary['top_two_packet_overlap_fraction_mean'].max():.1f}%. This shows that "
            "the two strategies' p95 values usually come from different tail events. Across "
            "blocks, the overall p95 gap correlates more strongly with the p95 non-gateway gap "
            f"({diagnostics['flow_p95_non_gateway_ms_gap']:.3f}) than with the p95 gateway-path "
            f"gap ({diagnostics['flow_p95_gateway_path_ms_gap']:.3f}).",
            "",
            "Because these are post-collection diagnostics, they should be reported as an "
            "explanation of the unresolved tail-latency result, not as a replacement primary "
            "endpoint or a new confirmatory test.",
            "",
            "## Reproduction",
            "",
            "```text",
            "python analysis/diagnose_h2_crossings.py",
            "```",
        ]
    )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--matrix-root", type=Path, default=Path("results/phase4-main-r2")
    )
    parser.add_argument("--output-dir", type=Path, default=Path("analysis/derived"))
    args = parser.parse_args()
    blocks, summary, diagnostics = analyze(args.matrix_root)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    blocks.to_csv(args.output_dir / "h2_crossing_diagnosis_blocks.csv", index=False)
    summary.to_csv(args.output_dir / "h2_crossing_diagnosis_summary.csv", index=False)
    (args.output_dir / "h2_crossing_diagnosis_diagnostics.json").write_text(
        json.dumps(diagnostics, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    write_report(
        Path("analysis/h2_crossing_diagnosis.md"), blocks, summary, diagnostics
    )
    print(summary.to_string(index=False))
    print(json.dumps(diagnostics, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

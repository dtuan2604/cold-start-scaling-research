"""Prepare, pilot, execute, resume, and inspect the Phase 4 experiment matrix."""

from __future__ import annotations

import argparse
from collections import Counter
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Iterator


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from controller.phase4 import (  # noqa: E402
    IMAGE_NAMES,
    MATRIX_SEED,
    Phase4Error,
    Phase4Trial,
    atomic_json,
    host_identity,
    image_identities,
    initial_matrix_state,
    load_accepted_calibration,
    matrix_manifest,
    sha256_file,
    source_identity,
)


DEFAULT_CALIBRATION = ROOT / "results" / "phase3-calibration" / "state.json"
MATRIX_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]{0,47}$")
IMAGE_ARCHIVE_NAME = "prepared-images.tar"
IMAGE_ARCHIVE_CHECKSUM_NAME = f"{IMAGE_ARCHIVE_NAME}.sha256"


def matrix_root(matrix_id: str) -> Path:
    if not MATRIX_ID_PATTERN.fullmatch(matrix_id):
        raise Phase4Error("matrix ID must be 1-48 lowercase letters, digits, or hyphens")
    return ROOT / "results" / matrix_id


def load_matrix(directory: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    manifest_path = directory / "matrix_manifest.json"
    state_path = directory / "matrix_state.json"
    if not manifest_path.exists() or not state_path.exists():
        raise Phase4Error(f"matrix is not prepared: {directory}")
    return (
        json.loads(manifest_path.read_text(encoding="utf-8")),
        json.loads(state_path.read_text(encoding="utf-8")),
    )


def save_state(directory: Path, state: dict[str, Any]) -> None:
    state["updated_at_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    atomic_json(directory / "matrix_state.json", state)


def log_runner(directory: Path, event: str, **fields: Any) -> None:
    record = {
        "event": event,
        "host_mono_ns": time.monotonic_ns(),
        "wall_time_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        **fields,
    }
    with (directory / "runner.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, separators=(",", ":"), sort_keys=True) + "\n")


@contextmanager
def matrix_lock(directory: Path) -> Iterator[None]:
    path = directory / "matrix.lock"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+", encoding="utf-8") as handle:
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Phase4Error("another Phase 4 runner holds the matrix lock") from exc
        handle.seek(0)
        handle.truncate()
        handle.write(json.dumps({"pid": os.getpid(), "started_at": time.time()}) + "\n")
        handle.flush()
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _build_images() -> None:
    subprocess.run(
        [
            "docker", "compose", "-f", "compose.yaml",
            "--profile", "phase3", "--profile", "phase4", "--profile", "replicas",
            "build",
        ],
        cwd=ROOT,
        check=True,
        timeout=900,
        env={**os.environ, "BUILDX_NO_DEFAULT_ATTESTATIONS": "1"},
    )


def _atomic_text(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        "w", encoding="utf-8", dir=path.parent, delete=False
    ) as handle:
        handle.write(value)
        temporary = Path(handle.name)
    temporary.replace(path)


def _archive_images(directory: Path, images: dict[str, str]) -> dict[str, Any]:
    if set(images) != set(IMAGE_NAMES):
        raise Phase4Error("prepared image set does not match the Phase 4 image contract")
    archive = directory / IMAGE_ARCHIVE_NAME
    checksum_file = directory / IMAGE_ARCHIVE_CHECKSUM_NAME
    with tempfile.NamedTemporaryFile(
        dir=directory, prefix=f".{IMAGE_ARCHIVE_NAME}.", delete=False
    ) as handle:
        temporary = Path(handle.name)
    try:
        subprocess.run(
            ["docker", "image", "save", "--output", str(temporary), *IMAGE_NAMES],
            cwd=ROOT,
            check=True,
            timeout=900,
        )
        size_bytes = temporary.stat().st_size
        if size_bytes <= 0:
            raise Phase4Error("Docker produced an empty prepared-image archive")
        checksum = sha256_file(temporary)
        temporary.replace(archive)
        _atomic_text(checksum_file, f"{checksum}  {IMAGE_ARCHIVE_NAME}\n")
    except Exception:
        temporary.unlink(missing_ok=True)
        archive.unlink(missing_ok=True)
        checksum_file.unlink(missing_ok=True)
        raise
    return {
        "schema_version": 1,
        "path": IMAGE_ARCHIVE_NAME,
        "checksum_path": IMAGE_ARCHIVE_CHECKSUM_NAME,
        "sha256": checksum,
        "size_bytes": size_bytes,
        "images": dict(sorted(images.items())),
        "created_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def _archive_path(directory: Path, metadata: dict[str, Any]) -> Path:
    relative = metadata.get("path")
    if not isinstance(relative, str) or not relative or Path(relative).name != relative:
        raise Phase4Error("matrix image archive path is invalid")
    return directory / relative


def restore_images(args: argparse.Namespace) -> None:
    directory = matrix_root(args.matrix_id)
    with matrix_lock(directory):
        manifest, _state = load_matrix(directory)
        metadata = manifest.get("image_archive")
        if not isinstance(metadata, dict):
            raise Phase4Error("matrix has no prepared-image archive")
        archive = _archive_path(directory, metadata)
        if not archive.is_file():
            raise Phase4Error(f"prepared-image archive is missing: {archive}")
        if archive.stat().st_size != metadata.get("size_bytes"):
            raise Phase4Error("prepared-image archive size does not match its manifest")
        if sha256_file(archive) != metadata.get("sha256"):
            raise Phase4Error("prepared-image archive checksum does not match its manifest")
        subprocess.run(
            ["docker", "image", "load", "--input", str(archive)],
            cwd=ROOT,
            check=True,
            timeout=900,
        )
        restored = image_identities(ROOT)
        if restored != manifest["images"]:
            raise Phase4Error("restored Docker image identities do not match the matrix")
        log_runner(directory, "images_restored", archive_sha256=metadata["sha256"])
        print(json.dumps({
            "matrix_id": args.matrix_id,
            "status": "restored",
            "archive": str(archive),
            "images": restored,
        }, indent=2, sort_keys=True))


def prepare(args: argparse.Namespace) -> None:
    directory = matrix_root(args.matrix_id)
    existing = [] if not directory.exists() else [
        path for path in directory.iterdir() if path.name != "matrix.lock"
    ]
    if existing:
        raise Phase4Error(f"refusing to overwrite existing matrix directory: {directory}")
    directory.mkdir(parents=True, exist_ok=True)
    with matrix_lock(directory):
        calibration = load_accepted_calibration(args.calibration)
        subprocess.run(
            [
                "docker", "compose", "-f", "compose.yaml", "--profile", "phase3",
                "--profile", "phase4", "--profile", "replicas", "config", "--quiet",
            ],
            cwd=ROOT,
            check=True,
            timeout=60,
        )
        _build_images()
        source = source_identity(ROOT)
        host = host_identity(ROOT)
        images = image_identities(ROOT)
        image_archive = _archive_images(directory, images)
        manifest = matrix_manifest(
            matrix_id=args.matrix_id,
            calibration=calibration,
            source=source,
            host=host,
            images=images,
            matrix_seed=args.matrix_seed,
        )
        manifest["image_archive"] = image_archive
        atomic_json(directory / "matrix_manifest.json", manifest)
        save_state(directory, initial_matrix_state(manifest))
        log_runner(directory, "matrix_prepared", condition_count=len(manifest["conditions"]))
        print(json.dumps({
            "matrix": str(directory),
            "conditions": 180,
            "blocks": 60,
            "image_archive": str(directory / IMAGE_ARCHIVE_NAME),
            "image_archive_sha256": image_archive["sha256"],
            "image_archive_size_bytes": image_archive["size_bytes"],
        }, indent=2))


def verify_environment(manifest: dict[str, Any]) -> None:
    current_source = source_identity(ROOT)
    if current_source["source_sha256"] != manifest["source"]["source_sha256"]:
        raise Phase4Error("source fingerprint changed since prepare; create a new matrix")
    try:
        current_images = image_identities(ROOT)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        raise Phase4Error(
            "Docker image verification failed; restore this matrix's archived images "
            f"with: python3 scripts/run_matrix.py restore-images --matrix-id {manifest['matrix_id']}"
        ) from exc
    if current_images != manifest["images"]:
        raise Phase4Error(
            "Docker image identities changed since prepare; restore this matrix's archived "
            f"images with: python3 scripts/run_matrix.py restore-images --matrix-id {manifest['matrix_id']}"
        )


def _attempt_record(attempt: int, directory: Path, status: str, reason: str | None = None) -> dict[str, Any]:
    return {
        "attempt": attempt,
        "directory": str(directory),
        "status": status,
        "reason": reason,
        "started_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def _execute_condition(
    *,
    matrix_directory: Path,
    manifest: dict[str, Any],
    state: dict[str, Any],
    condition: dict[str, Any],
    pilot: bool = False,
) -> str:
    if pilot:
        condition_state = state.setdefault("pilot_conditions", {}).setdefault(
            condition["condition_id"], {"status": "planned", "attempts": []}
        )
        base = matrix_directory / "pilot" / condition["condition_id"]
    else:
        condition_state = state["conditions"][condition["condition_id"]]
        base = matrix_directory / "conditions" / condition["condition_id"]
    attempt = len(condition_state["attempts"]) + 1
    attempt_dir = base / f"attempt-{attempt:02d}"
    reason = condition_state.pop("retry_reason", None)
    attempt_record = _attempt_record(attempt, attempt_dir, "running", reason)
    condition_state["status"] = "running"
    condition_state["attempts"].append(attempt_record)
    save_state(matrix_directory, state)
    log_runner(
        matrix_directory,
        "condition_started",
        condition_id=condition["condition_id"],
        attempt=attempt,
        pilot=pilot,
    )
    try:
        trial = Phase4Trial(
            root=ROOT,
            condition=condition,
            calibration=manifest["calibration"],
            attempt_dir=attempt_dir,
            attempt=attempt,
            matrix_id=manifest["matrix_id"],
            source=manifest["source"],
            images=manifest["images"],
        )
        result = trial.run()
    except KeyboardInterrupt:
        status = "interrupted"
        condition_state["status"] = status
        attempt_record["status"] = status
        attempt_record["finished_at_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        save_state(matrix_directory, state)
        log_runner(matrix_directory, "condition_interrupted", condition_id=condition["condition_id"])
        raise
    except Exception as exc:
        status = "failed"
        condition_state["status"] = status
        attempt_record.update(
            status=status,
            finished_at_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            error_type=type(exc).__name__,
            error=str(exc),
        )
        save_state(matrix_directory, state)
        log_runner(
            matrix_directory,
            "condition_failed",
            condition_id=condition["condition_id"],
            error_type=type(exc).__name__,
            error=str(exc),
        )
        raise
    status = result.status
    condition_state["status"] = status
    attempt_record.update(
        status=status,
        finished_at_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        validation_errors=result.validation.get("validation_errors", []),
    )
    save_state(matrix_directory, state)
    log_runner(
        matrix_directory,
        "condition_finished",
        condition_id=condition["condition_id"],
        status=status,
        pilot=pilot,
    )
    return status


def _pilot_conditions(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    matches = [
        item for item in manifest["conditions"]
        if item["trace"]["burst_duration_s"] == 4.0
        and item["trace"]["seed"] == 31001
        and item["target_rtt_ms"] == 2.0
    ]
    by_strategy = {item["strategy"]: dict(item) for item in matches}
    result = []
    for strategy in ("S0", "S1", "S2"):
        condition = by_strategy[strategy]
        condition["condition_id"] = f"pilot-d4-s31001-rtt2-{strategy.lower()}"
        condition["block_id"] = "pilot-d4-s31001-rtt2"
        result.append(condition)
    return result


def pilot(args: argparse.Namespace) -> None:
    directory = matrix_root(args.matrix_id)
    with matrix_lock(directory):
        manifest, state = load_matrix(directory)
        verify_environment(manifest)
        if state.get("pilot_status") == "passed":
            print(json.dumps({"pilot_status": "passed", "message": "already complete"}, indent=2))
            return
        state["pilot_status"] = "running"
        save_state(directory, state)
        for condition in _pilot_conditions(manifest):
            condition_state = state.setdefault("pilot_conditions", {}).setdefault(
                condition["condition_id"], {"status": "planned", "attempts": []}
            )
            if condition_state["status"] == "complete":
                continue
            if condition_state["status"] in {"failed", "invalid"} and "retry_reason" not in condition_state:
                state["pilot_status"] = "failed"
                save_state(directory, state)
                raise Phase4Error(
                    f"{condition['condition_id']} is {condition_state['status']}; "
                    "use retry with a documented reason"
                )
            if condition_state["status"] in {"interrupted", "running"}:
                condition_state["retry_reason"] = "automatic recovery after interrupted pilot"
            try:
                status = _execute_condition(
                    matrix_directory=directory,
                    manifest=manifest,
                    state=state,
                    condition=condition,
                    pilot=True,
                )
            except Exception:
                state["pilot_status"] = "failed"
                save_state(directory, state)
                raise
            if status != "complete":
                state["pilot_status"] = "failed"
                save_state(directory, state)
                raise Phase4Error(f"pilot condition {condition['condition_id']} is {status}")
        pilot_dirs = [Path(item["directory"]) for value in state["pilot_conditions"].values() for item in value["attempts"]]
        pilot_bytes = sum(
            path.stat().st_size for directory_path in pilot_dirs
            for path in directory_path.rglob("*") if path.is_file()
        )
        pilot_packets = sum(item["trace"]["packet_count"] for item in _pilot_conditions(manifest))
        bytes_per_packet = pilot_bytes / max(1, pilot_packets)
        remaining_packets = sum(item["trace"]["packet_count"] for item in manifest["conditions"])
        estimated = int(bytes_per_packet * remaining_packets * 2 + 5 * 1024**3)
        free = shutil.disk_usage(directory).free
        state["pilot_status"] = "passed"
        state["storage_estimate"] = {
            "pilot_bytes": pilot_bytes,
            "bytes_per_offered_packet": bytes_per_packet,
            "required_free_bytes": estimated,
            "observed_free_bytes": free,
        }
        save_state(directory, state)
        if free < estimated:
            state["pilot_status"] = "failed"
            save_state(directory, state)
            raise Phase4Error(f"insufficient disk: need {estimated}, have {free}")
        print(json.dumps({"pilot_status": "passed", **state["storage_estimate"]}, indent=2))


def run_matrix(args: argparse.Namespace) -> None:
    directory = matrix_root(args.matrix_id)
    with matrix_lock(directory):
        if args.max_blocks is not None and args.max_blocks < 1:
            raise Phase4Error("--max-blocks must be a positive integer")
        manifest, state = load_matrix(directory)
        verify_environment(manifest)
        if state.get("pilot_status") != "passed":
            raise Phase4Error("pilot must pass before the main matrix can run")
        estimate = state.get("storage_estimate", {})
        required = int(estimate.get("required_free_bytes", 0))
        if required and shutil.disk_usage(directory).free < required:
            raise Phase4Error("available disk is below the pilot-derived safety requirement")
        conditions = manifest["conditions"]
        blocks = sorted({item["block_order"] for item in conditions})
        completed_blocks = 0
        for block_order in blocks:
            block_conditions = sorted(
                (item for item in conditions if item["block_order"] == block_order),
                key=lambda item: item["strategy_order"],
            )
            statuses = [state["conditions"][item["condition_id"]]["status"] for item in block_conditions]
            if all(value == "complete" for value in statuses):
                continue
            for condition in block_conditions:
                condition_state = state["conditions"][condition["condition_id"]]
                status = condition_state["status"]
                if status == "complete":
                    continue
                if status in {"failed", "invalid"} and "retry_reason" not in condition_state:
                    raise Phase4Error(
                        f"{condition['condition_id']} is {status}; use retry with a documented reason"
                    )
                if status in {"interrupted", "running"}:
                    condition_state["retry_reason"] = "automatic recovery after interrupted run"
                outcome = _execute_condition(
                    matrix_directory=directory,
                    manifest=manifest,
                    state=state,
                    condition=condition,
                )
                if outcome != "complete":
                    raise Phase4Error(f"{condition['condition_id']} ended {outcome}")
            completed_blocks += 1
            if args.max_blocks is not None and completed_blocks >= args.max_blocks:
                break
        print_status(directory)


def retry(args: argparse.Namespace) -> None:
    directory = matrix_root(args.matrix_id)
    with matrix_lock(directory):
        _manifest, state = load_matrix(directory)
        if len(args.reason.strip()) < 8:
            raise Phase4Error("retry reason must contain at least eight characters")
        collections = (state["conditions"], state.get("pilot_conditions", {}))
        selected = next((items for items in collections if args.condition_id in items), None)
        if selected is None:
            raise Phase4Error("unknown condition ID")
        condition = selected[args.condition_id]
        if condition["status"] not in {"failed", "invalid"}:
            raise Phase4Error("only failed or invalid conditions require explicit retry")
        condition["status"] = "planned"
        condition["retry_reason"] = args.reason.strip()
        if args.condition_id.startswith("pilot-"):
            state["pilot_status"] = "planned"
        save_state(directory, state)
        log_runner(directory, "retry_authorized", condition_id=args.condition_id, reason=args.reason.strip())
        print(json.dumps({"condition_id": args.condition_id, "status": "planned"}, indent=2))


def print_status(directory: Path) -> None:
    _manifest, state = load_matrix(directory)
    counts = Counter(value["status"] for value in state["conditions"].values())
    print(
        json.dumps(
            {
                "matrix_id": state["matrix_id"],
                "pilot_status": state.get("pilot_status"),
                "pilot_conditions": dict(sorted(Counter(
                    value["status"] for value in state.get("pilot_conditions", {}).values()
                ).items())),
                "conditions": dict(sorted(counts.items())),
                "completed": counts["complete"],
                "remaining": 180 - counts["complete"],
                "storage_estimate": state.get("storage_estimate"),
            },
            indent=2,
            sort_keys=True,
        )
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    prepare_parser = subparsers.add_parser("prepare")
    prepare_parser.add_argument("--matrix-id", default="phase4-main")
    prepare_parser.add_argument("--calibration", type=Path, default=DEFAULT_CALIBRATION)
    prepare_parser.add_argument("--matrix-seed", type=int, default=MATRIX_SEED)
    for name in ("pilot", "status"):
        child = subparsers.add_parser(name)
        child.add_argument("--matrix-id", default="phase4-main")
    run_parser = subparsers.add_parser("run")
    run_parser.add_argument("--matrix-id", default="phase4-main")
    run_parser.add_argument("--max-blocks", type=int)
    retry_parser = subparsers.add_parser("retry")
    retry_parser.add_argument("--matrix-id", default="phase4-main")
    retry_parser.add_argument("--condition-id", required=True)
    retry_parser.add_argument("--reason", required=True)
    restore_parser = subparsers.add_parser("restore-images")
    restore_parser.add_argument("--matrix-id", default="phase4-main")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    try:
        if args.command == "prepare":
            prepare(args)
        elif args.command == "pilot":
            pilot(args)
        elif args.command == "run":
            run_matrix(args)
        elif args.command == "retry":
            retry(args)
        elif args.command == "restore-images":
            restore_images(args)
        else:
            print_status(matrix_root(args.matrix_id))
    except (Phase4Error, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        print(f"phase4 runner error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc


if __name__ == "__main__":
    main()

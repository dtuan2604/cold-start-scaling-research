from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from controller.phase4 import IMAGE_NAMES, Phase4Error
from scripts import run_matrix


def _images() -> dict[str, str]:
    return {name: f"sha256:{index:064x}" for index, name in enumerate(IMAGE_NAMES, 1)}


class Phase4ImageArchiveTests(unittest.TestCase):
    def test_build_disables_default_attestations(self) -> None:
        with mock.patch.object(
            run_matrix.subprocess,
            "run",
            return_value=subprocess.CompletedProcess([], 0),
        ) as docker:
            run_matrix._build_images()
        self.assertEqual(
            docker.call_args.kwargs["env"]["BUILDX_NO_DEFAULT_ATTESTATIONS"], "1"
        )

    def test_archive_is_atomic_checksummed_and_complete(self) -> None:
        payload = b"exact prepared Docker image archive"

        def save(command: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            output = Path(command[command.index("--output") + 1])
            output.write_bytes(payload)
            self.assertEqual(tuple(command[-len(IMAGE_NAMES):]), IMAGE_NAMES)
            return subprocess.CompletedProcess(command, 0)

        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(
            run_matrix.subprocess, "run", side_effect=save
        ):
            directory = Path(temporary)
            metadata = run_matrix._archive_images(directory, _images())
            archive = directory / run_matrix.IMAGE_ARCHIVE_NAME
            checksum = directory / run_matrix.IMAGE_ARCHIVE_CHECKSUM_NAME

            self.assertEqual(archive.read_bytes(), payload)
            expected = hashlib.sha256(payload).hexdigest()
            self.assertEqual(metadata["sha256"], expected)
            self.assertEqual(metadata["size_bytes"], len(payload))
            self.assertEqual(checksum.read_text(), f"{expected}  prepared-images.tar\n")
            self.assertEqual(metadata["images"], dict(sorted(_images().items())))

    def test_restore_verifies_archive_before_loading(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            archive = directory / run_matrix.IMAGE_ARCHIVE_NAME
            archive.write_bytes(b"tampered")
            manifest = {
                "matrix_id": "test-matrix",
                "images": _images(),
                "image_archive": {
                    "path": run_matrix.IMAGE_ARCHIVE_NAME,
                    "size_bytes": len(b"tampered"),
                    "sha256": "0" * 64,
                },
            }
            args = argparse.Namespace(matrix_id="test-matrix")
            with (
                mock.patch.object(run_matrix, "matrix_root", return_value=directory),
                mock.patch.object(run_matrix, "load_matrix", return_value=(manifest, {})),
                mock.patch.object(run_matrix.subprocess, "run") as docker,
            ):
                with self.assertRaisesRegex(Phase4Error, "checksum"):
                    run_matrix.restore_images(args)
            docker.assert_not_called()

    def test_restore_loads_and_rechecks_exact_image_ids(self) -> None:
        payload = b"recoverable archive"
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            archive = directory / run_matrix.IMAGE_ARCHIVE_NAME
            archive.write_bytes(payload)
            manifest = {
                "matrix_id": "test-matrix",
                "images": _images(),
                "image_archive": {
                    "path": run_matrix.IMAGE_ARCHIVE_NAME,
                    "size_bytes": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                },
            }
            args = argparse.Namespace(matrix_id="test-matrix")
            with (
                mock.patch.object(run_matrix, "matrix_root", return_value=directory),
                mock.patch.object(run_matrix, "load_matrix", return_value=(manifest, {})),
                mock.patch.object(run_matrix, "image_identities", return_value=_images()),
                mock.patch.object(run_matrix, "log_runner"),
                mock.patch.object(
                    run_matrix.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], 0),
                ) as docker,
                mock.patch("builtins.print"),
            ):
                run_matrix.restore_images(args)

            command = docker.call_args.args[0]
            self.assertEqual(command[:3], ["docker", "image", "load"])
            self.assertEqual(Path(command[-1]), archive)


if __name__ == "__main__":
    unittest.main()

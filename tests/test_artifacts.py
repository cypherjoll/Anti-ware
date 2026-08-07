"""Hostile-container and iTunes backup adapter tests."""

from __future__ import annotations

import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import unittest
import zipfile

from antiware_ios.artifacts import ArtifactReadError, ArtifactReader
from antiware_ios.models import ScanLimits

from tests.helpers import create_itunes_backup, mark_backup_encrypted


class ArtifactReaderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def _read_zip(
        self, path: Path, limits: ScanLimits | None = None
    ) -> tuple[list[str], ArtifactReader]:
        reader = ArtifactReader(path, limits or ScanLimits())
        artifacts = list(reader.iter_artifacts())
        return [artifact.logical_path for artifact in artifacts], reader

    def test_zip_traversal_and_absolute_members_are_skipped(self) -> None:
        archive = self.root / "traversal.zip"
        with zipfile.ZipFile(archive, "w") as handle:
            handle.writestr("safe/log.txt", "synthetic safe data")
            handle.writestr("../outside.txt", "must not escape")
            handle.writestr("/absolute.txt", "must not be absolute")
            handle.writestr("C:\\drive.txt", "must not be drive qualified")

        paths, reader = self._read_zip(archive)

        self.assertEqual(paths, ["safe/log.txt"])
        self.assertEqual(
            [warning.code for warning in reader.warnings].count(
                "unsafe-archive-path"
            ),
            3,
        )
        self.assertFalse((self.root / "outside.txt").exists())

    def test_zip_symlink_member_is_never_opened(self) -> None:
        archive = self.root / "symlink.zip"
        link = zipfile.ZipInfo("linked.log")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        with zipfile.ZipFile(archive, "w") as handle:
            handle.writestr(link, "target.log")
            handle.writestr("ordinary.log", "synthetic ordinary data")

        paths, reader = self._read_zip(archive)

        self.assertEqual(paths, ["ordinary.log"])
        self.assertIn("archive-link-skipped", [item.code for item in reader.warnings])

    def test_zip_compression_ratio_limit_skips_bomb_like_member(self) -> None:
        archive = self.root / "ratio.zip"
        with zipfile.ZipFile(
            archive, "w", compression=zipfile.ZIP_DEFLATED
        ) as handle:
            handle.writestr("repetitive.log", b"A" * 16_384)

        paths, reader = self._read_zip(
            archive,
            ScanLimits(max_compression_ratio=2.0),
        )

        self.assertEqual(paths, [])
        self.assertIn("compression-ratio", [item.code for item in reader.warnings])

    def test_zip_declared_uncompressed_and_member_count_limits_fail_closed(self) -> None:
        archive = self.root / "limits.zip"
        with zipfile.ZipFile(archive, "w") as handle:
            handle.writestr("one.log", b"12345678")
            handle.writestr("two.log", b"abcdefgh")

        with self.assertRaisesRegex(ArtifactReadError, "uncompressed size"):
            list(
                ArtifactReader(
                    archive,
                    ScanLimits(max_archive_uncompressed_bytes=10),
                ).iter_artifacts()
            )
        with self.assertRaisesRegex(ArtifactReadError, "2 members"):
            list(
                ArtifactReader(
                    archive,
                    ScanLimits(max_archive_members=1),
                ).iter_artifacts()
            )

    def test_directory_symlink_is_skipped_and_not_followed(self) -> None:
        input_root = self.root / "input"
        outside = self.root / "outside"
        input_root.mkdir()
        outside.mkdir()
        (input_root / "ordinary.log").write_text("ordinary", encoding="utf-8")
        (outside / "private.log").write_text(
            "host=outside-only.test", encoding="utf-8"
        )
        link = input_root / "jump"
        try:
            os.symlink(outside, link, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"directory symlinks unavailable: {type(exc).__name__}")

        reader = ArtifactReader(input_root, ScanLimits())
        artifacts = list(reader.iter_artifacts())

        self.assertEqual([item.logical_path for item in artifacts], ["ordinary.log"])
        self.assertIn("link-skipped", [item.code for item in reader.warnings])
        self.assertNotIn(b"outside-only.test", [item.data for item in artifacts])

    def test_manifest_db_maps_file_id_to_logical_backup_path(self) -> None:
        backup = self.root / "backup"
        file_id, logical_path = create_itunes_backup(
            backup,
            content=b"synthetic mapped content",
        )

        reader = ArtifactReader(backup, ScanLimits())
        artifacts = list(reader.iter_artifacts())

        self.assertEqual(reader.target_type, "itunes_backup")
        self.assertEqual(len(artifacts), 1)
        artifact = artifacts[0]
        self.assertEqual(artifact.logical_path, logical_path)
        self.assertEqual(artifact.kind, "log")
        self.assertEqual(artifact.data, b"synthetic mapped content")
        self.assertEqual(artifact.metadata["file_id"], file_id)
        self.assertEqual(artifact.metadata["domain"], "HomeDomain")

    def test_encrypted_itunes_backup_is_explicitly_rejected(self) -> None:
        backup = self.root / "encrypted-backup"
        create_itunes_backup(backup)
        mark_backup_encrypted(backup)

        with self.assertRaisesRegex(ArtifactReadError, "encrypted .* backups"):
            list(ArtifactReader(backup, ScanLimits()).iter_artifacts())

    def test_manifest_files_view_is_rejected(self) -> None:
        backup = self.root / "view-backup"
        backup.mkdir()
        connection = sqlite3.connect(backup / "Manifest.db")
        try:
            connection.execute(
                "CREATE TABLE backing "
                "(fileID TEXT, domain TEXT, relativePath TEXT, flags INTEGER)"
            )
            connection.execute(
                "CREATE VIEW Files AS "
                "SELECT fileID, domain, relativePath, flags FROM backing"
            )
            connection.commit()
        finally:
            connection.close()

        with self.assertRaisesRegex(ArtifactReadError, "ordinary table"):
            list(ArtifactReader(backup, ScanLimits()).iter_artifacts())

    def test_manifest_database_has_an_independent_byte_cap(self) -> None:
        backup = self.root / "large-manifest-backup"
        create_itunes_backup(backup)
        manifest_size = (backup / "Manifest.db").stat().st_size
        self.assertGreater(manifest_size, 128)

        with self.assertRaisesRegex(
            ArtifactReadError, "Manifest.db exceeds the 128-byte safety limit"
        ):
            list(
                ArtifactReader(
                    backup,
                    ScanLimits(max_manifest_bytes=128),
                ).iter_artifacts()
            )

    def test_manifest_plist_is_preflighted_before_encryption_marker_parse(self) -> None:
        backup = self.root / "deep-manifest-backup"
        create_itunes_backup(backup)
        deep_xml = (
            b'<?xml version="1.0"?><plist version="1.0">'
            + b"<array>" * 20
            + b"</array>" * 20
            + b"</plist>"
        )
        (backup / "Manifest.plist").write_bytes(deep_xml)
        reader = ArtifactReader(backup, ScanLimits(max_json_depth=4))

        list(reader.iter_artifacts())

        self.assertIn(
            "manifest-plist-invalid", [warning.code for warning in reader.warnings]
        )


if __name__ == "__main__":
    unittest.main()

"""Read-only, resource-bounded artifact discovery for local iOS evidence."""

from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import struct
import sqlite3
import stat
import tempfile
from typing import BinaryIO, Iterator
import zipfile
from xml.parsers import expat

from .models import Artifact, ScanLimits, ScanStats, ScanWarning


class ArtifactReadError(RuntimeError):
    """Raised when the requested target itself cannot be scanned safely."""


class ArtifactReader:
    """Discover artifacts without modifying, extracting, or following links."""

    def __init__(self, target: str | Path, limits: ScanLimits, stats: ScanStats | None = None) -> None:
        self.target = Path(target)
        self.limits = limits
        self.stats = stats if stats is not None else ScanStats()
        self.warnings: list[ScanWarning] = []
        self.target_type = "unknown"
        self._total_bytes = 0
        self._limit_warned = False
        self._warning_limit_reached = False

    def iter_artifacts(self) -> Iterator[Artifact]:
        """Yield bounded in-memory artifacts from the selected target."""

        if not self.target.exists():
            raise ArtifactReadError(f"target does not exist: {self.target}")
        if _is_link_or_reparse(self.target):
            raise ArtifactReadError("the scan target cannot be a symlink or reparse point")
        if self.target.is_dir():
            manifest = self.target / "Manifest.db"
            if manifest.is_file() and not _is_link_or_reparse(manifest):
                self.target_type = "itunes_backup"
                yield from self._itunes_backup(self.target, manifest)
            else:
                self.target_type = "directory"
                yield from self._directory(self.target)
            return
        if not self.target.is_file():
            raise ArtifactReadError("target is not a regular file or directory")
        if self.target.suffix.lower() == ".zip":
            self.target_type = "zip"
            yield from self._zip(self.target)
        else:
            self.target_type = "mvt_json" if self.target.suffix.lower() == ".json" else "file"
            if not self._may_discover(self.target.name):
                return
            artifact = self._artifact_from_path(self.target, self.target.name, self.target_type)
            if artifact is not None:
                yield artifact

    def _directory(self, root: Path) -> Iterator[Artifact]:
        stack = [root]
        while stack:
            directory = stack.pop()
            if directory != root and (
                _has_link_component(directory, root)
                or not _resolved_within_root(directory, root)
            ):
                self._skip("directory-escape", "unsafe directory path skipped", _relative(directory, root))
                continue
            try:
                entries = sorted(os.scandir(directory), key=lambda item: item.name.lower(), reverse=True)
            except OSError as exc:
                self._warn("directory-unreadable", f"directory could not be read: {exc.__class__.__name__}", _relative(directory, root))
                continue
            for entry in entries:
                path = Path(entry.path)
                logical = _relative(path, root)
                if _is_link_or_reparse(path):
                    self._skip("link-skipped", "symlink or reparse point skipped", logical)
                    continue
                try:
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(path)
                    elif entry.is_file(follow_symlinks=False):
                        if _has_link_component(path, root) or not _resolved_within_root(path, root):
                            self._skip("file-escape", "unsafe file path skipped", logical)
                            continue
                        if not self._may_discover(logical):
                            return
                        artifact = self._artifact_from_path(path, logical, "filesystem")
                        if artifact is not None:
                            yield artifact
                    else:
                        self._skip("special-file-skipped", "non-regular file skipped", logical)
                except OSError as exc:
                    self._skip("artifact-unreadable", f"artifact could not be inspected: {exc.__class__.__name__}", logical)

    def _zip(self, path: Path) -> Iterator[Artifact]:
        try:
            with _open_regular(path) as handle:
                _zip_preflight(handle, self.limits)
                handle.seek(0)
                archive = zipfile.ZipFile(handle)
                try:
                    yield from self._zip_members(archive)
                finally:
                    archive.close()
        except ArtifactReadError:
            raise
        except (OSError, ValueError, zipfile.BadZipFile, zipfile.LargeZipFile) as exc:
            raise ArtifactReadError(f"invalid or unreadable ZIP archive: {exc.__class__.__name__}") from exc

    def _zip_members(self, archive: zipfile.ZipFile) -> Iterator[Artifact]:
        members = archive.infolist()
        if len(members) > self.limits.max_archive_members:
            raise ArtifactReadError(
                f"archive has {len(members)} members; limit is {self.limits.max_archive_members}"
            )
        declared_total = sum(member.file_size for member in members)
        if declared_total > self.limits.max_archive_uncompressed_bytes:
            raise ArtifactReadError("archive declared uncompressed size exceeds safety limit")
        for member in members:
            if member.is_dir():
                continue
            self.stats.archive_members += 1
            logical = member.filename.replace("\\", "/")
            if not _safe_archive_name(logical):
                self._skip("unsafe-archive-path", "unsafe archive member path skipped", logical[:256])
                continue
            mode = (member.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode):
                self._skip("archive-link-skipped", "archive symlink skipped", logical)
                continue
            if member.flag_bits & 0x1:
                self._skip("encrypted-member", "encrypted archive member skipped", logical)
                continue
            ratio = member.file_size / max(1, member.compress_size)
            if ratio > self.limits.max_compression_ratio:
                self._skip("compression-ratio", "archive member exceeds compression-ratio limit", logical)
                continue
            if member.file_size > self.limits.max_file_bytes:
                self._skip("file-size-limit", "archive member exceeds per-file limit", logical)
                continue
            if not self._may_discover(logical):
                return
            if self._total_bytes + member.file_size > self.limits.max_total_bytes:
                self._skip("total-size-limit", "total byte limit reached", logical)
                return
            try:
                with archive.open(member, "r") as stream:
                    data = _limited_read(stream, self.limits.max_file_bytes)
            except (OSError, RuntimeError, ValueError, zipfile.BadZipFile) as exc:
                self._skip("archive-read-error", f"archive member could not be read: {exc.__class__.__name__}", logical)
                continue
            self._total_bytes += len(data)
            yield Artifact(logical, _kind(logical), data, "zip", {"compressed_size": member.compress_size})

    def _itunes_backup(self, root: Path, manifest: Path) -> Iterator[Artifact]:
        manifest_plist = root / "Manifest.plist"
        if manifest_plist.is_file() and not _is_link_or_reparse(manifest_plist):
            self.stats.artifacts_discovered += 1
            artifact = self._artifact_from_path(manifest_plist, "Manifest.plist", "itunes-backup")
            if artifact is not None:
                try:
                    _preflight_manifest_plist(artifact.data, self.limits)
                    details = plistlib.loads(artifact.data)
                    if isinstance(details, dict) and bool(details.get("IsEncrypted")):
                        raise ArtifactReadError("encrypted iTunes/Finder backups are not supported")
                except ArtifactReadError:
                    raise
                except (
                    plistlib.InvalidFileException,
                    expat.ExpatError,
                    RecursionError,
                    OverflowError,
                    ValueError,
                    TypeError,
                ):
                    self._warn(
                        "manifest-plist-invalid",
                        "Manifest.plist could not be decoded within safety limits",
                        "Manifest.plist",
                    )
                yield artifact

        remaining = self.limits.max_files - self.stats.artifacts_discovered
        if remaining <= 0:
            self._warn("file-count-limit", "maximum artifact count reached before Manifest.db query")
            return
        try:
            with _staged_regular_file(manifest, self.limits.max_manifest_bytes) as staged:
                manifest_size = staged.stat().st_size
                if self._total_bytes + manifest_size > self.limits.max_total_bytes:
                    raise ArtifactReadError("Manifest.db exceeds the remaining total byte budget")
                self._total_bytes += manifest_size
                self.stats.bytes_scanned += manifest_size
                uri = staged.as_uri() + "?mode=ro&immutable=1"
                connection = sqlite3.connect(uri, uri=True)
                try:
                    _harden_manifest_connection(connection, self.limits)
                    schema_row = connection.execute(
                        "SELECT type FROM sqlite_master WHERE name = 'Files' COLLATE NOCASE"
                    ).fetchone()
                    if schema_row is None or schema_row[0] != "table":
                        raise ArtifactReadError("Manifest.db Files must be an ordinary table")
                    table_info = list(connection.execute("PRAGMA table_xinfo(Files)"))
                    ordinary_columns = {
                        str(row[1])
                        for row in table_info
                        if len(row) >= 7 and int(row[6] or 0) == 0
                    }
                    required = {"fileID", "domain", "relativePath"}
                    if not required.issubset(ordinary_columns):
                        raise ArtifactReadError("Manifest.db does not contain the expected ordinary columns")
                    flags_expr = "flags" if "flags" in ordinary_columns else "1"
                    query = (
                        f"SELECT fileID, domain, relativePath, {flags_expr} FROM Files "
                        "ORDER BY fileID, domain, relativePath LIMIT ?"
                    )  # fixed, validated identifiers only
                    cursor = connection.execute(query, (remaining + 1,))
                    for row_number, (file_id, domain, relative_path, flags) in enumerate(cursor):
                        if row_number >= remaining:
                            self._warn(
                                "file-count-limit",
                                "Manifest.db contains more rows than the remaining artifact budget",
                            )
                            return
                        if (
                            flags not in (None, 1)
                            or not isinstance(file_id, str)
                            or not re.fullmatch(r"[0-9a-fA-F]{40,64}", file_id)
                        ):
                            continue
                        logical = f"{_clean_component(domain)}/{_clean_logical(relative_path)}"
                        if not self._may_discover(logical):
                            return
                        candidates = (root / file_id[:2] / file_id, root / file_id)
                        physical = next((item for item in candidates if item.is_file()), None)
                        if physical is None:
                            self._skip("backup-file-missing", "manifest entry has no local file", logical)
                            continue
                        if (
                            not _resolved_within_root(physical, root)
                            or _has_link_component(physical, root)
                        ):
                            self._skip("backup-link-skipped", "unsafe backup file path skipped", logical)
                            continue
                        artifact = self._artifact_from_path(
                            physical,
                            logical,
                            "itunes-backup",
                            {"domain": _clean_component(domain), "file_id": file_id},
                        )
                        if artifact is not None:
                            yield artifact
                finally:
                    connection.close()
        except ArtifactReadError:
            raise
        except (OSError, ValueError, sqlite3.Error) as exc:
            raise ArtifactReadError(f"Manifest.db query failed safely: {exc.__class__.__name__}") from exc

    def _may_discover(self, logical: str) -> bool:
        if self.stats.artifacts_discovered >= self.limits.max_files:
            if not self._limit_warned:
                self._warn("file-count-limit", "maximum artifact count reached; remaining files were not scanned", logical)
                self._limit_warned = True
            return False
        self.stats.artifacts_discovered += 1
        return True

    def _artifact_from_path(
        self,
        path: Path,
        logical: str,
        source: str,
        metadata: dict[str, object] | None = None,
    ) -> Artifact | None:
        try:
            size = path.lstat().st_size
            if size > self.limits.max_file_bytes:
                self._skip("file-size-limit", "artifact exceeds per-file byte limit", logical)
                return None
            if self._total_bytes + size > self.limits.max_total_bytes:
                self._skip("total-size-limit", "total byte limit reached", logical)
                return None
            with _open_regular(path) as handle:
                data = _limited_read(handle, self.limits.max_file_bytes)
            if self._total_bytes + len(data) > self.limits.max_total_bytes:
                self._skip("total-size-limit", "total byte limit reached", logical)
                return None
            self._total_bytes += len(data)
            return Artifact(logical, _kind(logical), data, source, metadata or {})
        except (OSError, ValueError) as exc:
            self._skip("artifact-read-error", f"artifact could not be read safely: {exc.__class__.__name__}", logical)
            return None

    def _skip(self, code: str, message: str, artifact: str) -> None:
        self.stats.artifacts_skipped += 1
        self._warn(code, message, artifact)

    def _warn(self, code: str, message: str, artifact: str = "") -> None:
        if self._warning_limit_reached:
            return
        if len(self.warnings) >= self.limits.max_warnings - 1:
            self.warnings.append(
                ScanWarning(
                    "warning-limit",
                    "warning budget reached; additional warnings were suppressed",
                )
            )
            self._warning_limit_reached = True
            return
        self.warnings.append(ScanWarning(code, message, artifact))


@contextmanager
def _staged_regular_file(path: Path, limit: int) -> Iterator[Path]:
    """Copy a bounded, stable input file to private temporary storage."""

    temporary_name: str | None = None
    try:
        with _open_regular(path) as source:
            size = os.fstat(source.fileno()).st_size
            if size > limit:
                raise ArtifactReadError(f"Manifest.db exceeds the {limit}-byte safety limit")
            with tempfile.NamedTemporaryFile(prefix="antiware-manifest-", suffix=".db", delete=False) as target:
                temporary_name = target.name
                copied = 0
                while True:
                    chunk = source.read(min(1024 * 1024, limit - copied + 1))
                    if not chunk:
                        break
                    copied += len(chunk)
                    if copied > limit:
                        raise ArtifactReadError("Manifest.db grew beyond its safety limit")
                    target.write(chunk)
                target.flush()
                os.fsync(target.fileno())
        if temporary_name is None:
            raise ArtifactReadError("Manifest.db could not be staged")
        yield Path(temporary_name)
    finally:
        if temporary_name is not None:
            try:
                Path(temporary_name).unlink(missing_ok=True)
            except OSError:
                pass


def _harden_manifest_connection(connection: sqlite3.Connection, limits: ScanLimits) -> None:
    connection.execute("PRAGMA query_only = ON")
    connection.execute("PRAGMA trusted_schema = OFF")
    try:
        connection.enable_load_extension(False)
    except (AttributeError, sqlite3.Error):
        pass
    if hasattr(connection, "setlimit"):
        connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, min(limits.max_file_bytes, 1024 * 1024))
        connection.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, 100_000)
        connection.setlimit(sqlite3.SQLITE_LIMIT_COLUMN, 256)
        connection.setlimit(sqlite3.SQLITE_LIMIT_EXPR_DEPTH, 100)
    remaining = [limits.max_sqlite_vm_steps]

    def progress() -> int:
        remaining[0] -= 1_000
        return 1 if remaining[0] <= 0 else 0

    connection.set_progress_handler(progress, 1_000)


def _preflight_manifest_plist(data: bytes, limits: ScanLimits) -> None:
    """Bound structure before the backup encryption marker is decoded."""

    if data.startswith(b"bplist00"):
        if len(data) < 40:
            raise ValueError("binary plist trailer is missing")
        object_count = int.from_bytes(data[-24:-16], "big")
        if object_count > limits.max_structured_nodes:
            raise ValueError("binary plist object budget exceeded")
        return

    depth = 0
    nodes = 0
    parser = expat.ParserCreate()
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)

    def start_element(_name: str, _attributes: object) -> None:
        nonlocal depth, nodes
        depth += 1
        nodes += 1
        if depth > limits.max_json_depth:
            raise ValueError("Manifest.plist depth limit exceeded")
        if nodes > limits.max_structured_nodes:
            raise ValueError("Manifest.plist node budget exceeded")

    def end_element(_name: str) -> None:
        nonlocal depth
        depth -= 1

    parser.StartElementHandler = start_element
    parser.EndElementHandler = end_element
    parser.ExternalEntityRefHandler = lambda *_args: 0
    parser.Parse(data, True)


def _zip_preflight(stream: BinaryIO, limits: ScanLimits) -> None:
    """Bound ZIP central-directory allocation before ``ZipFile`` parses it."""

    size = os.fstat(stream.fileno()).st_size
    if size > limits.max_archive_bytes:
        raise ArtifactReadError("archive compressed size exceeds safety limit")
    tail_size = min(size, 65_557)
    stream.seek(size - tail_size)
    tail = stream.read(tail_size)
    marker = tail.rfind(b"PK\x05\x06")
    if marker < 0 or len(tail) - marker < 22:
        raise ArtifactReadError("archive end-of-central-directory record is missing")
    (
        _signature,
        disk_number,
        directory_disk,
        entries_on_disk,
        total_entries,
        directory_size,
        directory_offset,
        comment_length,
    ) = struct.unpack_from("<4s4H2LH", tail, marker)
    if any(
        value in (0xFFFF, 0xFFFFFFFF)
        for value in (entries_on_disk, total_entries, directory_size, directory_offset)
    ):
        raise ArtifactReadError("ZIP64 archives are not supported by the bounded v0.1 reader")
    if disk_number != 0 or directory_disk != 0 or entries_on_disk != total_entries:
        raise ArtifactReadError("multi-disk ZIP archives are not supported")
    if total_entries > limits.max_archive_members:
        raise ArtifactReadError(
            f"archive has {total_entries} members; limit is {limits.max_archive_members}"
        )
    if directory_size > limits.max_archive_metadata_bytes:
        raise ArtifactReadError("archive central-directory metadata exceeds safety limit")
    if directory_offset + directory_size > size:
        raise ArtifactReadError("archive central-directory bounds are invalid")
    if marker + 22 + comment_length != len(tail):
        raise ArtifactReadError("archive end record or comment length is inconsistent")


@contextmanager
def _open_regular(path: Path) -> Iterator[BinaryIO]:
    """Open a stable regular file descriptor and refuse link traversal."""

    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or _is_link_or_reparse(path):
        raise ValueError("not a safe regular file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        after = os.fstat(descriptor)
        if not stat.S_ISREG(after.st_mode) or (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            raise ValueError("file changed while being opened")
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            yield handle
    finally:
        os.close(descriptor)


def _limited_read(stream: BinaryIO, limit: int) -> bytes:
    chunks: list[bytes] = []
    remaining = limit + 1
    while remaining:
        chunk = stream.read(min(1024 * 1024, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    data = b"".join(chunks)
    if len(data) > limit:
        raise ValueError("stream exceeded declared byte limit")
    return data


def _is_link_or_reparse(path: Path) -> bool:
    try:
        info = path.lstat()
    except OSError:
        return True
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    attributes = getattr(info, "st_file_attributes", 0)
    return stat.S_ISLNK(info.st_mode) or bool(attributes & reparse)


def _has_link_component(path: Path, root: Path) -> bool:
    current = root
    try:
        relative = path.relative_to(root)
    except ValueError:
        return True
    for part in relative.parts:
        current = current / part
        if _is_link_or_reparse(current):
            return True
    return False


def _resolved_within_root(path: Path, root: Path) -> bool:
    try:
        resolved_path = os.path.normcase(str(path.resolve(strict=True)))
        resolved_root = os.path.normcase(str(root.resolve(strict=True)))
        return os.path.commonpath((resolved_path, resolved_root)) == resolved_root
    except (OSError, ValueError):
        return False


def _safe_archive_name(name: str) -> bool:
    candidate = PurePosixPath(name)
    return bool(name) and not candidate.is_absolute() and ".." not in candidate.parts and not re.match(r"^[A-Za-z]:", name)


def _relative(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix() or "."
    except ValueError:
        return path.name


def _clean_component(value: object) -> str:
    return re.sub(r"[\r\n/\\]+", "_", str(value or "unknown"))[:256]


def _clean_logical(value: object) -> str:
    parts = [part for part in str(value or "unnamed").replace("\\", "/").split("/") if part not in ("", ".", "..")]
    return "/".join(parts)[:2048] or "unnamed"


def _kind(path: str) -> str:
    suffix = PurePosixPath(path).suffix.lower()
    return {
        ".json": "json",
        ".plist": "plist",
        ".mobileconfig": "configuration-profile",
        ".db": "sqlite",
        ".sqlite": "sqlite",
        ".log": "log",
        ".txt": "text",
    }.get(suffix, "binary")

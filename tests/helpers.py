"""Builders for deterministic, entirely synthetic test fixtures."""

from __future__ import annotations

import json
from pathlib import Path
import plistlib
import sqlite3
from typing import Any, Iterable, Mapping


def write_json(path: Path, value: Any) -> Path:
    """Write a compact UTF-8 JSON fixture."""

    path.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
    return path


def write_native_rules(path: Path, indicators: Iterable[Mapping[str, Any]]) -> Path:
    """Create a native rule pack containing no live indicators."""

    return write_json(
        path,
        {
            "pack": {
                "id": "synthetic-pack",
                "version": "1",
                "license": "CC0-1.0",
            },
            "indicators": list(indicators),
        },
    )


def write_stix_bundle(path: Path, objects: Iterable[Mapping[str, Any]]) -> Path:
    """Create a minimal STIX 2 bundle from synthetic objects."""

    return write_json(
        path,
        {
            "type": "bundle",
            "id": "bundle--00000000-0000-4000-8000-000000000001",
            "objects": list(objects),
        },
    )


def create_itunes_backup(
    root: Path,
    *,
    content: bytes = b"synthetic backup log\n",
    file_id: str = "ab" * 20,
    domain: str = "HomeDomain",
    relative_path: str = "Library/Logs/synthetic.log",
) -> tuple[str, str]:
    """Create the smallest unencrypted Manifest.db-backed backup fixture."""

    root.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(root / "Manifest.db")
    try:
        connection.execute(
            "CREATE TABLE Files "
            "(fileID TEXT, domain TEXT, relativePath TEXT, flags INTEGER)"
        )
        connection.execute(
            "INSERT INTO Files(fileID, domain, relativePath, flags) VALUES (?, ?, ?, ?)",
            (file_id, domain, relative_path, 1),
        )
        connection.commit()
    finally:
        connection.close()

    stored = root / file_id[:2] / file_id
    stored.parent.mkdir(parents=True, exist_ok=True)
    stored.write_bytes(content)
    return file_id, f"{domain}/{relative_path}"


def mark_backup_encrypted(root: Path) -> None:
    """Add a synthetic encrypted-backup marker without a password or key."""

    (root / "Manifest.plist").write_bytes(
        plistlib.dumps(
            {
                "IsEncrypted": True,
                "Version": "synthetic",
            },
            fmt=plistlib.FMT_BINARY,
            sort_keys=True,
        )
    )

from __future__ import annotations

from .i18n import message as tr

import os
import sqlite3
from pathlib import Path


CAPTURE_CACHE_DIRS = (
    "captures",
    "cold",
    "derived-work",
    "diff-series",
    "index",
    "live-views",
    "prescan",
    "block-index",
)
CAPTURE_SUFFIXES = (".pcap", ".pcapng", ".cap", ".pcap.gz", ".pcapng.gz", ".cap.gz")


def _allocated_bytes(path: Path) -> int:
    try:
        return path.lstat().st_blocks * 512
    except FileNotFoundError:
        return 0


def _clear_directory(path: Path) -> tuple[int, int]:
    """Remove a cache directory's children without following symbolic links."""
    if not path.exists() and not path.is_symlink():
        return 0, 0
    if path.is_symlink():
        size = _allocated_bytes(path)
        path.unlink()
        return 1, size

    files = 0
    allocated = 0
    for root, directories, names in os.walk(path, topdown=False, followlinks=False):
        current = Path(root)
        for name in names:
            item = current / name
            allocated += _allocated_bytes(item)
            item.unlink(missing_ok=True)
            files += 1
        for name in directories:
            item = current / name
            if item.is_symlink():
                allocated += _allocated_bytes(item)
                item.unlink(missing_ok=True)
                files += 1
            else:
                item.rmdir()
    return files, allocated


def _capture_file(path: Path) -> bool:
    name = path.name.casefold()
    return any(name.endswith(suffix) for suffix in CAPTURE_SUFFIXES)


def _clear_catalog(database: Path) -> int:
    if not database.is_file():
        return 0
    if database.is_symlink():
        raise RuntimeError(tr('Capture catalog must not be a symbolic link.'))

    connection = sqlite3.connect(database)
    try:
        connection.execute("PRAGMA foreign_keys=ON")
        table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='capture_archives'"
        ).fetchone()
        if not table:
            return 0
        count = int(connection.execute("SELECT COUNT(*) FROM capture_archives").fetchone()[0])
        with connection:
            connection.execute("DELETE FROM capture_archives")
        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return count
    finally:
        connection.close()


def clear_workspace_captures(lab: Path) -> dict[str, int]:
    """Delete capture payloads and derived caches while retaining workspace settings."""
    state = lab / "state"
    viewer = state / "pcap-viewer"
    smithproxy = state / "smithproxy-data"

    catalog_rows = _clear_catalog(viewer / "library.sqlite3")
    files = 0
    allocated = 0
    for name in CAPTURE_CACHE_DIRS:
        removed, freed = _clear_directory(viewer / name)
        files += removed
        allocated += freed

    smithproxy_files = 0
    if smithproxy.is_dir() and not smithproxy.is_symlink():
        for item in smithproxy.iterdir():
            if (item.is_file() or item.is_symlink()) and _capture_file(item):
                allocated += _allocated_bytes(item)
                item.unlink(missing_ok=True)
                smithproxy_files += 1
                files += 1

    return {
        "catalog_rows_removed": catalog_rows,
        "files_removed": files,
        "smithproxy_captures_removed": smithproxy_files,
        "bytes_freed": allocated,
    }

from __future__ import annotations

from .i18n import message as tr

import argparse
import shutil
from datetime import datetime, timezone
from pathlib import Path

from .components import SystemdComponents


def _file_count(path: Path) -> int:
    if not path.is_dir():
        return 0
    return sum(1 for item in path.rglob("*") if item.is_file())


def collection_status(lab: Path) -> dict:
    root = lab / "state/lored"
    pack = root / "lore-pack.json"
    result = {
        "available": pack.is_file(),
        "created_at": "",
        "size": 0,
        "collection_cache_files": _file_count(root / "collection-cache"),
        "ipinfo_cache_files": _file_count(root / "ipinfo-cache"),
        "generated_files": sum(
            1 for item in root.glob("lore-pack.json*") if item.is_file()
        ),
    }
    if pack.is_file():
        stat = pack.stat()
        result.update({
            "created_at": datetime.fromtimestamp(
                stat.st_mtime, tz=timezone.utc).isoformat(),
            "size": stat.st_size,
        })
    return result


def clear_collection(lab: Path) -> dict:
    """Remove derived Lored data while preserving its private IPinfo token."""
    root = lab / "state/lored"
    removed = 0
    for pack in root.glob("lore-pack.json*"):
        if pack.is_file() or pack.is_symlink():
            pack.unlink()
            removed += 1
    for name in ("collection-cache", "ipinfo-cache"):
        path = root / name
        if path.is_dir():
            removed += _file_count(path)
            shutil.rmtree(path)
        elif path.exists() or path.is_symlink():
            path.unlink()
            removed += 1
    return {"removed": removed, **collection_status(lab)}


def refresh_collection(lab: Path, instance: str) -> None:
    print(tr('Lored: collecting a fresh workspace pack'), flush=True)
    SystemdComponents(lab, instance, devel=True).prepare_lored()
    status = collection_status(lab)
    print(
        tr('Lored: pack ready ({p1} bytes, {p3})', p1=f"{status['size']}", p3=f"{status['created_at']}"),
        flush=True,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="saslik-lored")
    parser.add_argument("action", choices=("refresh", "clear", "status"))
    parser.add_argument("lab", type=Path)
    parser.add_argument("--instance", default="default")
    args = parser.parse_args(argv)
    if args.action == "refresh":
        refresh_collection(args.lab, args.instance)
    elif args.action == "clear":
        print(clear_collection(args.lab))
    else:
        print(collection_status(args.lab))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

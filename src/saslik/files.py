from __future__ import annotations

from .i18n import message as tr

import heapq
import os
import shutil
import tempfile
from pathlib import Path, PurePosixPath


LOCKED_PATHS = {
    "state/smithproxy.cfg",
    "state/smithproxy.cftar",
    "state/state.env",
    "state/smithproxy-gui.env",
    "state/identity-name",
    "state/workspace-settings.json",
    "state/binary-bundle.json",
}
LOCKED_TREES = ("state/certs",)
SECRET_PATHS = {"state/state.env", "state/smithproxy-gui.env"}
KNOWN_PLACES = (
    ("captures", "Captures", tr('Captured Smithproxy traffic'), "state/smithproxy-data"),
    ("capera", "Capera library", tr('Imported and processed PCAP files'), "state/pcap-viewer"),
    ("logs", "Stav a logy", tr('Component logs and workspace runtime state'), "state"),
    ("certificates", tr('Certificates'), tr('Workspace CA and certificates'), "state/certs"),
    ("sources", tr('Source trees'), tr('Individual component checkouts'), "src"),
    ("builds", "Buildy", tr('Compiled binaries and intermediate artifacts'), "build"),
    ("runtime", "Runtime", tr('Virtual environments and auxiliary runtime files'), "runtime"),
)


def relative_path(value: str) -> Path:
    candidate = PurePosixPath(value or ".")
    if candidate.is_absolute() or ".." in candidate.parts:
        raise ValueError(tr('Path must remain inside the workspace.'))
    parts = tuple(part for part in candidate.parts if part not in {"", "."})
    return Path(*parts) if parts else Path()


def target_path(lab: Path, value: str, *, allow_missing: bool = False) -> tuple[Path, Path]:
    relative = relative_path(value)
    if lab.is_symlink():
        raise ValueError(tr('Workspace root must not be a symbolic link.'))
    target = lab / relative
    current = lab
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(tr('Symbolic links are not accessible in Files.'))
        if not current.exists():
            break
    if not allow_missing and not target.exists():
        raise FileNotFoundError(tr('File does not exist: {p1}', p1=f'{relative}'))
    return target, relative


def is_locked(value: Path) -> bool:
    name = value.as_posix()
    if name in LOCKED_PATHS or any(name == root or name.startswith(root + "/")
                                   for root in LOCKED_TREES):
        return True
    prefix = name + "/" if name else ""
    return any(item.startswith(prefix) for item in LOCKED_PATHS) or any(
        root.startswith(prefix) for root in LOCKED_TREES)


def is_secret(value: Path) -> bool:
    return value.as_posix() in SECRET_PATHS


def list_directory(lab: Path, value: str = "") -> dict[str, object]:
    target, relative = target_path(lab, value)
    if not target.is_dir():
        raise ValueError(tr('Path is not a directory.'))
    entries = []
    for path in sorted(target.iterdir(), key=lambda item: (not item.is_dir(), item.name.lower())):
        child = relative / path.name
        symlink = path.is_symlink()
        entries.append({
            "name": path.name,
            "path": child.as_posix(),
            "directory": path.is_dir() and not symlink,
            "symlink": symlink,
            "locked": is_locked(child),
            "size": path.stat(follow_symlinks=False).st_size if not path.is_dir() else None,
        })
    stat = target.stat()
    return {"path": relative.as_posix(), "entries": entries,
            "revision": f"{stat.st_mtime_ns}:{len(entries)}"}


def known_places(lab: Path) -> list[dict[str, str]]:
    result = []
    for key, label, description, value in KNOWN_PLACES:
        target, relative = target_path(lab, value, allow_missing=True)
        if target.is_dir() and not target.is_symlink():
            result.append({"key": key, "label": label, "description": description,
                           "path": relative.as_posix()})
    return result


def largest_files(lab: Path, *, limit: int = 30,
                  scan_limit: int = 250_000) -> dict[str, object]:
    """Find large regular files without following links outside the workspace."""
    if lab.is_symlink() or not lab.is_dir():
        raise ValueError(tr('Workspace root must be a regular directory.'))
    count = 0
    skipped = 0
    heap: list[tuple[int, str]] = []
    stack = [lab]
    while stack and count < scan_limit:
        directory = stack.pop()
        try:
            entries = list(os.scandir(directory))
        except OSError:
            skipped += 1
            continue
        for entry in entries:
            if count >= scan_limit:
                break
            count += 1
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    stack.append(Path(entry.path))
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
                relative = Path(entry.path).relative_to(lab)
                if is_secret(relative):
                    continue
                size = entry.stat(follow_symlinks=False).st_size
                item = (size, relative.as_posix())
                if len(heap) < limit:
                    heapq.heappush(heap, item)
                elif item > heap[0]:
                    heapq.heapreplace(heap, item)
            except OSError:
                skipped += 1
    files = [{"path": path, "size": size, "locked": is_locked(Path(path))}
             for size, path in sorted(heap, reverse=True)]
    return {"files": files, "scanned": count, "skipped": skipped,
            "truncated": bool(stack) or count >= scan_limit}


def file_revision(lab: Path, value: str) -> str:
    target, _ = target_path(lab, value)
    if not target.is_file():
        raise ValueError(tr('Path is not a regular file.'))
    stat = target.stat()
    return f"{stat.st_mtime_ns}:{stat.st_size}"


def read_file(lab: Path, value: str, limit: int = 2 * 1024 * 1024) -> bytes:
    target, relative = target_path(lab, value)
    if is_secret(relative):
        raise PermissionError(tr('Cannot read a secret file through the Files API.'))
    if not target.is_file():
        raise ValueError(tr('Path is not a regular file.'))
    if target.stat().st_size > limit:
        raise ValueError(tr('File is too large for the editor; use Download.'))
    return target.read_bytes()


def write_file(lab: Path, value: str, content: bytes) -> None:
    target, _ = target_path(lab, value, allow_missing=True)
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
        os.replace(temporary, target)
    finally:
        Path(temporary).unlink(missing_ok=True)


def make_directory(lab: Path, value: str) -> None:
    target, _ = target_path(lab, value, allow_missing=True)
    target.mkdir(parents=False, exist_ok=False)


def delete_path(lab: Path, value: str, *, override_locked: bool = False) -> None:
    target, relative = target_path(lab, value)
    if not relative.parts:
        raise ValueError(tr('Cannot delete the workspace root.'))
    if is_locked(relative) and not override_locked:
        raise PermissionError(tr('File is protected; enable the lock override.'))
    if target.is_dir():
        shutil.rmtree(target)
    else:
        target.unlink()

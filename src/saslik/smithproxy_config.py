"""Resolve the active Smithproxy configuration without guessing its format."""
from __future__ import annotations

from .i18n import message as tr

from pathlib import Path


CONFIG_NAMES = ("smithproxy.cftar", "smithproxy.cfg")


def active_config(state: Path, *, required: bool = False) -> Path | None:
    found = [state / name for name in CONFIG_NAMES if (state / name).is_file()]
    if len(found) > 1:
        raise RuntimeError(
            tr('Workspace contains both smithproxy.cftar and smithproxy.cfg; the active configuration is ambiguous.')
        )
    if found:
        return found[0]
    if required:
        raise RuntimeError(tr('Workspace contains neither smithproxy.cftar nor smithproxy.cfg.'))
    return None


def is_initialized(state: Path) -> bool:
    return active_config(state) is not None

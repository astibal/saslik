from __future__ import annotations

from .i18n import message as tr

import argparse
import os
import secrets
import shutil
import subprocess
import sys
import json
import platform
import tarfile
import tempfile
import time
import re
from datetime import datetime, timezone
from pathlib import Path

from .settings import setting_value
from .smithproxy_config import active_config


REPOSITORIES = {
    "gretom": "git@github.com:astibal/gretom.git",
    "tuntom": "git@github.com:astibal/tuntom.git",
    "smithproxy-spider": "https://github.com/astibal/smithproxy-spider.git",
    "sift": "https://github.com/astibal/sift.git",
    "smithproxy": "https://github.com/astibal/smithproxy.git",
    "capera": "git@github.com:astibal/capera.git",
    "lored": "git@github.com:astibal/lored.git",
    "smithproxy-gui": "https://github.com/astibal/smithproxy-gui.git",
    "smithproxy-keyway": "https://github.com/astibal/smithproxy-keyway.git",
}

COMPONENT_SOURCES = {
    "gretom": ("gretom", "ref_gretom"),
    "tuntom": ("tuntom", "ref_tuntom"),
    "smithproxy": ("smithproxy", "ref_smithproxy"),
    "spider": ("smithproxy-spider", "ref_spider"),
    "sift": ("sift", "ref_sift"),
    "pcap-viewer": ("capera", "ref_pcap_viewer"),
    "lored": ("lored", "ref_lored"),
    "smithproxy-gui": ("smithproxy-gui", "ref_smithproxy_gui"),
    "keyway": ("smithproxy-keyway", "ref_keyway"),
}

DEFAULT_CA_TEMPLATE = {
    "common_name": "Smithproxy Saslik CA",
    "organization": "Smithproxy Saslik",
    "country": "CZ",
    "validity_days": 3650,
}


def _ca_template_path(lab: Path) -> Path:
    root = lab.parent.parent if lab.parent.name == "instances" else lab.parent
    return root / "ca-template.json"


def validate_ca_template(value: dict) -> dict:
    if not isinstance(value, dict):
        raise ValueError(tr('CA template must be an object.'))
    common_name = str(value.get("common_name", "")).strip()
    organization = str(value.get("organization", "")).strip()
    country = str(value.get("country", "")).strip().upper()
    try:
        validity_days = int(value.get("validity_days", 0))
    except (TypeError, ValueError) as exc:
        raise ValueError(tr('CA validity must be a number of days.')) from exc
    if not common_name or len(common_name) > 128 or any(ord(char) < 32 for char in common_name):
        raise ValueError(tr('Common Name must contain 1 to 128 characters.'))
    if len(organization) > 128 or any(ord(char) < 32 for char in organization):
        raise ValueError(tr('Organization must contain at most 128 characters.'))
    if country and not re.fullmatch(r"[A-Z]{2}", country):
        raise ValueError(tr('Country must be a two-letter ISO code.'))
    if not 30 <= validity_days <= 10950:
        raise ValueError(tr('CA validity must be 30 to 10950 days.'))
    return {"common_name": common_name, "organization": organization,
            "country": country, "validity_days": validity_days}


def load_ca_template(lab: Path) -> dict:
    try:
        value = json.loads(_ca_template_path(lab).read_text(encoding="utf-8"))
        return validate_ca_template(value)
    except FileNotFoundError:
        return dict(DEFAULT_CA_TEMPLATE)
    except (OSError, json.JSONDecodeError, ValueError):
        return dict(DEFAULT_CA_TEMPLATE)


def save_ca_template(lab: Path, value: dict) -> dict:
    template = validate_ca_template(value)
    path = _ca_template_path(lab)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", prefix=".ca-template-",
                                     dir=path.parent, delete=False) as target:
        json.dump(template, target, indent=2, ensure_ascii=False)
        target.write("\n")
        temporary = Path(target.name)
    os.replace(temporary, path)
    return template


def _ca_subject(template: dict) -> str:
    def escaped(value: str) -> str:
        return value.replace("\\", "\\\\").replace("/", "\\/")
    parts = [f"CN={escaped(template['common_name'])}"]
    if template["organization"]:
        parts.append(f"O={escaped(template['organization'])}")
    if template["country"]:
        parts.append(f"C={template['country']}")
    return "/" + "/".join(parts)


def _node_major(executable: Path) -> int:
    try:
        output = subprocess.run(
            [str(executable), "--version"], check=True, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return 0
    match = re.fullmatch(r"v?(\d+)(?:\.\d+){1,2}", output)
    return int(match.group(1)) if match else 0


def smithproxy_gui_cmake_options() -> list[str]:
    """Resolve frontend tools without depending on the caller's PATH order."""
    node_candidates = [
        os.environ.get("SASLIK_NODE_EXECUTABLE", ""),
        "/usr/bin/node",
        shutil.which("node") or "",
    ]
    node = next((Path(value) for value in node_candidates
                 if value and Path(value).is_file() and _node_major(Path(value)) >= 22), None)
    if node is None:
        raise RuntimeError(
            tr('Smithproxy GUI requires Node.js 22+. Set SASLIK_NODE_EXECUTABLE.'))

    pnpm_candidates = [
        os.environ.get("SASLIK_PNPM_EXECUTABLE", ""),
        shutil.which("pnpm") or "",
        str(Path.home() / ".local/share/pnpm/pnpm"),
    ]
    pnpm_candidates.extend(str(path) for path in sorted(
        (Path.home() / ".cache/codex-runtimes").glob(
            "*/dependencies/bin/fallback/pnpm"), reverse=True))
    pnpm = next((Path(value) for value in pnpm_candidates
                 if value and Path(value).is_file() and os.access(value, os.X_OK)), None)
    if pnpm is None:
        raise RuntimeError(
            tr('Smithproxy GUI requires pnpm. Set SASLIK_PNPM_EXECUTABLE.'))
    return [f"-DNODE_EXECUTABLE={node}", f"-DPNPM_EXECUTABLE={pnpm}"]


def _project_options(source: Path, options: list[str]) -> list[str]:
    if source.name != "smithproxy-gui":
        return options
    return [*options, *smithproxy_gui_cmake_options()]


def component_source_status(lab: Path, component: str) -> dict[str, object]:
    """Compare a managed checkout with its configured remote ref.

    The fetch uses a private tracking ref and does not touch FETCH_HEAD, so a
    background UI check cannot disturb an update already running in the lab.
    """
    if component not in COMPONENT_SOURCES:
        raise ValueError(tr('Unknown component: {p1}', p1=f'{component}'))
    checkout, ref_setting = COMPONENT_SOURCES[component]
    path = lab.resolve() / "src" / checkout
    if not (path / ".git").exists():
        return {"state": "missing", "detail": tr('source has not been downloaded yet')}
    read_environment = os.environ.copy()
    read_environment["GIT_OPTIONAL_LOCKS"] = "0"
    dirty = bool(subprocess.run(
        ["git", "-C", str(path), "status", "--porcelain"],
        check=True, text=True, stdout=subprocess.PIPE, timeout=5,
        env=read_environment,
    ).stdout.strip())
    ref = str(setting_value(lab, ref_setting))
    tracking = f"refs/saslik/source-status/{component}"
    environment = read_environment.copy()
    environment.setdefault("GIT_TERMINAL_PROMPT", "0")
    environment.setdefault("GIT_SSH_COMMAND", "ssh -oBatchMode=yes")
    try:
        subprocess.run(
            ["git", "-C", str(path), "fetch", "--quiet", "--no-write-fetch-head",
             "origin", f"+{ref}:{tracking}"],
            check=True, env=environment, timeout=20,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
    except (OSError, subprocess.SubprocessError):
        # Local cleanup must remain available even when a private remote is
        # temporarily unreachable or the SSH agent has no suitable key.
        return {"state": "error", "dirty": dirty,
                "detail": (tr('local changes · cannot verify upstream') if dirty
                           else tr('cannot verify upstream'))}
    head = subprocess.run(
        ["git", "-C", str(path), "rev-parse", "HEAD"], check=True,
        text=True, stdout=subprocess.PIPE, timeout=5,
    ).stdout.strip()
    remote = subprocess.run(
        ["git", "-C", str(path), "rev-parse", tracking], check=True,
        text=True, stdout=subprocess.PIPE, timeout=5,
    ).stdout.strip()
    if head == remote:
        state, detail = "current", tr('upstream is up to date')
        return {"state": state, "dirty": dirty,
                "detail": tr('local changes · {p1}', p1=f'{detail}') if dirty else tr('up to date')}
    behind = subprocess.run(
        ["git", "-C", str(path), "merge-base", "--is-ancestor", "HEAD", tracking],
        timeout=5,
    ).returncode == 0
    if behind:
        detail = tr('a newer version is available')
        return {"state": "behind", "dirty": dirty,
                "detail": tr('local changes · {p1}', p1=f'{detail}') if dirty else detail}
    ahead = subprocess.run(
        ["git", "-C", str(path), "merge-base", "--is-ancestor", tracking, "HEAD"],
        timeout=5,
    ).returncode == 0
    state = "ahead" if ahead else "diverged"
    detail = tr('locally ahead') if ahead else tr('branch has diverged')
    return {"state": state, "dirty": dirty,
            "detail": tr('local changes · {p1}', p1=f'{detail}') if dirty else detail}


def source_changes(lab: Path) -> list[str]:
    """Return managed source checkouts with local Git changes."""
    sources = lab.resolve() / "src"
    changed = []
    for name in REPOSITORIES:
        path = sources / name
        if not path.exists():
            continue
        if not (path / ".git").exists():
            raise RuntimeError(tr('Saslik refuses to inspect an unrelated directory {p1}.', p1=f'{path}'))
        status = subprocess.run(
            ["git", "-C", str(path), "status", "--porcelain"],
            check=True, text=True, stdout=subprocess.PIPE,
            env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"},
        ).stdout.strip()
        if status:
            changed.append(name)
    return changed


def discard_source_changes(lab: Path, component: str | None = None) -> list[str]:
    """Discard changes in all, or one, explicitly managed source tree."""
    sources = lab.resolve() / "src"
    changed = source_changes(lab)
    if component is not None:
        if component not in COMPONENT_SOURCES:
            raise ValueError(tr('Unknown component: {p1}', p1=f'{component}'))
        checkout = COMPONENT_SOURCES[component][0]
        changed = [name for name in changed if name == checkout]
    for name in changed:
        path = sources / name
        # Submodules have their own worktrees. Clean them before forcing the
        # superproject's recorded submodule revisions back into place.
        _run(["git", "-C", str(path), "submodule", "foreach", "--recursive",
              "git reset --hard HEAD"])
        _run(["git", "-C", str(path), "submodule", "foreach", "--recursive",
              "git clean -fd"])
        _run(["git", "-C", str(path), "reset", "--hard", "HEAD"])
        _run(["git", "-C", str(path), "clean", "-fd"])
        _run(["git", "-C", str(path), "submodule", "update", "--init", "--recursive",
              "--force"])
    return changed


def _worktree_diff_ref(path: Path, ref: str) -> str:
    """Return the worktree diff from *ref*, including untracked files.

    A temporary index lets Git compare the fetched tree with both tracked and
    currently untracked files without modifying the checkout's real index.
    """
    with tempfile.TemporaryDirectory(prefix="saslik-git-index-") as directory:
        environment = {
            **os.environ,
            "GIT_INDEX_FILE": str(Path(directory) / "index"),
            "GIT_OPTIONAL_LOCKS": "0",
        }
        subprocess.run(
            ["git", "-C", str(path), "read-tree", ref],
            check=True, env=environment, stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        subprocess.run(
            ["git", "-C", str(path), "add", "-A", "--"],
            check=True, env=environment, stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        return subprocess.run(
            ["git", "-C", str(path), "diff", "--cached", "--no-ext-diff",
             "--no-color", ref, "--"],
            check=True, text=True, env=environment, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ).stdout


def _worktree_matches_ref(path: Path, ref: str) -> bool:
    """Return whether all non-ignored worktree content matches *ref* exactly."""
    return not _worktree_diff_ref(path, ref)


def _git_directory(checkout: Path) -> Path | None:
    marker = checkout / ".git"
    if marker.is_dir():
        return marker
    try:
        value = marker.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not value.startswith("gitdir:"):
        return None
    git_dir = Path(value.removeprefix("gitdir:").strip())
    return git_dir if git_dir.is_absolute() else (checkout / git_dir).resolve()


def _lock_is_open(lock: Path) -> bool:
    """Check whether a live process still has this exact lock inode open."""
    try:
        identity = (lock.stat().st_dev, lock.stat().st_ino)
    except OSError:
        return False
    for process in Path("/proc").glob("[0-9]*"):
        try:
            descriptors = (process / "fd").iterdir()
            for descriptor in descriptors:
                try:
                    status = descriptor.stat()
                except OSError:
                    continue
                if (status.st_dev, status.st_ino) == identity:
                    return True
        except OSError:
            continue
    return False


def _remove_abandoned_index_lock(command: list[str]) -> None:
    """Recover a Git index lock left behind by a killed workspace update.

    A fresh or open lock may belong to a real Git process and is never touched.
    """
    if len(command) < 3 or command[0] != "git" or command[1] != "-C":
        return
    git_dir = _git_directory(Path(command[2]))
    if git_dir is None:
        return
    lock = git_dir / "index.lock"
    try:
        status = lock.stat()
    except OSError:
        return
    if status.st_uid != os.geteuid() or time.time() - status.st_mtime < 2.0:
        return
    if _lock_is_open(lock):
        return
    try:
        lock.unlink()
    except FileNotFoundError:
        return
    print(tr('Removing orphaned Git lock after an interrupted update: {p1}', p1=f'{lock}'))


def _run(command: list[str], *, quiet: bool = False) -> None:
    environment = os.environ.copy()
    if command and command[0] == "git":
        environment.setdefault("GIT_TERMINAL_PROMPT", "0")
        environment.setdefault("GIT_SSH_COMMAND", "ssh -oBatchMode=yes")
        _remove_abandoned_index_lock(command)
    subprocess.run(command, check=True, env=environment,
                   stdout=subprocess.DEVNULL if quiet else None,
                   stderr=subprocess.DEVNULL if quiet else None)


def _sync_checkout(path: Path, repository: str, ref: str,
                   preserve_dirty: bool = False) -> None:
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        # Clone the requested ref directly. Apart from avoiding redundant work,
        # this removes the first-checkout window in which UI status probes used
        # to race the immediately following `checkout -B`.
        _run(["git", "clone", "--branch", ref, "--recurse-submodules",
              repository, str(path)])
        return
    if not (path / ".git").is_dir():
        raise RuntimeError(tr('Saslik refuses to overwrite an unrelated directory {p1}.', p1=f'{path}'))
    changed = subprocess.run(
        ["git", "-C", str(path), "status", "--porcelain"],
        check=True, text=True, stdout=subprocess.PIPE,
        env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"},
    ).stdout.strip()
    if changed:
        branch = subprocess.run(
            ["git", "-C", str(path), "branch", "--show-current"],
            check=True, text=True, stdout=subprocess.PIPE,
        ).stdout.strip()
        if branch != ref:
            raise RuntimeError(
                tr('Source tree {p1} has local changes on branch {p3}, but the workspace uses {p5}. Discard changes in the Logs tab or change the configured branch.', p1=f'{path}', p3=f"{branch or '(detached HEAD)'}", p5=f'{ref}')
            )
        print(tr('Dirty tree on the same branch {p1}; attempting update with --ff-only: {p3}', p1=f'{ref}', p3=f'{path}'))
        _run(["git", "-C", str(path), "remote", "set-url", "origin", repository])
        _run(["git", "-C", str(path), "fetch", "origin", ref])
        try:
            _run(["git", "-C", str(path), "merge", "--ff-only", "FETCH_HEAD"])
        except subprocess.CalledProcessError as exc:
            worktree_diff = ""
            try:
                worktree_diff = _worktree_diff_ref(path, "FETCH_HEAD")
            except (OSError, subprocess.SubprocessError):
                pass
            hint = ""
            if worktree_diff:
                print(
                    tr('This is how your local source in {p1} differs from origin/{p3}:\n{p5}', p1=f'{path}', p3=f'{ref}', p5=f'{worktree_diff}'),
                    file=sys.stderr,
                )
            else:
                hint = (
                    tr(' The local working tree already contains exactly the code from origin/{p1}; you can safely discard local changes and retry the update.', p1=f'{ref}')
                )
            raise RuntimeError(
                tr('Cannot cleanly merge local changes in {p1} with origin/{p3}; the working tree was preserved.{p5}', p1=f'{path}', p3=f'{ref}', p5=f'{hint}')
            ) from exc
        _run(["git", "-C", str(path), "submodule", "update", "--init", "--recursive"])
        message = tr('Preserving transferred') if preserve_dirty else tr('Preserving')
        print(tr('{p0} local changes after updating {p2}: {p4}', p0=f'{message}', p2=f'{ref}', p4=f'{path}'))
        return
    # Managed checkouts follow the configured repository.  This also migrates
    # older HTTPS viewer checkouts to SSH without deleting local objects.
    _run(["git", "-C", str(path), "remote", "set-url", "origin", repository])
    _run(["git", "-C", str(path), "fetch", "origin", ref])
    _run(["git", "-C", str(path), "checkout", "-B", ref, "FETCH_HEAD"])
    _run(["git", "-C", str(path), "submodule", "update", "--init", "--recursive"])


def _ensure_checkout(path: Path, repository: str) -> None:
    """Clone a dependency once; never mutate an existing developer checkout."""
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        _run(["git", "clone", "--branch", "main", "--recurse-submodules",
              repository, str(path)])
    if not (path / ".git").is_dir():
        raise RuntimeError(tr('Saslik refuses to use an unrelated directory {p1}.', p1=f'{path}'))


def sync(lab: Path, smithproxy_ref: str, *, devel: bool = False) -> None:
    sources = lab / "src"
    preserved = _preserved_dirty_sources(lab)
    sync_component(lab, "tuntom")
    sync_component(lab, "gretom")
    spider_repo = os.environ.get("SASLIK_SPIDER_REPOSITORY", REPOSITORIES["smithproxy-spider"])
    sift_repo = os.environ.get("SASLIK_SIFT_REPOSITORY", REPOSITORIES["sift"])
    smith_repo = os.environ.get("SASLIK_SMITHPROXY_REPOSITORY", REPOSITORIES["smithproxy"])
    _sync_checkout(sources / "smithproxy-spider", spider_repo,
                   str(setting_value(lab, "ref_spider")), "smithproxy-spider" in preserved)
    _sync_checkout(sources / "sift", sift_repo, str(setting_value(lab, "ref_sift")),
                   "sift" in preserved)
    _sync_checkout(sources / "smithproxy", smith_repo, smithproxy_ref,
                   "smithproxy" in preserved)
    gui_repo = os.environ.get("SASLIK_SMITHPROXY_GUI_REPOSITORY",
                              REPOSITORIES["smithproxy-gui"])
    if gui_repo:
        _sync_checkout(sources / "smithproxy-gui", gui_repo,
                       str(setting_value(lab, "ref_smithproxy_gui")),
                       "smithproxy-gui" in preserved)
    keyway_repo = os.environ.get("SASLIK_KEYWAY_REPOSITORY",
                                 REPOSITORIES["smithproxy-keyway"])
    if keyway_repo:
        _sync_checkout(sources / "smithproxy-keyway", keyway_repo,
                       str(setting_value(lab, "ref_keyway")),
                       "smithproxy-keyway" in preserved)
    if devel:
        lored_repo = os.environ.get("SASLIK_LORED_REPOSITORY", REPOSITORIES["lored"])
        _sync_checkout(sources / "lored", lored_repo, str(setting_value(lab, "ref_lored")),
                       "lored" in preserved)
    sync_viewer(lab)
    _refresh_preserved_dirty_sources(lab, preserved)
    state = lab / "state"
    state.mkdir(parents=True, exist_ok=True)
    (state / "source-ref").write_text(smithproxy_ref + "\n", encoding="utf-8")


def sync_viewer(lab: Path) -> None:
    viewer_repo = os.environ.get("SASLIK_CAPERA_REPOSITORY",
                                 os.environ.get("SASLIK_PCAP_VIEWER_REPOSITORY",
                                                REPOSITORIES["capera"]))
    viewer_ref = os.environ.get("SASLIK_CAPERA_REF",
                                os.environ.get("SASLIK_PCAP_VIEWER_REF",
                                               str(setting_value(lab, "ref_pcap_viewer"))))
    preserved = _preserved_dirty_sources(lab)
    _sync_checkout(lab / "src/capera", viewer_repo, viewer_ref,
                   "capera" in preserved)
    _refresh_preserved_dirty_sources(lab, preserved)


def sync_component(lab: Path, component: str, smithproxy_ref: str = "master",
                   *, devel: bool = False) -> None:
    """Update exactly one managed source checkout."""
    sources = lab / "src"
    preserved = _preserved_dirty_sources(lab)
    values = {
        "gretom": ("gretom", "SASLIK_GRETOM_REPOSITORY", str(setting_value(lab, "ref_gretom"))),
        "tuntom": ("tuntom", "SASLIK_TUNTOM_REPOSITORY", str(setting_value(lab, "ref_tuntom"))),
        "smithproxy": ("smithproxy", "SASLIK_SMITHPROXY_REPOSITORY", smithproxy_ref),
        "spider": ("smithproxy-spider", "SASLIK_SPIDER_REPOSITORY",
                   str(setting_value(lab, "ref_spider"))),
        "sift": ("sift", "SASLIK_SIFT_REPOSITORY", str(setting_value(lab, "ref_sift"))),
        "pcap-viewer": ("capera", "SASLIK_CAPERA_REPOSITORY",
                        str(setting_value(lab, "ref_pcap_viewer"))),
        "lored": ("lored", "SASLIK_LORED_REPOSITORY",
                  str(setting_value(lab, "ref_lored"))),
        "smithproxy-gui": ("smithproxy-gui", "SASLIK_SMITHPROXY_GUI_REPOSITORY",
                           str(setting_value(lab, "ref_smithproxy_gui"))),
        "keyway": ("smithproxy-keyway", "SASLIK_KEYWAY_REPOSITORY",
                   str(setting_value(lab, "ref_keyway"))),
    }
    if component not in values:
        raise ValueError(tr('Unknown component: {p1}', p1=f'{component}'))
    if component == "lored" and not devel:
        raise ValueError(tr('Lored is only available with --devel.'))
    checkout, environment, ref = values[component]
    repository = os.environ.get(environment, REPOSITORIES[checkout])
    if not repository:
        print(tr('Component {p1}: Git repository is not configured yet; skipping sync.', p1=f'{component}'))
        return
    _sync_checkout(sources / checkout, repository, ref, checkout in preserved)
    _refresh_preserved_dirty_sources(lab, preserved)


def _preserved_dirty_sources(lab: Path) -> set[str]:
    path = lab / "state/cloned-dirty-sources.json"
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return set()
    return {str(item) for item in value if str(item) in REPOSITORIES} if isinstance(value, list) else set()


def _refresh_preserved_dirty_sources(lab: Path, preserved: set[str]) -> None:
    if not preserved:
        return
    remaining = preserved.intersection(source_changes(lab))
    path = lab / "state/cloned-dirty-sources.json"
    if remaining:
        path.write_text(json.dumps(sorted(remaining)) + "\n", encoding="utf-8")
    else:
        path.unlink(missing_ok=True)


def install_viewer(lab: Path) -> None:
    viewer_source = lab / "src/capera"
    viewer_venv = lab / "runtime/capera-venv"
    if not (viewer_source / "pyproject.toml").is_file():
        raise RuntimeError(tr('Capera has no installable pyproject.toml.'))
    if not (viewer_venv / "bin/python").is_file():
        _run([sys.executable, "-m", "venv", str(viewer_venv)])
    _run([str(viewer_venv / "bin/python"), "-m", "pip", "install", "--upgrade",
          str(viewer_source)])
    # Build the pinned decoder only during install/update. Service restarts must
    # remain offline and cheap; build.sh validates and reuses its exact build tree.
    _run(["bash", str(viewer_source / "contrib/sharkd-live/scripts/build.sh")])
    decoder_environment = os.environ.copy()
    decoder_environment.update({
        "SHARKD_LIVE_EXECUTABLE": str(viewer_source / "contrib/sharkd-live/sharkd-live"),
        "SHARKD_EXECUTABLE": str(viewer_source / "contrib/sharkd-live/sharkd-live"),
        "TSHARK_EXECUTABLE": str(viewer_source / "contrib/sharkd-live/build-http3/run/tshark"),
        "SHARKD_LIVE_MODE": "live",
    })
    subprocess.run([str(viewer_venv / "bin/python"), "-m", "viewer.runtime_check"],
                   check=True, env=decoder_environment)


def _prepare_cmake_build(source: Path, destination: Path) -> None:
    """Discard a CMake tree whose absolute source path no longer matches."""
    cache = destination / "CMakeCache.txt"
    try:
        lines = cache.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return
    prefix = "CMAKE_HOME_DIRECTORY:INTERNAL="
    cached_source = next((line.removeprefix(prefix) for line in lines
                          if line.startswith(prefix)), "")
    if cached_source and Path(cached_source) != source.resolve():
        print(tr('CMake: workspace has moved; regenerating {p1}.', p1=f'{destination}'))
        shutil.rmtree(destination)


def build(lab: Path, *, devel: bool = False) -> None:
    jobs = f"-j{os.cpu_count() or 1}"
    build_type = "Debug" if setting_value(lab, "debug_build") is True else "Release"
    projects = [
        (lab / "src/gretom", lab / "build/gretom", ["-DBUILD_TESTING=OFF"], "gretom"),
        (lab / "src/tuntom", lab / "build/tuntom", ["-DBUILD_TESTING=OFF"], "tuntom"),
        (lab / "src/smithproxy", lab / "build/smithproxy", ["-DBUILD_TESTING=OFF"], "smithproxy"),
        (lab / "src/smithproxy-spider", lab / "build/spider", [], None),
        (lab / "src/sift", lab / "build/sift", ["-DBUILD_TESTING=OFF"], "siftd"),
    ]
    if (lab / "src/smithproxy-gui/CMakeLists.txt").is_file():
        projects.append(
            (lab / "src/smithproxy-gui", lab / "build/smithproxy-gui",
             ["-DBUILD_TESTING=OFF"], "smithproxy-gui"))
    if (lab / "src/smithproxy-keyway/CMakeLists.txt").is_file():
        projects.append(
            (lab / "src/smithproxy-keyway", lab / "build/smithproxy-keyway",
             ["-DBUILD_TESTING=OFF"], "smithproxy-keyway"))
    if devel:
        projects.append(
            (lab / "src/lored", lab / "build/lore", ["-DBUILD_TESTING=OFF"], "lored"))
    for source, destination, options, target in projects:
        options = _project_options(source, options)
        _prepare_cmake_build(source, destination)
        _run(["cmake", "-S", str(source), "-B", str(destination),
              f"-DCMAKE_BUILD_TYPE={build_type}", *options])
        command = ["cmake", "--build", str(destination), jobs]
        if target:
            command.extend(["--target", target])
        _run(command)
        if target == "lored":
            _run(["cmake", "--build", str(destination), jobs,
                  "--target", "lorekeeper"])
        if target == "tuntom":
            _publish_tuntom(lab)
    install_viewer(lab)


def _publish_tuntom(lab: Path) -> None:
    """Publish only complete builds; existing tunnel processes keep their inode."""
    source = lab / "build/tuntom/tuntom"
    if not source.is_file() or not os.access(source, os.X_OK):
        raise RuntimeError(tr('Tuntom build did not produce an executable binary.'))
    destination = lab / "runtime/tuntom"
    destination.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".tuntom-", dir=destination)
    try:
        with os.fdopen(fd, "wb") as output, source.open("rb") as input_file:
            shutil.copyfileobj(input_file, output)
            output.flush()
            os.fsync(output.fileno())
        os.chmod(temporary, 0o755)
        os.replace(temporary, destination / "tuntom")
    finally:
        Path(temporary).unlink(missing_ok=True)


def build_component(lab: Path, component: str, *, devel: bool = False) -> None:
    """Build or install one component without touching the other runtimes."""
    if component == "pcap-viewer":
        install_viewer(lab)
        return
    projects = {
        "gretom": (lab / "src/gretom", lab / "build/gretom", ["-DBUILD_TESTING=OFF"], "gretom"),
        "tuntom": (lab / "src/tuntom", lab / "build/tuntom", ["-DBUILD_TESTING=OFF"], "tuntom"),
        "smithproxy": (lab / "src/smithproxy", lab / "build/smithproxy",
                       ["-DBUILD_TESTING=OFF"], "smithproxy"),
        "spider": (lab / "src/smithproxy-spider", lab / "build/spider", [], None),
        "sift": (lab / "src/sift", lab / "build/sift", ["-DBUILD_TESTING=OFF"], "siftd"),
        "lored": (lab / "src/lored", lab / "build/lore", ["-DBUILD_TESTING=OFF"], "lored"),
        "smithproxy-gui": (lab / "src/smithproxy-gui", lab / "build/smithproxy-gui",
                           ["-DBUILD_TESTING=OFF"], "smithproxy-gui"),
        "keyway": (lab / "src/smithproxy-keyway", lab / "build/smithproxy-keyway",
                   ["-DBUILD_TESTING=OFF"], "smithproxy-keyway"),
    }
    if component not in projects:
        raise ValueError(tr('Unknown component: {p1}', p1=f'{component}'))
    if component == "lored" and not devel:
        raise ValueError(tr('Lored is only available with --devel.'))
    source, destination, options, target = projects[component]
    if component == "smithproxy-gui" and not (source / "CMakeLists.txt").is_file():
        print(tr('Component smithproxy-gui: source is not connected yet; skipping build.'))
        return
    options = _project_options(source, options)
    build_type = "Debug" if setting_value(lab, "debug_build") is True else "Release"
    _prepare_cmake_build(source, destination)
    _run(["cmake", "-S", str(source), "-B", str(destination),
          f"-DCMAKE_BUILD_TYPE={build_type}", *options])
    command = ["cmake", "--build", str(destination), f"-j{os.cpu_count() or 1}"]
    if target:
        command.extend(["--target", target])
    _run(command)
    if component == "lored":
        _run(["cmake", "--build", str(destination),
              f"-j{os.cpu_count() or 1}", "--target", "lorekeeper"])
    if component == "tuntom":
        _publish_tuntom(lab)


def save_binary_bundle(lab: Path, destination: Path) -> None:
    required = {
        "build/smithproxy": lab / "build/smithproxy",
        "build/spider": lab / "build/spider",
        "build/sift": lab / "build/sift",
        "runtime/frontend": lab / "src/smithproxy-spider/frontend",
    }
    for source in required.values():
        if not source.exists():
            raise RuntimeError(tr('Cannot create binary bundle; {p1} is missing.', p1=f'{source}'))
    manifest = {
        "format": 1,
        "machine": platform.machine(),
        "system": platform.system(),
        "source_ref": (lab / "state/source-ref").read_text(encoding="utf-8").strip()
        if (lab / "state/source-ref").is_file() else "unknown",
    }
    with tempfile.TemporaryDirectory() as temporary:
        manifest_path = Path(temporary) / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        with tarfile.open(destination, "w:gz") as bundle:
            bundle.add(manifest_path, arcname="manifest.json")
            for archive_name, source in required.items():
                bundle.add(source, arcname=archive_name)


def load_binary_bundle(lab: Path, source: Path) -> dict[str, object]:
    with tempfile.TemporaryDirectory(dir=lab) as temporary:
        staging = Path(temporary)
        try:
            with tarfile.open(source, "r:gz") as bundle:
                members = bundle.getmembers()
                allowed = ("manifest.json", "build/smithproxy/", "build/spider/",
                           "build/sift/", "runtime/frontend/")
                for member in members:
                    if member.issym() or member.islnk() or member.name.startswith("/") or ".." in Path(member.name).parts:
                        raise RuntimeError(tr('Binary bundle contains an unsafe path.'))
                    if member.name != "manifest.json" and not any(
                            member.name == prefix.rstrip("/") or member.name.startswith(prefix)
                            for prefix in allowed[1:]):
                        raise RuntimeError(tr('Unexpected file in binary bundle: {p1}', p1=f'{member.name}'))
                bundle.extractall(staging)
        except tarfile.TarError as exc:
            raise RuntimeError(tr('The file is not a valid Saslik binary bundle.')) from exc
        manifest_path = staging / "manifest.json"
        if not manifest_path.is_file():
            raise RuntimeError(tr('Binary bundle has no manifest.'))
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest.get("format") != 1 or manifest.get("machine") != platform.machine():
            raise RuntimeError(tr('Binary bundle is not intended for {p1}.', p1=f'{platform.machine()}'))
        for required in (staging / "build/smithproxy/smithproxy",
                         staging / "build/spider/smithproxy-spider",
                         staging / "build/sift/siftd",
                         staging / "runtime/frontend"):
            if not required.exists():
                raise RuntimeError(tr('Binary bundle is incomplete; {p1} is missing.', p1=f'{required.name}'))
        build = lab / "build"
        build.mkdir(parents=True, exist_ok=True)
        for name in ("smithproxy", "spider", "sift"):
            destination = build / name
            if destination.exists():
                shutil.rmtree(destination)
            shutil.move(str(staging / "build" / name), destination)
        frontend = lab / "src/smithproxy-spider/frontend"
        if frontend.exists():
            shutil.rmtree(frontend)
        frontend.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(staging / "runtime/frontend"), frontend)
        marker = lab / "state/binary-bundle.json"
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        return manifest


def _openssl(*arguments: str) -> None:
    _run(["openssl", *arguments], quiet=True)


def _validate_ca_pair(certificate: Path, key: Path) -> None:
    if not certificate.is_file() or not key.is_file():
        raise RuntimeError(tr('Selected CA certificate or key does not exist.'))
    cert_public = subprocess.run(
        ["openssl", "x509", "-in", str(certificate), "-pubkey", "-noout"],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    ).stdout
    key_public = subprocess.run(
        ["openssl", "pkey", "-in", str(key), "-pubout"],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    ).stdout
    if cert_public != key_public:
        raise RuntimeError(tr('CA certificate and private key do not match.'))


def ca_details(lab: Path) -> dict:
    """Return public metadata and an actionable expiry state for a workspace CA."""
    certificate = lab / "state/certs/default/ca-cert.pem"
    if not certificate.is_file():
        return {"available": False, "state": "missing", "detail": tr('CA does not exist yet.')}
    output = subprocess.run(
        ["openssl", "x509", "-in", str(certificate), "-noout", "-subject",
         "-fingerprint", "-sha256", "-startdate", "-enddate", "-nameopt", "RFC2253"],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ).stdout.splitlines()
    values = dict(line.split("=", 1) for line in output if "=" in line)
    not_before = datetime.strptime(values["notBefore"], "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=timezone.utc)
    not_after = datetime.strptime(values["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=timezone.utc)
    remaining = (not_after - datetime.now(timezone.utc)).total_seconds() / 86400
    state = "expired" if remaining <= 0 else "critical" if remaining <= 7 else \
            "warning" if remaining <= 30 else "ok"
    subject = values.get("subject", "")
    subject_parts = dict(part.split("=", 1) for part in subject.split(",") if "=" in part)
    common_name = subject_parts.get("CN", "—")
    fingerprint = values.get("sha256 Fingerprint", values.get("SHA256 Fingerprint", ""))
    return {
        "available": True, "state": state, "common_name": common_name,
        "organization": subject_parts.get("O", ""), "country": subject_parts.get("C", ""),
        "fingerprint": fingerprint, "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(), "days_remaining": max(0, int(remaining)),
    }


def renew_workspace_ca(lab: Path, instance: str, *, preserve_key: bool = True,
                       template: dict | None = None) -> dict:
    """Atomically renew the CA and all leaf copies used by Smithproxy."""
    from .runtime import WorkspaceRuntime
    certs = lab / "state/certs/default"
    old_ca, old_key = certs / "ca-cert.pem", certs / "ca-key.pem"
    _validate_ca_pair(old_ca, old_key)
    runtime = WorkspaceRuntime.for_workspace(lab, instance)
    template = validate_ca_template(template or load_ca_template(lab))
    destinations = [certs / name for name in (
        "ca-cert.pem", "ca-key.pem", "srv-cert.pem", "srv-key.pem",
        "portal-cert.pem", "portal-key.pem", "cl-cert.pem", "cl-key.pem",
    )]
    with tempfile.TemporaryDirectory(prefix=".ca-renew-", dir=lab / "state") as directory:
        work = Path(directory)
        ca_key = work / "ca-key.pem"
        if preserve_key:
            shutil.copy2(old_key, ca_key)
        else:
            _openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072",
                     "-out", str(ca_key))
        ca_cert = work / "ca-cert.pem"
        _openssl("req", "-x509", "-new", "-utf8", "-key", str(ca_key), "-sha256",
                 "-days", str(template["validity_days"]), "-out", str(ca_cert),
                 "-subj", _ca_subject(template),
                 "-addext", "basicConstraints=critical,CA:TRUE",
                 "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        _validate_ca_pair(ca_cert, ca_key)
        server_key, request = work / "srv-key.pem", work / "server.csr"
        extensions, server_cert = work / "server.ext", work / "srv-cert.pem"
        _openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(server_key),
                 "-out", str(request), "-subj", "/CN=smithproxy-test")
        extensions.write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            f"subjectAltName=DNS:smithproxy-test,IP:{runtime.namespace_address},"
            f"IP:{runtime.host_address}\n", encoding="ascii")
        _openssl("x509", "-req", "-in", str(request), "-CA", str(ca_cert),
                 "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(server_cert),
                 "-days", "365", "-sha256", "-extfile", str(extensions))
        staged = {"ca-cert.pem": ca_cert, "ca-key.pem": ca_key,
                  "srv-cert.pem": server_cert, "srv-key.pem": server_key}
        for prefix in ("portal", "cl"):
            staged[f"{prefix}-cert.pem"] = work / f"{prefix}-cert.pem"
            staged[f"{prefix}-key.pem"] = work / f"{prefix}-key.pem"
            shutil.copy2(server_cert, staged[f"{prefix}-cert.pem"])
            shutil.copy2(server_key, staged[f"{prefix}-key.pem"])
        for name in ("ca-key.pem", "srv-key.pem", "portal-key.pem", "cl-key.pem"):
            staged[name].chmod(0o600)
        backup = work / "backup"
        backup.mkdir()
        for destination in destinations:
            if destination.exists():
                shutil.copy2(destination, backup / destination.name)
        replaced = []
        try:
            for destination in destinations:
                os.replace(staged[destination.name], destination)
                replaced.append(destination)
        except OSError:
            for destination in replaced:
                saved = backup / destination.name
                if saved.exists():
                    os.replace(saved, destination)
            raise
    return ca_details(lab)


def ensure_runtime_server_certificate(lab: Path, instance: str) -> bool:
    """Renew every Smithproxy API leaf copy when workspace addressing changed."""
    from .runtime import WorkspaceRuntime
    runtime = WorkspaceRuntime.for_workspace(lab, instance)
    state = lab / "state"
    certs = state / "certs/default"
    certificate = certs / "srv-cert.pem"
    key = certs / "srv-key.pem"
    portal_certificate = certs / "portal-cert.pem"
    portal_key = certs / "portal-key.pem"
    ca_certificate = certs / "ca-cert.pem"
    ca_key = certs / "ca-key.pem"
    for required in (ca_certificate, ca_key):
        if not required.is_file():
            raise RuntimeError(tr('Cannot renew server certificate; {p1} is missing.', p1=f'{required}'))

    addresses = (runtime.namespace_address, runtime.host_address)
    server_current = certificate.is_file() and key.is_file() and all(
            subprocess.run(
                ["openssl", "x509", "-in", str(certificate), "-noout", "-checkip", address],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            ).returncode == 0 for address in addresses)
    portal_current = (
        portal_certificate.is_file()
        and portal_key.is_file()
        and portal_certificate.read_bytes() == certificate.read_bytes()
        and portal_key.read_bytes() == key.read_bytes()
    ) if server_current else False
    if server_current and portal_current:
        return False

    if server_current:
        # The leaf already matches the Network Plan, but an older Saslik may
        # have left the portal/API listener on a stale copy.
        with tempfile.TemporaryDirectory(prefix=".portal-cert-", dir=state) as directory:
            work = Path(directory)
            staged_key = work / "portal-key.pem"
            staged_certificate = work / "portal-cert.pem"
            shutil.copy2(key, staged_key)
            shutil.copy2(certificate, staged_certificate)
            staged_key.chmod(0o600)
            os.replace(staged_key, portal_key)
            os.replace(staged_certificate, portal_certificate)
        return True

    with tempfile.TemporaryDirectory(prefix=".server-cert-", dir=state) as directory:
        work = Path(directory)
        new_key = work / "srv-key.pem"
        request = work / "server.csr"
        extensions = work / "server.ext"
        new_certificate = work / "srv-cert.pem"
        _openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(new_key),
                 "-out", str(request), "-subj", "/CN=smithproxy-test")
        extensions.write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            f"subjectAltName=DNS:smithproxy-test,IP:{runtime.namespace_address},"
            f"IP:{runtime.host_address}\n",
            encoding="ascii",
        )
        _openssl("x509", "-req", "-in", str(request), "-CA", str(ca_certificate),
                 "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(new_certificate),
                 "-days", "365", "-sha256", "-extfile", str(extensions))
        new_key.chmod(0o600)
        # Smithproxy's portal/API listener uses the portal-* paths, while
        # other listeners use srv-*.  Stage a complete matching set before
        # replacing any live file so a failed copy never leaves mixed leafs.
        staged = {
            key: new_key,
            certificate: new_certificate,
            portal_key: work / "portal-key.pem",
            portal_certificate: work / "portal-cert.pem",
        }
        shutil.copy2(new_key, staged[portal_key])
        shutil.copy2(new_certificate, staged[portal_certificate])
        for destination, source in staged.items():
            os.replace(source, destination)
    return True


def initialize_state(lab: Path, template: str = "spider-sift", *,
                     instance: str = "default",
                     ca_cert: Path | None = None, ca_key: Path | None = None) -> bool:
    """Create state only for a new workspace; never rewrite existing config/CA."""
    state = lab / "state"
    certs = state / "certs/default"
    env = state / "state.env"
    config = active_config(state)
    existing = (config is not None, certs.exists(), env.exists())
    if any(existing):
        if not all(existing):
            raise RuntimeError(tr('Incomplete persistent state; config, CA and state.env must exist together.'))
        return False
    config = state / "smithproxy.cfg"
    if (ca_cert is None) != (ca_key is None):
        raise RuntimeError(tr('An existing CA requires both a certificate and a private key.'))
    if ca_cert is not None and ca_key is not None:
        _validate_ca_pair(ca_cert, ca_key)
    state.mkdir(parents=True, exist_ok=True)
    from .runtime import WorkspaceRuntime
    runtime = WorkspaceRuntime.for_workspace(lab, instance)
    certs.mkdir(parents=True)
    source = lab / "src/smithproxy"
    shutil.copy2(source / "etc/certs/default/sslca.json", certs / "sslca.json")
    if ca_cert is not None and ca_key is not None:
        shutil.copy2(ca_cert, certs / "ca-cert.pem")
        shutil.copy2(ca_key, certs / "ca-key.pem")
    else:
        ca_template = load_ca_template(lab)
        _openssl("req", "-x509", "-newkey", "rsa:3072", "-sha256", "-utf8",
                 "-days", str(ca_template["validity_days"]),
                 "-nodes", "-keyout", str(certs / "ca-key.pem"), "-out",
                 str(certs / "ca-cert.pem"), "-subj", _ca_subject(ca_template),
                 "-addext", "basicConstraints=critical,CA:TRUE",
                 "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    _openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout",
             str(certs / "srv-key.pem"), "-out", str(state / "server.csr"),
             "-subj", "/CN=smithproxy-test")
    extensions = state / "server.ext"
    extensions.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        f"subjectAltName=DNS:smithproxy-test,IP:{runtime.namespace_address},"
        f"IP:{runtime.host_address}\n",
        encoding="ascii",
    )
    _openssl("x509", "-req", "-in", str(state / "server.csr"), "-CA",
             str(certs / "ca-cert.pem"), "-CAkey", str(certs / "ca-key.pem"),
             "-CAcreateserial", "-out", str(certs / "srv-cert.pem"), "-days", "365",
             "-sha256", "-extfile", str(extensions))
    for prefix in ("portal", "cl"):
        shutil.copy2(certs / "srv-key.pem", certs / f"{prefix}-key.pem")
        shutil.copy2(certs / "srv-cert.pem", certs / f"{prefix}-cert.pem")
    for key in certs.glob("*-key.pem"):
        key.chmod(0o600)
    api_key = secrets.token_hex(24)
    spider_token = secrets.token_hex(24)
    _create_config(lab, api_key)
    from .routing import apply_starting_template
    apply_starting_template(lab, template)
    env.write_text(
        f"SMITHPROXY_API_KEY={api_key}\n"
        f"SPIDER_TOKEN={spider_token}\n"
        f"SMITHPROXY_API_URL=https://{runtime.namespace_address}:55580\n"
        f"SMITHPROXY_CONNECT_URL=http://{runtime.namespace_address}:33128\n"
        "SMITHPROXY_CALLBACK_URL=http://127.0.0.1:18080/webhook\n"
        f"SMITHPROXY_CA_CERT={certs / 'ca-cert.pem'}\n"
        f"SMITHPROXY_CLI={runtime.namespace_address}:55000\n",
        encoding="utf-8",
    )
    env.chmod(0o600)
    return True


def _create_config(lab: Path, api_key: str) -> None:
    state = lab / "state"
    source = lab / "src/smithproxy"
    certs = state / "certs/default"
    text = (source / "etc/smithproxy.cfg").read_text(encoding="utf-8")
    replacements = {
        "accept_tproxy = TRUE;": "accept_tproxy = TRUE;",
        "accept_redirect = TRUE;": "accept_redirect = FALSE;",
        "accept_socks = TRUE;": "accept_socks = TRUE;",
        "accept_http_connect = FALSE;": "accept_http_connect = TRUE;",
        'http_connect_port = "3128";': 'http_connect_port = "33128";',
        "http_connect_workers = 0;": "http_connect_workers = 1;",
        'certs_path = "/etc/smithproxy/certs/default/";': f'certs_path = "{certs}/";',
        'certs_ca_key_password = "smithproxy";': 'certs_ca_key_password = "";',
        'messages_dir = "/etc/smithproxy/msg/en/";': f'messages_dir = "{source / "etc/msg/en"}/";',
        "port = 50000;": "port = 55000;",
        'log_file = "/var/log/smithproxy/messages.%s.log";': f'log_file = "{state}/messages.%s.log";',
        'sslkeylog_file = "/var/log/smithproxy/sslkeylog.%s.log";': f'sslkeylog_file = "{state}/sslkeylog.%s.log";',
        'dir = "/var/smithproxy/data"': f'dir = "{state}"',
    }
    for old, new in replacements.items():
        if old not in text:
            raise RuntimeError(tr('Default Smithproxy config does not contain the expected value: {p1}', p1=f'{old}'))
        text = text.replace(old, new, 1)
    settings = f'''settings = {{
    accept_api = TRUE;
    http_api = {{
        keys = [ "{api_key}" ];
        key_timeout = 3600;
        key_extend_on_access = TRUE;
        loopback_only = FALSE;
        bind_address = "0.0.0.0";
        allow_api_header = TRUE;
        port = 55580;
        pam_login = FALSE;
    }};
    webhook = {{
        enabled = TRUE;
        url = "http://127.0.0.1:18080/webhook";
        tls_verify = FALSE;
        api_override = TRUE;
        ping_interval = 5;
        sift = TRUE;
        sift_url = "http://127.0.0.1:18081/webhook";
    }};
'''
    if "settings = {" not in text:
        raise RuntimeError(tr('Default Smithproxy config has no settings block.'))
    (state / "smithproxy.cfg").write_text(text.replace("settings = {", settings, 1),
                                           encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="saslik-workspace")
    parser.add_argument("action", choices=("sync", "build", "component-sync", "component-build",
                                           "viewer-sync", "viewer-install",
                                           "init", "bundle-save", "bundle-load", "bundle-clear",
                                           "discard-changes"))
    parser.add_argument("lab", type=Path)
    parser.add_argument("--ref", default="master")
    parser.add_argument("--template", choices=("spider-sift", "spider", "proxy"),
                        default="spider-sift")
    parser.add_argument("--ca-cert", type=Path)
    parser.add_argument("--ca-key", type=Path)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--component", choices=tuple(COMPONENT_SOURCES))
    parser.add_argument("--devel", action="store_true")
    parser.add_argument("--instance", default="default")
    args = parser.parse_args(argv)
    try:
        if args.action == "sync":
            sync(args.lab, args.ref, devel=args.devel)
        elif args.action == "build":
            build(args.lab, devel=args.devel)
        elif args.action == "viewer-sync":
            sync_viewer(args.lab)
        elif args.action == "viewer-install":
            install_viewer(args.lab)
        elif args.action == "component-sync":
            if not args.component:
                raise RuntimeError(tr('Missing --component.'))
            sync_component(args.lab, args.component, args.ref, devel=args.devel)
        elif args.action == "component-build":
            if not args.component:
                raise RuntimeError(tr('Missing --component.'))
            build_component(args.lab, args.component, devel=args.devel)
        elif args.action == "init":
            created = initialize_state(args.lab, args.template, instance=args.instance,
                                       ca_cert=args.ca_cert, ca_key=args.ca_key)
            renewed = ensure_runtime_server_certificate(args.lab, args.instance)
            print(tr('New persistent config and CA created.') if created
                  else tr('Persistent config and CA preserved unchanged.'))
            if renewed:
                print(tr('Server certificates renewed for the current Network Plan.'))
        elif args.action == "bundle-clear":
            (args.lab / "state/binary-bundle.json").unlink(missing_ok=True)
        elif args.action == "discard-changes":
            changed = discard_source_changes(args.lab, args.component)
            print(tr('Discarded local changes: ') + (", ".join(changed) if changed else tr('none')))
        elif not args.bundle:
            raise RuntimeError(tr('Binary bundle path is missing.'))
        elif args.action == "bundle-save":
            save_binary_bundle(args.lab, args.bundle)
        else:
            load_binary_bundle(args.lab, args.bundle)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"saslik-workspace: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

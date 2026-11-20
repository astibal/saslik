from __future__ import annotations

from .i18n import message as tr

import shlex
import shutil
import subprocess
from pathlib import Path

from .components import SystemdComponents
from .runtime import WorkspaceRuntime


DEBUG_COMPONENTS = {
    "smithproxy": ("build/smithproxy/smithproxy", 23450),
    "spider": ("build/spider/smithproxy-spider", 23451),
    "sift": ("build/sift/siftd", 23452),
    "lored": ("build/lore/lored/lored", 23455),
    "pcap-viewer": ("runtime/capera-venv/bin/capera", 23453),
    "pcap-storage": ("runtime/capera-venv/bin/capera-storage", 23454),
}
GDB_DEFAULT_COMMANDS = (
    "set pagination off",
    "set height 0",
    "set width 0",
    "set confirm off",
    "set print pretty on",
    "set print thread-events off",
    "set breakpoint pending on",
    "set debuginfod enabled off",
    "handle SIGPIPE nostop noprint pass",
)


def gdb_client_arguments(gdb: str, binary: Path, port: int) -> list[str]:
    command = [gdb, "-q", str(binary)]
    for setting in GDB_DEFAULT_COMMANDS:
        command.extend(("-ex", setting))
    command.extend(("-ex", f"target remote 127.0.0.1:{port}"))
    return command


def debug_unit(instance: str, component: str, lab: Path | None = None) -> str:
    if component not in DEBUG_COMPONENTS:
        raise ValueError(tr('This component cannot be debugged with gdbserver.'))
    runtime = (WorkspaceRuntime.for_workspace(lab, instance) if lab is not None
               else WorkspaceRuntime.for_instance(instance))
    return runtime.unit_name(f"gdb-{component}")


def component_binary(lab: Path, component: str) -> Path:
    try:
        relative, _ = DEBUG_COMPONENTS[component]
    except KeyError as exc:
        raise ValueError(tr('This component cannot be debugged with gdbserver.')) from exc
    binary = (lab.resolve() / relative).resolve()
    if not binary.is_relative_to(lab.resolve()) or not binary.is_file():
        raise RuntimeError(tr('Debug binary for component {p1} does not exist.', p1=f'{component}'))
    return binary


def start_gdbserver(lab: Path, instance: str, expose_address: str,
                    component: str) -> None:
    gdbserver = shutil.which("gdbserver")
    if not gdbserver:
        raise RuntimeError(tr('gdbserver is missing. Install the gdbserver package.'))
    status = SystemdComponents(lab, instance, expose_address, devel=True).status().get(component, {})
    pid = int(status.get("pid") or 0)
    if status.get("state") != "running" or not pid:
        raise RuntimeError(tr('Component {p1} is not running.', p1=f'{component}'))
    _, port = DEBUG_COMPONENTS[component]
    runtime = WorkspaceRuntime.for_workspace(lab, instance)
    unit = debug_unit(instance, component, lab)
    subprocess.run(["systemctl", "stop", unit], check=False,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    command = [
        "systemd-run", "--quiet", "--collect", "--service-type=exec",
        f"--unit={unit}", f"--slice={runtime.slice_name}",
        "--property=Restart=no", "--property=KillMode=control-group",
        gdbserver, "--once", "--attach", f"127.0.0.1:{port}", str(pid),
    ]
    result = subprocess.run(command, check=False, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or tr('Failed to start gdbserver.'))


def stop_gdbserver(lab: Path, instance: str, component: str) -> None:
    subprocess.run(["systemctl", "stop", debug_unit(instance, component, lab)], check=False,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def debug_status(lab: Path, instance: str) -> list[dict[str, object]]:
    result = []
    for component, (_, port) in DEBUG_COMPONENTS.items():
        runtime = WorkspaceRuntime.for_workspace(lab, instance)
        unit = debug_unit(instance, component, lab)
        state = subprocess.run(
            ["systemctl", "is-active", unit], check=False, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        ).stdout.strip()
        binary = component_binary(lab, component) if (lab / DEBUG_COMPONENTS[component][0]).is_file() else None
        service = subprocess.run(
            ["systemctl", "show", runtime.unit_name(component),
             "--property=ActiveState,MainPID"], check=False, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        ).stdout
        properties = dict(line.split("=", 1) for line in service.splitlines() if "=" in line)
        pid = int(properties.get("MainPID", "0") or 0)
        result.append({
            "component": component,
            "available": binary is not None,
            "active": state in {"active", "activating"},
            "running": properties.get("ActiveState") == "active" and pid > 0,
            "pid": pid or None,
            "port": port,
            "binary": str(binary) if binary else "",
            "command": shlex.join(gdb_client_arguments("gdb", binary, port)) if binary else "",
        })
    return result

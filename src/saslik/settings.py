from __future__ import annotations

from .i18n import message as tr

import ipaddress
import json
import os
import re
import tempfile
from pathlib import Path


GRETOM_SETTINGS = {
    "gretom_prefix": {"label": tr('File prefix'), "default": "gretom", "kind": "prefix",
                      "description": tr('Workspace, run ID and capture time will be appended.')},
    "gretom_interface": {"label": tr('Network interface'), "default": "auto", "kind": "interface",
                         "description": tr("auto = the host end of this workspace's interface.")},
    "gretom_rotate_seconds": {"label": tr('Rotate after seconds'), "default": 60, "kind": "integer",
                              "min": 0, "max": 86400, "description": tr('0 disables the time limit. Checked when a packet arrives.')},
    "gretom_rotate_mib": {"label": tr('Rotate after MiB'), "default": 64, "kind": "integer",
                          "min": 0, "max": 1048576, "description": tr('0 disables the size limit.')},
    "gretom_rotate_packets": {"label": tr('Rotate after packets'), "default": 0, "kind": "integer",
                              "min": 0, "max": 2147483647, "description": tr('0 disables the packet count limit.')},
    "gretom_midnight": {"label": tr('Rotate after midnight'), "default": False,
                        "description": tr('On the next packet during the midnight hour, if the file is older than one hour.')},
    "gretom_rotation_time": {"label": tr('Closing time in filename'), "default": True},
    "gretom_verbose": {"label": tr('Verbose logging'), "default": False,
                       "description": tr('Output for every packet; enable only for diagnostics.')},
}


def validate_gretom_setting(key: str, value: object) -> object:
    definition = GRETOM_SETTINGS[key]
    kind = definition.get("kind")
    valid = False
    if kind == "integer":
        valid = (type(value) is int and definition["min"] <= value <= definition["max"])
    elif kind in {"prefix", "interface"}:
        pattern = (r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}" if kind == "prefix"
                   else r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}")
        valid = isinstance(value, str) and re.fullmatch(pattern, value) is not None
    else:
        valid = type(value) is bool
    if not valid:
        raise ValueError(tr('Invalid value: {p1}', p1=f"{definition['label']}"))
    return value


def gretom_settings(lab: Path) -> dict[str, object]:
    values = load_settings(lab)
    return {key: validate_gretom_setting(key, values.get(key, definition["default"]))
            for key, definition in GRETOM_SETTINGS.items()}


SETTINGS = {
    **{key: {**definition, "secret": False, "component": "gretom"}
       for key, definition in GRETOM_SETTINGS.items()},
    "source_gretom": {"label": tr('GRE Tom source'), "secret": False, "default": "src", "choices": ("src",)},
    "ref_gretom": {"label": tr('GRE Tom branch / ref'), "secret": False, "default": "main"},
    "restart_gretom": {"label": "GRE Tom", "secret": False, "default": True},
    "api_allow_host_networks": {
        "label": tr('Host-connected networks'), "secret": False, "default": True,
    },
    "api_allow_tuntom": {
        "label": tr('Authenticated Tuntom clients'), "secret": False, "default": False,
    },
    "api_allowed_prefixes": {
        "label": tr('Additional trusted networks'), "secret": False, "default": "",
        "kind": "networks", "multiline": True,
    },
    "source_tuntom": {"label": tr('Tuntom source'), "secret": False, "default": "src", "choices": ("src",)},
    "ref_tuntom": {"label": tr('Tuntom branch / ref'), "secret": False, "default": "main"},
    "ipinfo_token": {
        "label": "ipinfo.io API token",
        "description": tr('Geolocation enrichment in Capera and the Lored database.'),
        "secret": True,
    },
    "license_issuer_key": {
        "label": tr('Licensing public key'),
        "description": tr("License issuer's Ed25519 public key."),
        "secret": True,
        "multiline": True,
    },
    "restart_smithproxy": {"label": "Smithproxy", "secret": False, "default": True},
    "restart_spider": {"label": "Spider", "secret": False, "default": True},
    "restart_sift": {"label": "Sift", "secret": False, "default": True},
    "restart_pcap_viewer": {"label": "Capera Capture Viewer", "secret": False, "default": True},
    "restart_pcap_storage": {"label": tr('Capture storage'), "secret": False, "default": True},
    "restart_lored": {"label": "Lored", "secret": False, "default": True},
    "restart_smithproxy_gui": {"label": "Smithproxy GUI", "secret": False, "default": True},
    "debug_build": {"label": tr('Debug build'), "secret": False, "default": False},
    "collect_coredumps": {"label": tr('Save core dump'), "secret": False, "default": True},
    "collect_backtraces": {"label": tr('Generate backtrace'), "secret": False, "default": True},
    "source_smithproxy": {"label": tr('Smithproxy source'), "secret": False, "default": "src", "choices": ("src", "bin")},
    "ref_smithproxy": {"label": tr('Smithproxy branch / ref'), "secret": False, "default": "master"},
    "source_spider": {"label": tr('Spider source'), "secret": False, "default": "src", "choices": ("src", "bin")},
    "ref_spider": {"label": tr('Spider branch / ref'), "secret": False, "default": "main"},
    "source_sift": {"label": tr('Sift source'), "secret": False, "default": "src", "choices": ("src", "bin")},
    "ref_sift": {"label": tr('Sift branch / ref'), "secret": False, "default": "main"},
    "source_pcap_viewer": {"label": tr('Capera source'), "secret": False, "default": "src", "choices": ("src", "bin")},
    "ref_pcap_viewer": {"label": tr('Capera branch / ref'), "secret": False, "default": "feature/capture-metadata"},
    "source_lored": {"label": tr('Lored source'), "secret": False, "default": "src", "choices": ("src", "bin")},
    "ref_lored": {"label": tr('Lored branch / ref'), "secret": False, "default": "main"},
    "source_smithproxy_gui": {"label": tr('Smithproxy GUI source'), "secret": False,
                              "default": "src", "choices": ("src",)},
    "ref_smithproxy_gui": {"label": tr('Smithproxy GUI branch / ref'), "secret": False,
                           "default": "main"},
    "source_keyway": {"label": tr('Smithproxy Keyway source'), "secret": False,
                       "default": "src", "choices": ("src",)},
    "ref_keyway": {"label": tr('Smithproxy Keyway branch / ref'), "secret": False,
                    "default": "main"},
}


def settings_path(lab: Path) -> Path:
    return lab / "state/workspace-settings.json"


def load_settings(lab: Path) -> dict[str, object]:
    path = settings_path(lab)
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(value, dict):
        return {}
    return {key: value[key] for key in SETTINGS if key in value}


def public_settings(lab: Path) -> dict[str, dict[str, object]]:
    values = load_settings(lab)
    result = {}
    for key, definition in SETTINGS.items():
        item = {"label": definition["label"], "secret": definition["secret"]}
        if definition["secret"]:
            item.update(description=definition.get("description", ""),
                        configured=bool(values.get(key)))
        else:
            item["value"] = values.get(key, definition.get("default", False))
        if definition.get("component"):
            for field in ("component", "kind", "description", "min", "max"):
                if field in definition:
                    item[field] = definition[field]
        result[key] = item
    return result


def update_settings(lab: Path, changes: dict[str, object]) -> None:
    unknown = set(changes) - set(SETTINGS)
    if unknown:
        raise ValueError(tr('Unknown setting: {p1}', p1=f"{', '.join(sorted(unknown))}"))
    values = load_settings(lab)
    for key, raw_value in changes.items():
        if key in GRETOM_SETTINGS:
            values[key] = validate_gretom_setting(key, raw_value)
        elif SETTINGS[key]["secret"]:
            value = str(raw_value).strip() if raw_value is not None else ""
            if "\0" in value or (not SETTINGS[key].get("multiline") and
                                   ("\n" in value or "\r" in value)):
                raise ValueError(tr('Invalid setting value: {p1}', p1=f'{key}'))
            if len(value) > 64 * 1024:
                raise ValueError(tr('Setting is too long: {p1}', p1=f'{key}'))
            if value:
                values[key] = value
            else:
                values.pop(key, None)
        elif "choices" in SETTINGS[key]:
            value = str(raw_value).strip()
            if value not in SETTINGS[key]["choices"]:
                raise ValueError(tr('Invalid setting value: {p1}', p1=f'{key}'))
            values[key] = value
        elif SETTINGS[key].get("kind") == "networks":
            raw = str(raw_value or "")
            if len(raw) > 8192 or "\0" in raw:
                raise ValueError(tr('Invalid setting value: {p1}', p1=f'{key}'))
            networks = []
            for line in raw.splitlines():
                candidate = line.strip()
                if not candidate or candidate.startswith("#"):
                    continue
                try:
                    network = ipaddress.ip_network(candidate, strict=False)
                except ValueError as exc:
                    raise ValueError(tr('Invalid IP prefix: {p1}', p1=f'{candidate}')) from exc
                canonical = str(network)
                if canonical not in networks:
                    networks.append(canonical)
            values[key] = "\n".join(networks)
        elif isinstance(SETTINGS[key].get("default"), str):
            value = str(raw_value).strip()
            if not value or len(value) > 200 or any(character in value for character in "\r\n\0"):
                raise ValueError(tr('Invalid setting value: {p1}', p1=f'{key}'))
            if key.startswith("ref_") and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,199}", value):
                raise ValueError(tr('Invalid Git ref: {p1}', p1=f'{value}'))
            values[key] = value
        else:
            if type(raw_value) is not bool:
                raise ValueError(tr('Setting {p1} must be yes/no.', p1=f"{SETTINGS[key]['label']}"))
            values[key] = raw_value
    path = settings_path(lab)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".workspace-settings-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(values, stream, indent=2, sort_keys=True)
            stream.write("\n")
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def provision_settings(lab: Path, changes: dict[str, object]) -> None:
    """Set previously missing secrets without exposing an update primitive."""
    current = load_settings(lab)
    unknown = set(changes) - set(SETTINGS)
    if unknown:
        raise ValueError(tr('Unknown setting: {p1}', p1=f"{', '.join(sorted(unknown))}"))
    for key, raw_value in changes.items():
        if SETTINGS[key]["secret"]:
            if current.get(key):
                raise ValueError(tr('Setting {p1} is already saved.', p1=f"{SETTINGS[key]['label']}"))
            value = str(raw_value).strip() if raw_value is not None else ""
            if not value:
                raise ValueError(tr('Value {p1} must not be empty.', p1=f"{SETTINGS[key]['label']}"))
    update_settings(lab, changes)


def component_environment(lab: Path, component: str) -> tuple[str, ...]:
    values = load_settings(lab)
    if component != "pcap-viewer" or not values.get("ipinfo_token"):
        return ()
    return (f"IPINFO_TOKEN={values['ipinfo_token']}",)


def component_restart_on_failure(lab: Path, component: str) -> bool:
    key = f"restart_{component.replace('-', '_')}"
    definition = SETTINGS.get(key)
    if not definition:
        return False
    value = load_settings(lab).get(key, definition.get("default", False))
    return value is True


def setting_value(lab: Path, key: str) -> object:
    definition = SETTINGS[key]
    return load_settings(lab).get(key, definition.get("default"))

from __future__ import annotations

from .i18n import message as tr

import json
import os
import socket
import ssl
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .probe_settings import data_root_for_lab, load as load_probe_settings


def _state_env(lab: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    try:
        lines = (lab / "state/state.env").read_text(encoding="utf-8").splitlines()
    except OSError:
        return result
    for line in lines:
        if "=" in line:
            key, value = line.split("=", 1)
            result[key] = value
    return result


def _http_check(url: str, headers: dict[str, str] | None = None,
                insecure: bool = False) -> dict[str, object]:
    started = time.perf_counter()
    request = urllib.request.Request(url, headers=headers or {})
    context = ssl._create_unverified_context() if insecure else None
    try:
        with urllib.request.urlopen(request, timeout=0.45, context=context) as response:
            body = response.read(4096)
            code = response.status
        detail = f"HTTP {code}"
        try:
            payload = json.loads(body)
            if isinstance(payload, dict):
                message = payload.get("status") or payload.get("state")
                if isinstance(message, (str, int, float, bool)):
                    detail += f" · {message}"
        except (UnicodeDecodeError, json.JSONDecodeError):
            pass
        return {"state": "ok" if 200 <= code < 300 else "degraded",
                "detail": detail, "latency_ms": round((time.perf_counter() - started) * 1000)}
    except urllib.error.HTTPError as exc:
        return {"state": "degraded", "detail": f"HTTP {exc.code}",
                "latency_ms": round((time.perf_counter() - started) * 1000)}
    except (OSError, urllib.error.URLError) as exc:
        reason = getattr(exc, "reason", exc)
        return {"state": "down", "detail": str(reason)[:80],
                "latency_ms": round((time.perf_counter() - started) * 1000)}


def _json_check(url: str, headers: dict[str, str] | None = None,
                insecure: bool = False) -> tuple[dict[str, object], dict[str, object]]:
    started = time.perf_counter()
    request = urllib.request.Request(url, headers=headers or {})
    context = ssl._create_unverified_context() if insecure else None
    try:
        with urllib.request.urlopen(request, timeout=0.45, context=context) as response:
            body = response.read(1024 * 1024)
            code = response.status
        payload = json.loads(body)
        if not isinstance(payload, dict):
            raise ValueError(tr('JSON is not an object'))
        check = {"state": "ok" if 200 <= code < 300 else "degraded",
                 "detail": f"HTTP {code}",
                 "latency_ms": round((time.perf_counter() - started) * 1000)}
        return check, payload
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        return ({"state": "degraded", "detail": str(exc)[:80],
                 "latency_ms": round((time.perf_counter() - started) * 1000)}, {})
    except urllib.error.HTTPError as exc:
        return ({"state": "degraded", "detail": f"HTTP {exc.code}",
                 "latency_ms": round((time.perf_counter() - started) * 1000)}, {})
    except (OSError, urllib.error.URLError) as exc:
        reason = getattr(exc, "reason", exc)
        return ({"state": "down", "detail": str(reason)[:80],
                 "latency_ms": round((time.perf_counter() - started) * 1000)}, {})


def _tcp_check(host: str, port: int) -> dict[str, object]:
    started = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=0.35):
            pass
        return {"state": "ok", "detail": tr('TCP accepts connections'),
                "latency_ms": round((time.perf_counter() - started) * 1000)}
    except OSError as exc:
        return {"state": "down", "detail": str(exc)[:80],
                "latency_ms": round((time.perf_counter() - started) * 1000)}


def _unix_check(path: Path) -> dict[str, object]:
    started = time.perf_counter()
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(0.35)
            client.connect(str(path))
        return {"state": "ok", "detail": tr('Unix socket accepts connections'),
                "latency_ms": round((time.perf_counter() - started) * 1000)}
    except OSError as exc:
        return {"state": "down", "detail": str(exc)[:80],
                "latency_ms": round((time.perf_counter() - started) * 1000)}


def interface_counters(interface: str = "ws001h", *, sysfs: Path = Path("/sys/class/net")) -> dict[str, object]:
    statistics = sysfs / interface / "statistics"
    names = ("rx_bytes", "rx_packets", "rx_errors", "rx_dropped",
             "tx_bytes", "tx_packets", "tx_errors", "tx_dropped")
    try:
        values = {name: int((statistics / name).read_text(encoding="ascii").strip())
                  for name in names}
    except (OSError, ValueError):
        return {"available": False, "interface": interface}
    return {"available": True, "interface": interface, **values}


def end_to_end_status(lab: Path) -> dict[str, object]:
    settings = load_probe_settings(data_root_for_lab(lab))
    path = lab / "state/e2e-health.json"
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(value, dict):
            raise ValueError(tr('result is not an object'))
    except (OSError, ValueError, json.JSONDecodeError):
        return {"available": False, "stale": True, "checks": {}, **settings}
    sampled_at = value.get("sampled_at")
    ttl = max(45, int(settings["interval"]) * 3) if settings["enabled"] else 30
    stale = (not isinstance(sampled_at, (int, float)) or
             time.time() - sampled_at > ttl)
    return {"available": True, **value, **settings, "stale": stale}


def collect(lab: Path, *, include_lored: bool = False,
            host_interface: str = "ws001h",
            namespace_address: str = "10.240.0.2",
            web_prefix: str = "/ws001",
            public_ports: dict[str, int] | None = None) -> dict[str, object]:
    ports = public_ports or {
        "api": 55580, "proxy": 33128, "spider": 18080, "sift": 18081,
        "lored": 8091, "pcap-storage": 15175, "pcap-viewer": 15174,
    }
    values = _state_env(lab)
    api_key = values.get("SMITHPROXY_API_KEY", "")
    checks = {
        "smithproxy": lambda: _http_check(
            f"https://{namespace_address}:55580/api/status/ping",
            {"X-API-Key": api_key} if api_key else {}, True),
        "http_proxy": lambda: _tcp_check("127.0.0.1", ports["proxy"]),
        "socks": lambda: _tcp_check(namespace_address, 1080),
        # The raw CLI is intentionally not exposed on the host. The portal
        # reaches the workspace-scoped relay directly, and health must verify
        # that same path instead of probing a removed localhost listener.
        "cli": lambda: (_unix_check(lab / "state/smithproxy-cli.sock")
                        if (lab / "state/smithproxy-cli.sock").exists()
                        else _tcp_check(namespace_address, 55000)),
        "spider": lambda: _http_check(
            f"https://{namespace_address}:18080/api/health", insecure=True),
    }
    if include_lored and (lab / "build/lore/lored/lored").is_file():
        checks["lored"] = lambda: _http_check(
            f"http://{namespace_address}:8091/readyz")
    smithproxy_gui = lab / "build/smithproxy-gui/smithproxy-gui"
    if smithproxy_gui.is_file() and os.access(smithproxy_gui, os.X_OK):
        checks["smithproxy_gui"] = lambda: _http_check(
            f"http://{namespace_address}:18082/healthz")
    if (lab / "runtime/capera-venv/bin/capera").is_file():
        checks["pcap_viewer"] = lambda: _http_check(
            f"https://{namespace_address}:15174{web_prefix}/viewer/readyz",
            {"Host": "127.0.0.1"}, True)
        try:
            storage_token = (lab / "state/pcap-viewer/storage.token").read_text(
                encoding="ascii").strip()
        except OSError:
            storage_token = ""
        checks["pcap_storage"] = lambda: _http_check(
            f"http://{namespace_address}:15175/readyz",
            ({"Authorization": f"Bearer {storage_token}", "Host": "127.0.0.1"}
             if storage_token else {"Host": "127.0.0.1"}))
    snapshots = {
        "listener_stats": lambda: _json_check(
            f"https://{namespace_address}:55580/api/diag/proxy/listener/stats",
            {"X-API-Key": api_key} if api_key else {}, True),
        "sift_stats": lambda: _json_check(
            f"http://{namespace_address}:18081/api/diagnostics"),
    }
    with ThreadPoolExecutor(max_workers=len(checks) + len(snapshots),
                            thread_name_prefix="saslik-health") as pool:
        futures = {name: pool.submit(callback) for name, callback in checks.items()}
        snapshot_futures = {name: pool.submit(callback)
                            for name, callback in snapshots.items()}
        results = {name: future.result() for name, future in futures.items()}
        values = {name: future.result() for name, future in snapshot_futures.items()}
    results["sift"] = values["sift_stats"][0]
    return {"checks": results, "traffic": interface_counters(host_interface),
            "listener_stats": values["listener_stats"][1],
            "sift_stats": values["sift_stats"][1],
            "end_to_end": end_to_end_status(lab), "sampled_at": time.time()}

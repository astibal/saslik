from __future__ import annotations

from .i18n import message as tr

import os
import re
import socket
from pathlib import Path

from .dns import DnsLookupError, query_txt
from .settings import setting_value


DEFAULT_SOCKET = Path("/run/saslik/licensing.sock")
DEFAULT_ISSUER = "saslik.io-authority"
MAX_RESPONSE = 64 * 1024

# Server authority for the commercial tunnel integration. Temporarily enabled
# in source until the commercial entitlement resolver is available. Package
# distribution and direct (non-tunnel) routing are not licensed by this switch.
TUNTOM_ENABLED = True
ISSUER_NAME = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


def tunnel_features() -> dict:
    # A source-build override is not evidence of a verified entitlement.
    return {"tuntom": TUNTOM_ENABLED,
            "tuntom_license": "development-override" if TUNTOM_ENABLED else "not-present"}


def require_tuntom() -> None:
    if not TUNTOM_ENABLED:
        raise EntitlementMissing("Tuntom tunneling requires a commercial entitlement.")


class LicensingError(RuntimeError):
    """The local licensing facade is unavailable or returned invalid data."""


class EntitlementMissing(LicensingError):
    """The facade is healthy, but the requested feature is not licensed."""


def _socket_path() -> Path:
    return Path(os.environ.get("SASLIK_LICENSING_SOCKET", str(DEFAULT_SOCKET)))


def _query(request: str, body: str = "", *, socket_path: Path | None = None) -> str:
    path = socket_path or _socket_path()
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(2.0)
            client.connect(str(path))
            client.sendall((request + "\n" + body).encode("utf-8"))
            client.shutdown(socket.SHUT_WR)
            chunks: list[bytes] = []
            size = 0
            while True:
                chunk = client.recv(4096)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_RESPONSE:
                    raise LicensingError(tr('Licensing service returned an oversized response.'))
                chunks.append(chunk)
    except (OSError, TimeoutError) as exc:
        raise LicensingError(
            tr('Licensing service is unavailable at {p1}.', p1=f'{path}')
        ) from exc
    try:
        response = b"".join(chunks).decode("utf-8").rstrip("\n")
    except UnicodeDecodeError as exc:
        raise LicensingError(tr('Licensing service did not return valid UTF-8.')) from exc
    if response.startswith("ERR "):
        raise LicensingError(tr('Licensing service rejected the request: {p1}', p1=f'{response[4:]}'))
    if not response.startswith("OK"):
        raise LicensingError(tr('Licensing service returned an invalid response.'))
    return response


def install_issuer(name: str, public_key: str,
                   *, socket_path: Path | None = None) -> None:
    allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
    if not name or any(character not in allowed for character in name):
        raise LicensingError(tr('Invalid license issuer name.'))
    encoded_size = len(public_key.encode("utf-8"))
    response = _query(
        f"INSTALL-ISSUER {name} {encoded_size}", public_key,
        socket_path=socket_path,
    )
    if response != f"OK issuer={name}":
        raise LicensingError(tr('Licensing service did not confirm the public key.'))


def install_signed_issuer(record: str, *, socket_path: Path | None = None) -> None:
    encoded_size = len(record.encode("utf-8"))
    response = _query(
        f"INSTALL-SIGNED-ISSUER {encoded_size}", record,
        socket_path=socket_path,
    )
    if not response.startswith("OK issuer="):
        raise LicensingError(tr('Licensing service did not confirm the DNS key.'))


def bootstrap_issuer(lab: Path, *, socket_path: Path | None = None) -> bool:
    """Install a root-signed operational key from DNS, or its verified cache."""
    name = os.environ.get("SASLIK_LICENSE_DNS_NAME", "_saslik-license.saslik.io")
    cache = lab / "state/licensing/dns-key.txt"
    record: str | None = None
    try:
        record = next((value for value in query_txt(name)
                       if value.startswith("v=saslik1;")), None)
    except DnsLookupError:
        pass

    if record is not None:
        install_signed_issuer(record, socket_path=socket_path)
        cache.parent.mkdir(parents=True, exist_ok=True)
        temporary = cache.with_suffix(".tmp")
        temporary.write_text(record + "\n", encoding="ascii")
        temporary.replace(cache)
        return True

    try:
        cached = cache.read_text(encoding="ascii").strip()
    except OSError:
        return False
    if not cached:
        return False
    install_signed_issuer(cached, socket_path=socket_path)
    return True


def workspace_issuer_status(lab: Path) -> dict[str, object]:
    """Describe workspace trust material without exposing public-key records."""
    if setting_value(lab, "license_issuer_key"):
        return {"source": "manual", "issuer": DEFAULT_ISSUER, "verified": True}

    cache = lab / "state/licensing/dns-key.txt"
    try:
        record = cache.read_text(encoding="ascii").strip()
    except OSError:
        return {"source": "none", "verified": False}
    fields: dict[str, str] = {}
    for field in record.split(";"):
        if "=" not in field:
            return {"source": "invalid-cache", "verified": False}
        key, value = field.split("=", 1)
        if not key or key in fields:
            return {"source": "invalid-cache", "verified": False}
        fields[key] = value
    issuer = fields.get("issuer", "")
    if fields.get("v") != "saslik1" or not ISSUER_NAME.fullmatch(issuer):
        return {"source": "invalid-cache", "verified": False}
    result: dict[str, object] = {
        "source": "dns-cache", "issuer": issuer, "verified": True,
    }
    for source, destination in (("not_before", "not_before"),
                                ("not_after", "not_after")):
        try:
            result[destination] = int(fields[source])
        except (KeyError, ValueError):
            pass
    return result


def license_grant(feature: str, component: str,
                  *, socket_path: Path | None = None) -> dict[str, str]:
    """Fail closed and return the component's signed, effective arguments."""
    entitlement = _query(f"HAS {feature}", socket_path=socket_path)
    if entitlement != "OK 1":
        if entitlement == "OK 0":
            raise EntitlementMissing(
                tr('Component {p1} requires a license with feature {p3}.', p1=f'{component}', p3=f'{feature}')
            )
        raise LicensingError(tr('Licensing service returned an invalid permission state.'))

    response = _query(f"ARGS {component}", socket_path=socket_path)
    fields = response.split("\t")
    if fields[0] != "OK":
        raise LicensingError(tr('Licensing service returned invalid arguments.'))
    result: dict[str, str] = {}
    for field in fields[1:]:
        if "=" not in field:
            raise LicensingError(tr('Licensing service returned an invalid argument.'))
        key, value = field.split("=", 1)
        if not key or key in result or any(character in value for character in "\r\n\0"):
            raise LicensingError(tr('Licensing service returned an invalid argument.'))
        result[key] = value
    return result


def licensing_report(*, socket_path: Path | None = None) -> dict:
    """Return the daemon's validated REPORT response as UI-safe data."""
    response = _query("REPORT", socket_path=socket_path)
    lines = response.splitlines()
    if not lines or lines[0] != "OK":
        raise LicensingError(tr('Licensing service returned an invalid report.'))

    report: dict = {"root": None, "signing": [], "licenses": []}
    for line in lines[1:]:
        fields = line.split("\t")
        if fields[0] == "ROOT" and len(fields) == 3:
            report["root"] = {"version": fields[1], "fingerprint": fields[2]}
        elif fields[0] == "SIGNING" and len(fields) == 4:
            report["signing"].append({
                "name": fields[1], "version": fields[2], "fingerprint": fields[3],
            })
        elif fields[0] == "LICENSE" and len(fields) >= 2:
            report["licenses"].append({"id": fields[1], "features": fields[2:]})
        else:
            raise LicensingError(tr('Licensing service returned an invalid report line.'))

    report["signing"].sort(key=lambda item: (item["name"], item["version"]))
    report["licenses"].sort(key=lambda item: item["id"])
    return report

"""Small local credential store for the TLS-protected Saslik portal."""
from __future__ import annotations

from .i18n import message as tr, SUPPORTED_LANGUAGES, normalize_language

import base64
import hashlib
import json
import os
import re
import secrets
import tempfile
import time
from pathlib import Path


PORTAL_USER = "saslik"
SCRYPT_N = 1 << 14
SCRYPT_R = 8
SCRYPT_P = 1
THEME_ID = re.compile(r"^[a-z][a-z0-9-]{0,47}$")
THEME_MODES = {"dark", "light", "system"}


def _password_record(password: str) -> dict[str, str | int]:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=SCRYPT_N,
                            r=SCRYPT_R, p=SCRYPT_P, dklen=32)
    return {"algorithm": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P,
            "salt": base64.b64encode(salt).decode("ascii"),
            "digest": base64.b64encode(digest).decode("ascii")}


def _read(path: Path) -> dict:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(tr('Credential store is not an object.'))
    return value


def _write(path: Path, password: dict | None, *, password_changed_at: float | None = None,
           last_login_at: float | None = None,
           appearance: dict[str, str] | None = None, language: str = "en") -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix=".portal-credentials-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump({"username": PORTAL_USER, "password": password,
                       "password_changed_at": password_changed_at,
                       "last_login_at": last_login_at,
                       "appearance": appearance, "language": normalize_language(language)}, stream)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _valid_record(value: object) -> bool:
    return isinstance(value, dict) and value.get("algorithm") == "scrypt" \
        and all(key in value for key in ("n", "r", "p", "salt", "digest"))


def ensure_portal_credentials(root: Path) -> tuple[str, bool, Path]:
    """Return portal state; false means first-access setup is still open."""
    path = root / "portal-credentials.json"
    try:
        value = _read(path)
        if value.get("username") != PORTAL_USER:
            raise ValueError(tr('Unexpected portal user.'))
        password = value.get("password")
        if _valid_record(password):
            path.chmod(0o600)
            return PORTAL_USER, True, path
        if password is None or password == "":
            path.chmod(0o600)
            return PORTAL_USER, False, path
        # Migrate the short-lived plaintext format without changing the password.
        if isinstance(password, str) and len(password) >= 12:
            _write(path, _password_record(password),
                   password_changed_at=value.get("password_changed_at") or time.time(),
                   last_login_at=value.get("last_login_at"),
                   appearance=_valid_appearance(value.get("appearance")),
                   language=normalize_language(value.get("language")))
            return PORTAL_USER, True, path
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
        pass

    _write(path, None)
    return PORTAL_USER, False, path


def verify_portal_password(path: Path, password: str) -> bool:
    try:
        record = _read(path).get("password")
        if not _valid_record(record):
            return False
        salt = base64.b64decode(record["salt"], validate=True)
        expected = base64.b64decode(record["digest"], validate=True)
        actual = hashlib.scrypt(password.encode("utf-8"), salt=salt,
                                n=int(record["n"]), r=int(record["r"]),
                                p=int(record["p"]), dklen=len(expected))
        return secrets.compare_digest(actual, expected)
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError):
        return False


def set_portal_password(path: Path, password: str) -> None:
    if not 12 <= len(password) <= 128:
        raise ValueError(tr('Password must contain between 12 and 128 characters.'))
    try:
        value = _read(path)
        last_login_at = value.get("last_login_at")
        appearance = _valid_appearance(value.get("appearance"))
        language = normalize_language(value.get("language"))
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        last_login_at = None
        appearance = None
        language = "en"
    _write(path, _password_record(password), password_changed_at=time.time(),
           last_login_at=last_login_at, appearance=appearance, language=language)


def record_portal_login(path: Path) -> float:
    """Persist a successful administrator login without changing its verifier."""
    value = _read(path)
    login_at = time.time()
    _write(path, value.get("password"),
           password_changed_at=value.get("password_changed_at"), last_login_at=login_at,
           appearance=_valid_appearance(value.get("appearance")),
                   language=normalize_language(value.get("language")))
    return login_at


def portal_account_info(path: Path) -> dict[str, float | None]:
    try:
        value = _read(path)
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return {"last_login_at": None, "password_changed_at": None}
    return {key: value.get(key) if isinstance(value.get(key), (int, float)) else None
            for key in ("last_login_at", "password_changed_at")}


def _valid_appearance(value: object) -> dict[str, str] | None:
    if not isinstance(value, dict):
        return None
    palette, mode = value.get("palette"), value.get("mode")
    if not isinstance(palette, str) or not THEME_ID.fullmatch(palette):
        return None
    if mode not in THEME_MODES:
        return None
    return {"palette": palette, "mode": mode}


def portal_appearance(path: Path) -> dict[str, str] | None:
    try:
        return _valid_appearance(_read(path).get("appearance"))
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return None


def set_portal_appearance(path: Path, appearance: object) -> dict[str, str]:
    valid = _valid_appearance(appearance)
    if valid is None:
        raise ValueError(tr('Invalid appearance preference.'))
    value = _read(path)
    _write(path, value.get("password"),
           password_changed_at=value.get("password_changed_at"),
           last_login_at=value.get("last_login_at"), appearance=valid,
           language=normalize_language(value.get("language")))
    return valid


def portal_language(path: Path) -> str:
    try:
        return normalize_language(_read(path).get("language"))
    except (OSError, ValueError, TypeError):
        return "en"


def set_portal_language(path: Path, language: object) -> str:
    if not isinstance(language, str) or language not in SUPPORTED_LANGUAGES:
        raise ValueError(tr("Invalid language preference."))
    value = _read(path)
    _write(path, value.get("password"),
           password_changed_at=value.get("password_changed_at"),
           last_login_at=value.get("last_login_at"),
           appearance=_valid_appearance(value.get("appearance")), language=language)
    return language

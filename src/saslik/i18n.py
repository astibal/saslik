"""English source messages and explicit, request-local translation.

The process locale never changes in response to an HTTP request. Background jobs
retain English messages; each client can render their structured parameters in its
own language. External tool output is deliberately left untouched.
"""
from __future__ import annotations

from contextvars import ContextVar
from contextlib import contextmanager
from functools import lru_cache, wraps
import re
from importlib.resources import files
import json
import os
from string import Formatter

SUPPORTED_LANGUAGES = ("en", "cs")
DEFAULT_LANGUAGE = "en"
_language: ContextVar[str | None] = ContextVar("saslik_language", default=None)


def normalize_language(value: object) -> str:
    return value if isinstance(value, str) and value in SUPPORTED_LANGUAGES else DEFAULT_LANGUAGE


@lru_cache(maxsize=None)
def catalog(language: str) -> dict[str, str]:
    if normalize_language(language) == "en":
        return {}
    return json.loads(files("saslik").joinpath("locales", language + ".json").read_text("utf-8"))


class Message(str):
    """A string-compatible message retaining its translation key and arguments."""

    def __new__(cls, source: str, parameters: dict[str, object]):
        instance = super().__new__(cls, source.format_map(parameters) if parameters else source)
        instance.source = source
        instance.parameters = parameters
        return instance

    def __add__(self, other):
        if not isinstance(other, str):
            return NotImplemented
        return Message('{p0}{p1}', {'p0': self, 'p1': other})

    def __radd__(self, other):
        if not isinstance(other, str):
            return NotImplemented
        return Message('{p0}{p1}', {'p0': other, 'p1': self})

    def __format__(self, format_spec):
        return format(str(self), format_spec)

    def __str__(self) -> str:
        return self.render(current_language())

    def render(self, language: str) -> str:
        template = catalog(language).get(self.source, self.source)
        parameters = {key: localize(value, language) for key, value in self.parameters.items()}
        return template.format_map(parameters) if parameters else template


def message(source: str, **parameters: object) -> Message:
    return Message(source, parameters)


def localize(value: object, language: str) -> object:
    """Translate owned messages without changing keys, identifiers or user data."""
    language = normalize_language(language)
    if isinstance(value, Message):
        return value.render(language)
    if isinstance(value, dict):
        return {key: localize(item, language) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [localize(item, language) for item in value]
    return value


def validate_catalog(translations: dict[str, str]) -> None:
    formatter = Formatter()
    for source, translated in translations.items():
        source_fields = {field for _, field, _, _ in formatter.parse(source) if field is not None}
        translated_fields = {field for _, field, _, _ in formatter.parse(translated) if field is not None}
        if source_fields != translated_fields:
            raise ValueError(f"Translation parameters differ: {source!r}")


def current_language() -> str:
    return _language.get() or normalize_language(os.environ.get("SASLIK_LANGUAGE"))


@contextmanager
def language_context(language: str):
    token = _language.set(normalize_language(language))
    try:
        yield
    finally:
        _language.reset(token)


def localized_request(method):
    @wraps(method)
    def wrapped(handler, *args, **kwargs):
        cookie = handler.headers.get("Cookie", "")
        selected = next((part.strip().partition("=")[2] for part in cookie.split(";")
                         if part.strip().startswith("saslik_language=")), "en")
        with language_context(selected):
            return method(handler, *args, **kwargs)
    return wrapped


@lru_cache(maxsize=1)
def _log_patterns():
    patterns = []
    for source, translated in catalog("cs").items():
        for language, template in (("en", source), ("cs", translated)):
            if "\n" in template:
                continue
            fields = re.findall(r"\{(p\d+)\}", template)
            parts = re.split(r"\{p\d+\}", template)
            # Avoid recognizing generic values or identifiers as log messages.
            if len("".join(parts).strip()) < 12:
                continue
            expression = "(.*?)".join(re.escape(part) for part in parts)
            patterns.append((len("".join(parts)), re.compile(expression), fields, source))
    return sorted(patterns, key=lambda item: item[0], reverse=True)


def localize_log(text: str, language: str) -> str:
    """Render recognized Saslik log lines; preserve unrelated component output."""
    rendered = []
    for line in text.splitlines(keepends=True):
        ending = "\n" if line.endswith("\n") else ""
        body = line[:-1] if ending else line
        for _, pattern, fields, source in _log_patterns():
            match = pattern.fullmatch(body)
            if match:
                parameters = dict(zip(fields, match.groups()))
                body = Message(source, parameters).render(language)
                break
        rendered.append(body + ending)
    return "".join(rendered)


@lru_cache(maxsize=None)
def browser_catalog(language: str) -> dict[str, str]:
    if normalize_language(language) == 'en':
        return {}
    return json.loads(files('saslik.web').joinpath('locales', language + '.json').read_text('utf-8'))


def localize_markup(source: str, language: str) -> str:
    """Translate owned server-rendered login text, preserving attributes and inputs."""
    import html
    from html.parser import HTMLParser

    translations = browser_catalog(language)
    if not translations:
        return source

    class Renderer(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.parts = []
            self.verbatim = 0

        def handle_starttag(self, tag, attrs):
            self.parts.append(self.get_starttag_text())
            if tag in ('script', 'style', 'textarea'):
                self.verbatim += 1

        def handle_startendtag(self, tag, attrs):
            self.parts.append(self.get_starttag_text())

        def handle_endtag(self, tag):
            self.parts.append(f'</{tag}>')
            if tag in ('script', 'style', 'textarea'):
                self.verbatim = max(0, self.verbatim - 1)

        def handle_data(self, data):
            if self.verbatim:
                self.parts.append(data)
            else:
                self.parts.append(html.escape(translations.get(data, data), quote=False))

        def handle_comment(self, data):
            self.parts.append(f'<!--{data}-->')

        def handle_decl(self, decl):
            self.parts.append(f'<!{decl}>')

    renderer = Renderer()
    renderer.feed(source)
    renderer.close()
    return ''.join(renderer.parts)

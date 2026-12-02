"""Strict URL normalization.

The rules here are mirrored exactly by ``js/src/urlnorm.js`` and both are verified against
``tests/fixtures/scope_conformance.json``. Anything ambiguous is rejected (fail closed).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urljoin

from .errors import UrlError

DEFAULT_PORTS = {"http": 80, "https": 443}

_URL_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*)://([^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$")
_BAD_CHARS = re.compile(r"[\x00-\x20\x7f\\]")
_HOST_RE = re.compile(r"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$")
_OCTET = r"(0|[1-9]\d?|1\d\d|2[0-4]\d|25[0-5])"
_IPV4_RE = re.compile(rf"^{_OCTET}(\.{_OCTET}){{3}}$")
_NUMERIC_LABEL_RE = re.compile(r"^(0x[0-9a-f]*|\d+)$")
_HEX2_RE = re.compile(r"^[0-9A-Fa-f]{2}$")
_UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


@dataclass(frozen=True)
class NormalizedUrl:
    scheme: str
    host: str
    port: int
    path: str
    query: str
    is_ip: bool

    @property
    def url(self) -> str:
        netloc = self.host
        if self.port != DEFAULT_PORTS[self.scheme]:
            netloc = f"{self.host}:{self.port}"
        query = f"?{self.query}" if self.query else ""
        return f"{self.scheme}://{netloc}{self.path}{query}"

    @property
    def origin(self) -> str:
        netloc = self.host
        if self.port != DEFAULT_PORTS[self.scheme]:
            netloc = f"{self.host}:{self.port}"
        return f"{self.scheme}://{netloc}"


def _encode_non_ascii(text: str) -> str:
    try:
        return "".join(
            c if ord(c) < 128 else "".join(f"%{b:02X}" for b in c.encode("utf-8")) for c in text
        )
    except UnicodeEncodeError as exc:
        raise UrlError("invalid unicode in URL") from exc


def normalize_host(raw: str) -> tuple[str, bool]:
    """Return (ascii_lowercase_host, is_ip). Rejects ambiguous or malformed hosts."""
    host = raw.lower()
    if host.endswith("."):
        host = host[:-1]
    if not host:
        raise UrlError("empty host")
    if host.startswith("["):
        raise UrlError("IPv6 literals are not supported")
    if any(ord(c) > 127 for c in host):
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise UrlError(f"invalid internationalized host: {raw!r}") from exc
    if not _HOST_RE.match(host):
        raise UrlError(f"invalid host: {raw!r}")
    last_label = host.rsplit(".", 1)[-1]
    if _NUMERIC_LABEL_RE.match(last_label):
        if _IPV4_RE.match(host):
            return host, True
        raise UrlError(f"ambiguous numeric host: {raw!r}")
    return host, False


def normalize_path(path: str) -> str:
    """Normalize percent-encoding and resolve dot segments. Rejects encoded separators."""
    if not path:
        return "/"
    if not path.startswith("/"):
        raise UrlError("path must start with '/'")
    path = _encode_non_ascii(path)
    out: list[str] = []
    i = 0
    while i < len(path):
        ch = path[i]
        if ch != "%":
            out.append(ch)
            i += 1
            continue
        hexpair = path[i + 1 : i + 3]
        if not _HEX2_RE.match(hexpair):
            raise UrlError("invalid percent-encoding in path")
        decoded = chr(int(hexpair, 16))
        if decoded in "/\\" or decoded == "\x00":
            raise UrlError("ambiguous encoded separator or NUL in path")
        out.append(decoded if decoded in _UNRESERVED else "%" + hexpair.upper())
        i += 3
    parts = "".join(out).split("/")
    stack: list[str] = []
    last_index = len(parts) - 2
    for idx, seg in enumerate(parts[1:]):
        is_last = idx == last_index
        if seg == ".":
            if is_last:
                stack.append("")
        elif seg == "..":
            if stack:
                stack.pop()
            if is_last:
                stack.append("")
        else:
            stack.append(seg)
    return "/" + "/".join(stack)


def normalize_url(raw: str) -> NormalizedUrl:
    if not isinstance(raw, str):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise UrlError("URL must be a string")
    if not raw:
        raise UrlError("empty URL")
    if _BAD_CHARS.search(raw):
        raise UrlError("URL contains whitespace, control characters, or backslash")
    match = _URL_RE.match(raw)
    if not match:
        raise UrlError("not an absolute URL with scheme://")
    scheme_raw, authority, path_raw, query_raw, _fragment = match.groups()
    scheme = scheme_raw.lower()
    if scheme not in DEFAULT_PORTS:
        raise UrlError(f"unsupported scheme: {scheme}")
    if "@" in authority:
        raise UrlError("userinfo in URL is not allowed")
    host_raw, port = authority, DEFAULT_PORTS[scheme]
    if authority.startswith("["):
        raise UrlError("IPv6 literals are not supported")
    if ":" in authority:
        host_raw, _, port_raw = authority.rpartition(":")
        if not re.fullmatch(r"[0-9]{1,5}", port_raw):
            raise UrlError("invalid port")
        port = int(port_raw)
        if not 1 <= port <= 65535:
            raise UrlError("port out of range")
    host, is_ip = normalize_host(host_raw)
    path = normalize_path(path_raw)
    query = _encode_non_ascii((query_raw or "")[1:])
    return NormalizedUrl(scheme, host, port, path, query, is_ip)


def resolve_location(base: str, location: str) -> str:
    """Resolve a redirect ``Location`` against ``base``. Raises UrlError on anything odd."""
    if not location:
        raise UrlError("empty redirect location")
    if _BAD_CHARS.search(location):
        raise UrlError("redirect location contains whitespace, control characters, or backslash")
    try:
        return urljoin(base, location)
    except ValueError as exc:
        raise UrlError(f"cannot resolve redirect location: {exc}") from exc

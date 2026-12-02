"""Deduplication helpers for URLs, responses, and findings."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from collections.abc import Callable, Iterable
from typing import TypeVar

from .errors import UrlError
from .urlnorm import normalize_url

T = TypeVar("T")

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_INT_RE = re.compile(r"^\d+$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_\-]{24,}$")
_VOLATILE_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b|\b[0-9a-f]{16,}\b|\d+",
    re.IGNORECASE,
)


def _segment_shape(seg: str) -> str:
    if _INT_RE.match(seg):
        return "{int}"
    if _UUID_RE.match(seg):
        return "{uuid}"
    if _HEX_RE.match(seg):
        return "{hex}"
    if _TOKEN_RE.match(seg) and re.search(r"\d", seg):
        return "{token}"
    return seg


def url_signature(url: str) -> str:
    """Collapse identifiers and drop query values: /users/42?x=1 and /users/43?x=2 collide."""
    n = normalize_url(url)
    segs = [_segment_shape(s) for s in n.path.split("/")]
    names = sorted({pair.split("=", 1)[0] for pair in n.query.split("&") if pair})
    query = ("?" + "&".join(names)) if names else ""
    return f"{n.scheme}://{n.host}:{n.port}{'/'.join(segs)}{query}"


def dedupe_urls(urls: Iterable[str]) -> dict[str, list[str]]:
    """Group URLs by signature. Unparseable URLs are grouped under ``'<invalid>'``."""
    groups: dict[str, list[str]] = defaultdict(list)
    for u in urls:
        try:
            groups[url_signature(u)].append(u)
        except UrlError:
            groups["<invalid>"].append(u)
    return dict(groups)


def response_fingerprint(status: int | None, content_type: str | None, body: bytes) -> str:
    """Stable-ish hash that ignores numbers, ids and whitespace (soft-404 / template detection)."""
    text = body.decode("utf-8", errors="replace")
    text = _VOLATILE_RE.sub("#", text)
    text = re.sub(r"\s+", " ", text).strip()
    ctype = (content_type or "").split(";")[0].strip().lower()
    digest = hashlib.sha256(f"{status}|{ctype}|{text}".encode()).hexdigest()
    return digest[:16]


def group_by(items: Iterable[T], key: Callable[[T], str]) -> dict[str, list[T]]:
    groups: dict[str, list[T]] = defaultdict(list)
    for item in items:
        groups[key(item)].append(item)
    return dict(groups)


def finding_dup_key(asset_url: str, vuln_class: str, parameter: str = "") -> str:
    """Key under which findings on the same endpoint/class/parameter are treated as duplicates."""
    try:
        where = url_signature(asset_url).split("?", 1)[0]
    except UrlError:
        where = asset_url.strip().lower()
    cls = re.sub(r"[^a-z0-9]+", "-", vuln_class.lower()).strip("-")
    param = parameter.strip().lower()
    return f"{where}|{cls}|{param}"

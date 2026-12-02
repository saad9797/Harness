"""Passive response analysis. Output is *leads to investigate manually*, never findings."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import ClassVar
from urllib.parse import urljoin

from .dedupe import response_fingerprint
from .httpclient import HttpResult

SECURITY_HEADERS = (
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
)
_ERROR_SIGNATURES = {
    "python_traceback": re.compile(r"Traceback \(most recent call last\)"),
    "java_stacktrace": re.compile(r"\bat [\w.$]+\([\w]+\.java:\d+\)"),
    "dotnet_stacktrace": re.compile(r"\bat [\w.]+\(.*\) in .+:line \d+"),
    "php_error": re.compile(r"(Fatal error|Warning|Notice): .+ on line \d+"),
    "sql_error": re.compile(r"SQLSTATE\[|ORA-\d{5}|You have an error in your SQL syntax"),
    "node_stacktrace": re.compile(r"\bat .+ \(.+\.js:\d+:\d+\)"),
}
_DIR_LISTING = re.compile(r"<title>Index of /|<h1>Index of /", re.IGNORECASE)
_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_SOURCEMAP = re.compile(r"//[#@]\s*sourceMappingURL=(\S+)")


@dataclass
class Observation:
    kind: str
    detail: str


@dataclass
class CookieInfo:
    name: str
    secure: bool
    http_only: bool
    same_site: str | None


@dataclass
class ResponseAnalysis:
    status: int | None
    content_type: str
    title: str | None
    body_sha256: str
    fingerprint: str
    security_headers: dict[str, str | None]
    cookies: list[CookieInfo]
    observations: list[Observation] = field(default_factory=list)


def parse_set_cookie(value: str) -> CookieInfo:
    parts = [p.strip() for p in value.split(";")]
    name = parts[0].split("=", 1)[0]
    attrs = {
        p.split("=", 1)[0].lower(): (p.split("=", 1)[1] if "=" in p else "") for p in parts[1:]
    }
    return CookieInfo(name, "secure" in attrs, "httponly" in attrs, attrs.get("samesite"))


def analyze_response(result: HttpResult) -> ResponseAnalysis:
    ctype = (result.header("content-type") or "").split(";")[0].strip().lower()
    text = result.text
    title_match = _TITLE.search(text) if "html" in ctype else None
    sec = {h: result.header(h) for h in SECURITY_HEADERS}
    cookies = [parse_set_cookie(v) for v in result.header_all("set-cookie")]
    analysis = ResponseAnalysis(
        status=result.status,
        content_type=ctype,
        title=re.sub(r"\s+", " ", title_match.group(1)).strip() if title_match else None,
        body_sha256=hashlib.sha256(result.body).hexdigest(),
        fingerprint=response_fingerprint(result.status, ctype, result.body),
        security_headers=sec,
        cookies=cookies,
    )
    obs = analysis.observations
    if "html" in ctype:
        for h in ("content-security-policy", "x-content-type-options"):
            if sec[h] is None:
                obs.append(Observation("missing_header", h))
        if sec["x-frame-options"] is None and not (sec["content-security-policy"] or "").count(
            "frame-ancestors"
        ):
            obs.append(Observation("missing_clickjacking_protection", "no XFO / frame-ancestors"))
    for c in cookies:
        if not c.secure:
            obs.append(Observation("cookie_missing_secure", c.name))
        if not c.http_only:
            obs.append(Observation("cookie_missing_httponly", c.name))
        if c.same_site is None:
            obs.append(Observation("cookie_missing_samesite", c.name))
    acao, acac = (
        result.header("access-control-allow-origin"),
        result.header("access-control-allow-credentials"),
    )
    if acao is not None:
        obs.append(Observation("cors_enabled", f"ACAO={acao} ACAC={acac}"))
    server = result.header("server")
    if server and re.search(r"\d", server):
        obs.append(Observation("server_version_disclosure", server))
    if result.header("x-powered-by"):
        obs.append(Observation("x_powered_by", result.header("x-powered-by") or ""))
    for name, rx in _ERROR_SIGNATURES.items():
        if rx.search(text):
            obs.append(Observation("error_signature", name))
    if _DIR_LISTING.search(text):
        obs.append(Observation("directory_listing", "index page detected"))
    sm = _SOURCEMAP.search(text) or result.header("sourcemap") or result.header("x-sourcemap")
    if sm:
        obs.append(Observation("sourcemap_reference", sm if isinstance(sm, str) else sm.group(1)))
    if result.truncated:
        obs.append(Observation("body_truncated", "response exceeded max_response_bytes"))
    return analysis


class _LinkParser(HTMLParser):
    _ATTRS: ClassVar[dict[str, str]] = {
        "a": "href",
        "link": "href",
        "script": "src",
        "img": "src",
        "iframe": "src",
        "form": "action",
        "source": "src",
    }

    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        wanted = self._ATTRS.get(tag)
        if wanted:
            for k, v in attrs:
                if k == wanted and v:
                    self.links.append(v.strip())


def extract_links(html: str, base_url: str) -> list[str]:
    """Absolute http(s) links found in HTML; deduplicated, order-preserving."""
    parser = _LinkParser()
    parser.feed(html)
    seen: dict[str, None] = {}
    for link in parser.links:
        if link.startswith(("#", "javascript:", "mailto:", "data:", "tel:")):
            continue
        try:
            absolute = urljoin(base_url, link)
        except ValueError:
            continue
        if absolute.startswith(("http://", "https://")):
            seen.setdefault(absolute.split("#", 1)[0], None)
    return list(seen)

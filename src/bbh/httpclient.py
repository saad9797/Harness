"""Scope-enforcing HTTP client.

Guarantees:
* every URL (initial and every redirect hop) passes the scope guard BEFORE any network I/O;
* redirects are followed manually; an out-of-scope hop stops the chain (never fetched);
* methods, headers, rate, concurrency, timeout, size and request budget come from the
  program config - nothing is defaulted here;
* auth-bearing headers are dropped when a redirect crosses origin.
"""

from __future__ import annotations

import http.client
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .errors import BudgetExceededError, RequestRejectedError
from .program import FORBIDDEN_HEADERS, ProgramConfig
from .ratelimit import RateLimiter
from .urlnorm import NormalizedUrl

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
CROSS_ORIGIN_STRIP = frozenset({"authorization", "cookie", "proxy-authorization"})


@dataclass
class HttpRequest:
    method: str
    url: str
    headers: dict[str, str]
    body: bytes | None = None


@dataclass
class RawResponse:
    status: int
    headers: list[tuple[str, str]]
    body: bytes
    truncated: bool = False


Transport = Callable[[HttpRequest, float, int], RawResponse]


@dataclass
class RedirectHop:
    url: str
    status: int
    location: str


@dataclass
class HttpResult:
    request_url: str
    final_url: str
    method: str
    status: int | None = None
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    truncated: bool = False
    elapsed: float = 0.0
    redirects: list[RedirectHop] = field(default_factory=list)
    blocked_redirect: str | None = None
    error: str | None = None

    def header(self, name: str) -> str | None:
        lname = name.lower()
        for k, v in self.headers:
            if k.lower() == lname:
                return v
        return None

    def header_all(self, name: str) -> list[str]:
        lname = name.lower()
        return [v for k, v in self.headers if k.lower() == lname]

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


def default_transport(req: HttpRequest, timeout: float, max_bytes: int) -> RawResponse:
    parts = urlsplit(req.url)
    host = parts.hostname or ""
    cls = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
    conn = cls(host, parts.port, timeout=timeout)
    try:
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        conn.request(req.method, target, body=req.body, headers=req.headers)
        resp = conn.getresponse()
        data = resp.read(max_bytes + 1)
        truncated = len(data) > max_bytes
        return RawResponse(resp.status, list(resp.getheaders()), data[:max_bytes], truncated)
    finally:
        conn.close()


EventHook = Callable[[dict[str, object]], None]


class ScopedClient:
    def __init__(
        self,
        program: ProgramConfig,
        *,
        transport: Transport = default_transport,
        limiter: RateLimiter | None = None,
        on_event: EventHook | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.program = program
        self._t = program.testing
        self._guard = program.scope
        self._transport = transport
        self._limiter = limiter or RateLimiter(self._t.rate_limit_rps)
        self._sem = threading.BoundedSemaphore(self._t.max_concurrency)
        self._on_event = on_event
        self._clock = clock
        self._count = 0
        self._count_lock = threading.Lock()

    @property
    def requests_made(self) -> int:
        return self._count

    def _reserve(self) -> None:
        with self._count_lock:
            if self._t.max_requests is not None and self._count >= self._t.max_requests:
                raise BudgetExceededError(f"max_requests={self._t.max_requests} reached")
            self._count += 1

    def _build_headers(self, extra: Mapping[str, str] | None) -> dict[str, str]:
        headers = {"User-Agent": self._t.user_agent, "Accept-Encoding": "identity"}
        headers.update(self._t.required_headers)
        for name, value in (extra or {}).items():
            if name.lower() in FORBIDDEN_HEADERS:
                raise RequestRejectedError(f"header {name!r} may not be set per-request")
            if "\r" in name + value or "\n" in name + value:
                raise RequestRejectedError("header injection attempt (CR/LF)")
            for existing in [k for k in headers if k.lower() == name.lower()]:
                del headers[existing]
            headers[name] = value
        return headers

    def _emit(self, **event: object) -> None:
        if self._on_event:
            self._on_event({"ts": time.time(), **event})

    def request(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        follow_redirects: bool = True,
    ) -> HttpResult:
        """Perform one scoped request chain. Raises OutOfScopeError for the initial URL."""
        method = method.upper()
        if method not in self._t.allowed_methods:
            raise RequestRejectedError(f"method {method} not in testing.allowed_methods")
        current: NormalizedUrl = self._guard.require(url)
        hdrs = self._build_headers(headers)
        result = HttpResult(request_url=current.url, final_url=current.url, method=method)
        started = self._clock()
        while True:
            self._reserve()
            self._limiter.acquire()
            req = HttpRequest(method, current.url, dict(hdrs), body)
            try:
                with self._sem:
                    raw = self._transport(req, self._t.timeout_seconds, self._t.max_response_bytes)
            except (OSError, http.client.HTTPException) as exc:
                result.error = f"{type(exc).__name__}: {exc}"
                self._emit(method=method, url=current.url, status=None, error=result.error)
                break
            result.final_url = current.url
            result.status = raw.status
            result.headers = raw.headers
            result.body = raw.body
            result.truncated = raw.truncated
            self._emit(method=method, url=current.url, status=raw.status, error=None)
            location = next((v for k, v in raw.headers if k.lower() == "location"), None)
            if not (follow_redirects and raw.status in REDIRECT_STATUSES and location):
                break
            decision = self._guard.check_redirect(current.url, location)
            result.redirects.append(RedirectHop(current.url, raw.status, location))
            if not decision.allowed or decision.url is None:
                result.blocked_redirect = f"{location!r}: {decision.reason}"
                self._emit(method=method, url=location, status=None, blocked=decision.reason)
                break
            if len(result.redirects) > self._t.max_redirects:
                result.error = f"too many redirects (max_redirects={self._t.max_redirects})"
                break
            nxt = self._guard.require(decision.url)
            if nxt.origin != current.origin:
                hdrs = {k: v for k, v in hdrs.items() if k.lower() not in CROSS_ORIGIN_STRIP}
            if raw.status in (301, 302, 303) and method not in ("GET", "HEAD"):
                method, body = "GET", None
                hdrs = {k: v for k, v in hdrs.items() if k.lower() != "content-type"}
            current = nxt
        result.elapsed = self._clock() - started
        return result

    def fetch_many(
        self, urls: Iterable[str], *, follow_redirects: bool = True
    ) -> list[HttpResult | Exception]:
        """GET many URLs with bounded concurrency. Per-URL failures are returned, not raised."""

        def one(u: str) -> HttpResult | Exception:
            try:
                return self.request(u, follow_redirects=follow_redirects)
            except Exception as exc:
                return exc

        with ThreadPoolExecutor(max_workers=self._t.max_concurrency) as pool:
            return list(pool.map(one, urls))

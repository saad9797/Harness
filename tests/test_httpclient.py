from __future__ import annotations

import threading
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest

from bbh.errors import BudgetExceededError, OutOfScopeError, RequestRejectedError
from bbh.httpclient import (
    HttpRequest,
    RawResponse,
    ScopedClient,
    default_transport,
)
from bbh.program import ProgramConfig, parse_program
from bbh.ratelimit import RateLimiter

from .conftest import program_dict


class FakeNet:
    """Scripted transport: maps URL -> response, records every request that 'hits the wire'."""

    def __init__(self, routes: dict[str, RawResponse | Exception]) -> None:
        self.routes = routes
        self.sent: list[HttpRequest] = []

    def __call__(self, req: HttpRequest, timeout: float, max_bytes: int) -> RawResponse:
        self.sent.append(req)
        r = self.routes.get(req.url, RawResponse(404, [], b"nope"))
        if isinstance(r, Exception):
            raise r
        return r


def redirect(to: str, status: int = 302) -> RawResponse:
    return RawResponse(status, [("Location", to)], b"")


def client(net: FakeNet, program: ProgramConfig, **kw: Any) -> ScopedClient:
    return ScopedClient(program, transport=net, **kw)


def test_out_of_scope_initial_url_never_hits_network(program: ProgramConfig) -> None:
    net = FakeNet({})
    with pytest.raises(OutOfScopeError):
        client(net, program).request("https://evil.test/")
    assert net.sent == []


def test_headers_user_agent_and_required_headers(program: ProgramConfig) -> None:
    net = FakeNet({"https://app.example.test/": RawResponse(200, [], b"ok")})
    client(net, program).request("https://app.example.test/", headers={"X-Extra": "1"})
    h = net.sent[0].headers
    assert h["User-Agent"] == "bbh-test/1.0"
    assert h["X-Test-Header"] == "from-policy"
    assert h["X-Extra"] == "1"


def test_per_request_header_overrides_case_insensitively(program: ProgramConfig) -> None:
    net = FakeNet({"https://app.example.test/": RawResponse(200, [], b"")})
    client(net, program).request("https://app.example.test/", headers={"user-agent": "custom"})
    assert [k for k in net.sent[0].headers if k.lower() == "user-agent"] == ["user-agent"]


@pytest.mark.parametrize("name", ["Host", "content-length", "Transfer-Encoding"])
def test_forbidden_headers_rejected(program: ProgramConfig, name: str) -> None:
    with pytest.raises(RequestRejectedError):
        client(FakeNet({}), program).request("https://app.example.test/", headers={name: "x"})


def test_header_injection_rejected(program: ProgramConfig) -> None:
    with pytest.raises(RequestRejectedError):
        client(FakeNet({}), program).request(
            "https://app.example.test/", headers={"X-A": "v\r\nEvil: 1"}
        )


def test_method_allowlist(program: ProgramConfig) -> None:
    net = FakeNet({})
    with pytest.raises(RequestRejectedError):
        client(net, program).request("https://app.example.test/", method="POST")
    assert net.sent == []


def test_in_scope_redirect_followed(program: ProgramConfig) -> None:
    net = FakeNet(
        {
            "https://app.example.test/a": redirect("/b"),
            "https://app.example.test/b": RawResponse(200, [], b"done"),
        }
    )
    r = client(net, program).request("https://app.example.test/a")
    assert r.status == 200 and r.final_url == "https://app.example.test/b"
    assert [h.url for h in r.redirects] == ["https://app.example.test/a"]


@pytest.mark.parametrize(
    "target",
    [
        "https://evil.test/",
        "//evil.test/",
        "https://admin.example.test/",
        "http://app.example.test/",
    ],
)
def test_out_of_scope_redirect_is_not_followed(program: ProgramConfig, target: str) -> None:
    net = FakeNet({"https://app.example.test/a": redirect(target)})
    r = client(net, program).request("https://app.example.test/a")
    assert r.blocked_redirect is not None
    assert r.status == 302
    assert len(net.sent) == 1  # the blocked hop was never requested


def test_redirect_limit(program: ProgramConfig) -> None:
    routes: dict[str, RawResponse | Exception] = {
        f"https://app.example.test/{i}": redirect(f"/{i + 1}") for i in range(10)
    }
    net = FakeNet(routes)
    r = client(net, program).request("https://app.example.test/0")
    assert r.error and "too many redirects" in r.error
    assert len(net.sent) == 4  # initial + max_redirects(3)


def test_no_follow_option(program: ProgramConfig) -> None:
    net = FakeNet({"https://app.example.test/a": redirect("/b")})
    r = client(net, program).request("https://app.example.test/a", follow_redirects=False)
    assert r.status == 302 and len(net.sent) == 1


def test_auth_headers_dropped_on_cross_origin_redirect() -> None:
    d = program_dict()
    d["testing"]["max_redirects"] = 5
    prog = parse_program(d)
    net = FakeNet(
        {
            "https://app.example.test/a": redirect("https://other.example.test/b"),
            "https://other.example.test/b": RawResponse(200, [], b""),
        }
    )
    client(net, prog).request(
        "https://app.example.test/a", headers={"Authorization": "Bearer x", "Cookie": "s=1"}
    )
    assert "Authorization" in net.sent[0].headers
    assert not {"authorization", "cookie"} & {k.lower() for k in net.sent[1].headers}
    assert net.sent[1].headers["X-Test-Header"] == "from-policy"  # policy headers persist


def test_same_origin_redirect_keeps_auth(program: ProgramConfig) -> None:
    net = FakeNet(
        {
            "https://app.example.test/a": redirect("/b"),
            "https://app.example.test/b": RawResponse(200, [], b""),
        }
    )
    client(net, program).request("https://app.example.test/a", headers={"Authorization": "x"})
    assert net.sent[1].headers["Authorization"] == "x"


def test_post_redirect_downgrades_to_get() -> None:
    d = program_dict()
    d["testing"]["allowed_methods"] = ["GET", "POST"]
    prog = parse_program(d)
    net = FakeNet(
        {
            "https://app.example.test/a": redirect("/b", 302),
            "https://app.example.test/b": RawResponse(200, [], b""),
        }
    )
    client(net, prog).request("https://app.example.test/a", method="POST", body=b"x=1")
    assert [r.method for r in net.sent] == ["POST", "GET"]
    assert net.sent[1].body is None


def test_request_budget() -> None:
    d = program_dict()
    d["testing"]["max_requests"] = 2
    net = FakeNet({"https://app.example.test/": RawResponse(200, [], b"")})
    c = client(net, parse_program(d))
    c.request("https://app.example.test/")
    c.request("https://app.example.test/")
    with pytest.raises(BudgetExceededError):
        c.request("https://app.example.test/")
    assert len(net.sent) == 2 and c.requests_made == 2


def test_transport_error_becomes_result_error(program: ProgramConfig) -> None:
    net = FakeNet({"https://app.example.test/": TimeoutError("timed out")})
    r = client(net, program).request("https://app.example.test/")
    assert r.status is None and r.error and "TimeoutError" in r.error


def test_events_emitted(program: ProgramConfig) -> None:
    events: list[dict[str, object]] = []
    net = FakeNet({"https://app.example.test/a": redirect("https://evil.test/")})
    client(net, program, on_event=events.append).request("https://app.example.test/a")
    assert events[0]["status"] == 302
    assert "blocked" in events[1]


def test_rate_limiter_is_applied(program: ProgramConfig) -> None:
    now = [0.0]
    sleeps: list[float] = []

    def sleep(s: float) -> None:
        sleeps.append(s)
        now[0] += s

    limiter = RateLimiter(2.0, clock=lambda: now[0], sleep=sleep)
    net = FakeNet({"https://app.example.test/": RawResponse(200, [], b"")})
    c = client(net, program, limiter=limiter)
    for _ in range(3):
        c.request("https://app.example.test/")
    assert sleeps == pytest.approx([0.5, 0.5])


def test_fetch_many_returns_errors_instead_of_raising(program: ProgramConfig) -> None:
    net = FakeNet({"https://app.example.test/ok": RawResponse(200, [], b"")})
    out = client(net, program).fetch_many(["https://app.example.test/ok", "https://evil.test/"])
    assert out[0].status == 200  # type: ignore[union-attr]
    assert isinstance(out[1], OutOfScopeError)


def test_concurrency_never_exceeds_limit(program: ProgramConfig) -> None:
    active = peak = 0
    lock = threading.Lock()
    gate = threading.Event()

    def transport(req: HttpRequest, timeout: float, max_bytes: int) -> RawResponse:
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        gate.wait(0.05)
        with lock:
            active -= 1
        return RawResponse(200, [], b"")

    c = ScopedClient(program, transport=transport)  # max_concurrency = 2
    c.fetch_many([f"https://app.example.test/{i}" for i in range(8)])
    assert 1 <= peak <= 2


# ---- real sockets: default transport against a local server -------------------------------


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/redir":
            self.send_response(302)
            self.send_header("Location", "http://evil.test/")
            self.end_headers()
            return
        body = f"ua={self.headers.get('User-Agent')};x={self.headers.get('X-Test-Header')}".encode()
        body += b"A" * 5000
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def local_server() -> Iterator[int]:
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv.server_address[1]
    srv.shutdown()
    t.join()


def _local_program(port: int) -> ProgramConfig:
    d = program_dict()
    d["scope"] = {
        "allowed_schemes": ["http"],
        "in_scope": [{"host": "127.0.0.1", "ports": [port]}],
    }
    return parse_program(d)


def test_real_transport_headers_truncation_and_blocked_redirect(local_server: int) -> None:
    c = ScopedClient(_local_program(local_server))
    r = c.request(f"http://127.0.0.1:{local_server}/")
    assert r.status == 200
    assert r.text.startswith("ua=bbh-test/1.0;x=from-policy")
    assert r.truncated and len(r.body) == 1000
    blocked = c.request(f"http://127.0.0.1:{local_server}/redir")
    assert blocked.status == 302 and blocked.blocked_redirect


def test_real_transport_connection_error_is_reported() -> None:
    prog = _local_program(9)  # discard port: nothing listening
    r = ScopedClient(prog).request("http://127.0.0.1:9/")
    assert r.status is None and r.error


def test_default_transport_is_callable() -> None:
    fn: Callable[..., RawResponse] = default_transport
    assert callable(fn)

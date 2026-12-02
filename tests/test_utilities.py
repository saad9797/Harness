"""Ratelimit, dedupe, analysis, inventory."""

from __future__ import annotations

import json
import threading

import pytest

from bbh.analysis import analyze_response, extract_links, parse_set_cookie
from bbh.dedupe import (
    dedupe_urls,
    finding_dup_key,
    group_by,
    response_fingerprint,
    url_signature,
)
from bbh.httpclient import HttpResult
from bbh.inventory import UrlInventory
from bbh.program import ProgramConfig
from bbh.ratelimit import RateLimiter
from bbh.state import StateDB


def test_ratelimiter_spacing_and_validation() -> None:
    now = [10.0]
    waits: list[float] = []
    rl = RateLimiter(4.0, clock=lambda: now[0], sleep=waits.append)
    assert rl.acquire() == 0
    assert rl.acquire() == pytest.approx(0.25)
    with pytest.raises(ValueError):
        RateLimiter(0)


def test_ratelimiter_thread_safe_total_spacing() -> None:
    now = [0.0]
    lock = threading.Lock()
    waits: list[float] = []

    def sleep(s: float) -> None:
        with lock:
            waits.append(s)

    rl = RateLimiter(10.0, clock=lambda: now[0], sleep=sleep)
    threads = [threading.Thread(target=rl.acquire) for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(waits) == pytest.approx([0.1, 0.2, 0.3, 0.4])


# ---- dedupe -----------------------------------------------------------------------------


def test_url_signature_collapses_ids_and_query_values() -> None:
    a = url_signature("https://app.example.test/users/42/orders?b=1&a=2")
    b = url_signature("https://app.example.test/users/9001/orders?a=9&b=8")
    assert a == b
    assert url_signature("https://app.example.test/users/me") != a
    uuid = url_signature("https://app.example.test/f/123e4567-e89b-12d3-a456-426614174000")
    assert uuid.endswith("/f/{uuid}")


def test_dedupe_urls_groups_and_flags_invalid() -> None:
    groups = dedupe_urls(
        ["https://a.test/u/1", "https://a.test/u/2", "https://a.test/x", "not a url"]
    )
    assert len(groups) == 3 and groups["<invalid>"] == ["not a url"]


def test_response_fingerprint_ignores_volatile_values() -> None:
    a = response_fingerprint(404, "text/html; charset=utf-8", b"<p>Not found 12345 at 10:01</p>")
    b = response_fingerprint(404, "text/html", b"<p>Not   found 999 at 22:59</p>")
    c = response_fingerprint(200, "text/html", b"<p>Not found 12345 at 10:01</p>")
    assert a == b and a != c


def test_group_by_and_dup_key() -> None:
    assert group_by(["aa", "ab", "b"], lambda s: s[0]) == {"a": ["aa", "ab"], "b": ["b"]}
    k1 = finding_dup_key("https://a.test/api/users/5?x=1", "IDOR", "id")
    k2 = finding_dup_key("https://a.test/api/users/77", "idor", "ID")
    assert k1 == k2
    assert k1 != finding_dup_key("https://a.test/api/users/5", "XSS", "id")
    assert finding_dup_key("garbage", "X").startswith("garbage|")


# ---- analysis ---------------------------------------------------------------------------


def result(headers: list[tuple[str, str]], body: str, status: int = 200) -> HttpResult:
    return HttpResult("https://a.test/", "https://a.test/", "GET", status, headers, body.encode())


def test_analyze_flags_headers_cookies_and_errors() -> None:
    r = result(
        [
            ("Content-Type", "text/html"),
            ("Server", "nginx/1.18.0"),
            ("X-Powered-By", "PHP/7"),
            ("Set-Cookie", "sid=abc; Path=/"),
            ("Set-Cookie", "ok=1; Secure; HttpOnly; SameSite=Lax"),
            ("Access-Control-Allow-Origin", "*"),
        ],
        "<html><title> Hi\n there </title>Traceback (most recent call last)\n"
        "<h1>Index of /</h1></html>"
        "\n//# sourceMappingURL=app.js.map",
    )
    a = analyze_response(r)
    kinds = {(o.kind, o.detail) for o in a.observations}
    assert a.title == "Hi there"
    assert ("missing_header", "content-security-policy") in kinds
    assert ("cookie_missing_secure", "sid") in kinds
    assert ("cookie_missing_httponly", "sid") in kinds
    assert not any(k == "cookie_missing_secure" and d == "ok" for k, d in kinds)
    assert ("server_version_disclosure", "nginx/1.18.0") in kinds
    assert ("error_signature", "python_traceback") in kinds
    assert ("directory_listing", "index page detected") in kinds
    assert ("sourcemap_reference", "app.js.map") in kinds
    assert any(k == "cors_enabled" for k, _ in kinds)


def test_analyze_clean_json_has_no_html_header_noise() -> None:
    a = analyze_response(result([("Content-Type", "application/json")], '{"ok": true}'))
    assert a.observations == [] and a.title is None
    assert len(a.body_sha256) == 64


def test_truncation_observation() -> None:
    r = result([], "x")
    r.truncated = True
    assert any(o.kind == "body_truncated" for o in analyze_response(r).observations)


def test_parse_set_cookie() -> None:
    c = parse_set_cookie("a=b; Secure; SameSite=Strict")
    assert (c.name, c.secure, c.http_only, c.same_site) == ("a", True, False, "Strict")


def test_extract_links() -> None:
    html = (
        '<a href="/a">x</a><a href="#top">t</a><a href="javascript:void(0)">j</a>'
        '<script src="https://cdn.test/app.js"></script><form action="post"></form>'
        '<a href="/a#frag">dup</a><img src="data:image/png;base64,AAAA">'
    )
    assert extract_links(html, "https://a.test/dir/page") == [
        "https://a.test/a",
        "https://cdn.test/app.js",
        "https://a.test/dir/post",
    ]


# ---- inventory --------------------------------------------------------------------------


def test_inventory_scope_flagging_dedupe_and_export(db: StateDB, program: ProgramConfig) -> None:
    inv = UrlInventory(db, program.scope, program.key)
    stats = inv.add_many(
        [
            "https://app.example.test/users/1",
            "https://app.example.test/users/2",
            "https://app.example.test/users/1#again",
            "https://evil.test/x",
            "garbage",
        ],
        source="test",
    )
    assert (stats.added, stats.existing, stats.out_of_scope, stats.invalid) == (3, 1, 1, 1)
    assert [e.url for e in inv.entries()] == [
        "https://app.example.test/users/1",
        "https://app.example.test/users/2",
    ]
    assert len(inv.entries(in_scope_only=False)) == 3
    assert len(inv.unique_by_signature()) == 1
    assert json.loads(inv.export_json())[0]["in_scope"] is True
    assert inv.export_csv().splitlines()[0].startswith("url,host,path")


def test_inventory_records_response(db: StateDB, program: ProgramConfig) -> None:
    inv = UrlInventory(db, program.scope, program.key)
    inv.add("https://app.example.test/", "t")
    r = HttpResult(
        "https://app.example.test/",
        "https://app.example.test/",
        "GET",
        200,
        [("Content-Type", "text/html")],
        b"hi",
    )
    inv.record_response(r)
    e = inv.entries()[0]
    assert e.status_code == 200 and e.content_type == "text/html" and e.fingerprint

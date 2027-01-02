"""认、打码、算分，不碰数据库。"""
# ruff: noqa: E501

import time
from datetime import UTC

import pytest
from conftest import line, many

from eavekit_security import rules
from eavekit_security.rules import Limits, Meter, Recent, Rules, cover, look, scan

DAY = 86_400_000


@pytest.mark.parametrize("target,status,want", [
    ("/.env", 200, "secret"), ("/app/.env.local", 404, "secret"), ("/.git/config", 403, "secret"), ("/%2eenv", 404, "secret"), ("/%252eenv", 404, "secret"), ("/backup.zip", 404, "secret"),
    ("/db.sql.gz", 404, "secret"), ("/.well-known/security.txt", 404, ""), ("/.environment/", 404, ""), ("/post/env/", 200, ""),
    ("/wp-login.php", 404, "admin,script"), ("/admin/", 404, "admin"), ("/admin/", 200, ""), ("/admin/api", 401, ""), ("/x.php", 404, "script"), ("/x.php", 200, ""), ("/administrators-guide/", 404, ""),
    ("/../../etc/passwd", 400, "climb"), ("/a?f=..%2f..%2fetc", 200, "climb"), ("/a?f=..%5c..%5cwindows", 200, "climb"), ("/%c0%ae%c0%ae/", 400, "climb"), ("/a..b/", 404, ""), ("/v1..v2/", 200, ""),
    ("/s?q=1%27%20or%201=1--", 200, "inject"), ("/s?q=1+UNION+ALL+SELECT+1", 200, "inject"), ("/s?q=%3Cscript%3Ealert(1)", 200, "inject"), ("/${jndi:ldap://x}", 404, "inject"), ("/s?q=union+square", 200, ""),
    ("/s?q=x;wget%20http://e/", 200, "inject"), ("/s?q=select+a+union+rep", 200, ""), ("/s?q=it%27s+or+not", 200, ""),
])
def test_kinds(target, status, want):
    assert ",".join(look("GET", target, status)) == want


def test_methods():
    assert look("TRACE", "/", 405) == look("", r"\x16\x03\x01", 400) == ("method",)
    assert look("PROPFIND", "/dav/", 207) == look("PROPFIND", "/dav/", 401) == look("DELETE", "/api/1", 404) == ()


def test_attack_in_the_browser_name():
    assert look("GET", "/", 200, "${jndi:ldap://x/a}") == ("inject",)


def test_my_own_addresses_are_skipped():
    skip = rules.skips("/admin*，/old/*.php")
    assert look("GET", "/admin/x", 404, skip=skip) == look("GET", "/old/a.php", 404, skip=skip) == ()
    assert look("GET", "/admin/../../etc/passwd", 404, skip=skip) == ("climb",)
    assert rules.skips("") is None and rules.skips("admin") is None


@pytest.mark.parametrize("target,gone", [
    ("/.env?password=hunter2", "hunter2"), ("/.env?a=1&api_key=hunter2&b=2", "hunter2"), ("/.env?PassWord=abc%26hunter2", "hunter2"), ("/.env?p%61ssword=hunter2", "hunter2"),
    ("/.env?next=%2Fb%3Ftoken%3Dhunter2", "hunter2"), ("/.env?next=%252Fb%253Ftoken%253Dhunter2", "hunter2"), ("/.env?user[password]=hunter2", "hunter2"), ("/.env;token=hunter2", "hunter2"),
    ("/.env?u=http://bob:hunter2@host/", "hunter2"), ('/.env?j={\\x22password\\x22:\\x22a hunter2\\x22}', "hunter2"), ("/.env?h=Bearer%20hunter2", "hunter2"), ("/.env?code=hunter2", "hunter2"),
    ("/.env?x=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.hunter2", "hunter2"), ("/reset/8f14e45fceea167a5a36dedd4bea2543hunter2", "hunter2"), ("/.env?q=1&session_id=hunter2'+or+1=1", "hunter2"),
])
def test_secrets_are_covered(target, gone):
    assert gone not in cover(target) and "***" in cover(target)


def test_cover_keeps_what_matters():
    assert cover("/s?id=1%27%20or%201=1--&page=2") == "/s?id=1' or 1=1--&page=2"
    assert cover("/how-to-build-a-site/") == "/how-to-build-a-site/"
    assert cover("/a%00%E2%80%AEb\\x1b") == "/a\\x00\\u202eb\\x1b"  # 看不见的、会倒着显示的都写出来
    assert len(cover("/" + "长" * 3000)) == 500


def go(*lines, recent=None, **more):
    return scan("".join(lines).splitlines(), recent or Recent(), Limits(**more), UTC)


def test_forged_lines():
    """用户名、浏览器标识里能塞任何字，但塞不出引号，造不出别人的记录。"""
    fake = '203.0.113.7 - x [01/Jan/2026:00:00:00 +0000] \\x22GET /.env HTTP/1.1\\x22 [31/Dec/2026:13:00:00 +0000] "GET /.git/HEAD HTTP/1.1" 404 1 "-" "\\x22 404 1 \\x22-\\x22 \\x22a"\n'
    got = go(fake).hits
    assert [(h.path, h.day) for h in got] == [("/.git/HEAD", "2026-12-31")]


def test_what_is_ignored():
    got = go(line("/"), line("/.env", ip="127.0.0.1"), line("/.env", ip="192.168.1.2"), line(ask="", status=400), line(ask="-", status=408), "乱七八糟\n", line("/.env", at="xx/yy/zz:aa:bb:cc +0800xxxx"))
    assert got.hits == [] and got.inside == 2


def test_burst_of_404():
    noon = "31/Dec/2026:12:0{}:00 +0800"
    recent = Recent()
    got = go(*(line(f"/p{n}/", at=noon.format(n % 9)) for n in range(12)), recent=recent, missing=20)
    assert got.hits == []
    got = go(*(line(f"/q{n}/", at=noon.format(9)) for n in range(30)), recent=recent, missing=20)  # 接着上一批数
    assert [(h.kinds, h.number, h.path) for h in got.hits] == [("missing", 20, "/q7/")]
    assert go(*(line(f"/p{n}/", ip=f"203.0.113.{n}", at=noon.format(1)) for n in range(40))).hits == []


def test_too_fast():
    at = "31/Dec/2026:12:00:00 +0800"
    got = go(*many("/a.css", 500, status=200, at=at))
    assert [(h.kinds, h.number, h.path) for h in got.hits] == [("fast", 300, "")]


def test_ipv6_home_is_one_source():
    got = go(line("/.env", ip="2001:db8:1:1::5"), line("/.env", ip="2001:db8:1:1:9::1"), line("/.env", ip="::ffff:203.0.113.9"))
    assert sorted({h.source for h in got.hits}) == ["2001:db8:1:1::/64", "203.0.113.9"]


def test_memory_stays_small():
    recent = Recent()
    for minute in range(50):
        go(line(status=404, at=f"31/Dec/2026:12:{minute:02}:00 +0800"), recent=recent)
    assert len(recent.fast) == 2 and len(recent.missing) == 2
    got = go(*many("/.env", 500, at="31/Dec/2026:12:50:00 +0800"))
    assert len([h for h in got.hits if h.kinds == "secret"]) == rules.SAME and got.totals.total() == 502  # 另外两条是 404 过多和过快


def score(rules_, *hits, now=0):
    m = Meter(rules_)
    for at, kinds in hits:
        m.add(at, kinds)
    return m.score(now)


def test_score():
    r = Rules()
    assert score(r, (DAY, "secret")) == 30
    assert score(r, (DAY, "admin,script")) == 10  # 命中几条只按最高的算
    assert score(r, (DAY, "climb"), (4 * DAY, "climb")) == 60  # 三天减半
    assert score(r, (DAY, "climb"), now=7 * DAY) == 10
    assert [r.level(n) for n in (0, 39, 40, 100, 200)] == ["low", "low", "middle", "high", "severe"]


def test_only_fast_never_gets_high():
    r = Rules(points=rules.KINDS | {"fast": 500})
    n = score(r, *((DAY + i * 60_000, "fast") for i in range(1000)))
    assert n == r.high // 2 and r.level(n) == "middle"


@pytest.mark.parametrize("bad", ["'" * 8000, "../" * 2700, "<" * 8000, "a=" * 4000, "%25" * 2700, "{{" * 4000, "x" * 8000, "union " * 1300, "; " * 4000, "1a-" * 2700, "eyJ" * 2700, "//" * 4000, "\\x22" * 2000,
                                 "$(" * 4000, "union(" * 1300, "/." * 4000, "a." * 4000, " " * 8000, "bearer " * 1100])
def test_never_slow(bad):
    """故意写得很怪的地址，一行也只花几十毫秒。"""
    skip = rules.skips("/admin*x*y,/a*b*")
    begin = time.perf_counter()
    for target in (f"/{bad}", f"/admin?{bad}", f"/admin/{bad}.php"):
        scan([line(target), line(ask=bad, status=400), line(agent=bad)], Recent(), Limits(skip=skip), UTC)
        cover(target)
    assert time.perf_counter() - begin < 0.5


def test_same_path_counts_once_a_minute():
    at = lambda second, path="/.env", **more: line(path, at=f"31/Dec/2026:12:{second // 60:02}:{second % 60:02} +0800", **more)
    seconds = lambda got: [h.at // 1000 % 3600 for h in got.hits]
    got = go(*(at(s) for s in range(0, 150, 10)))
    assert seconds(got) == [0, 60, 120] and got.totals.total() == 3  # 一直不停地来，也是一分钟一次
    recent = Recent()
    assert seconds(go(at(0), recent=recent)) == [0] and seconds(go(at(59), at(60), recent=recent)) == [60]  # 分几批读也一样
    other = go(at(0), at(1, "/.git/"), at(2, ip="203.0.113.99"), at(3, status=200), at(4, "/.env?a=1"), at(5, "/.env?password=x1"), at(6, "/.env?password=x2"))
    assert len(other.hits) == 5  # 换了地址、来源才另算；密码打码以后一样的，也算同一个


def test_repeats_still_count_towards_404_and_speed():
    got = go(*[line("/nothing", at="31/Dec/2026:12:00:00 +0800")] * 40, missing=20, fast=30)
    assert sorted((h.kinds, h.number) for h in got.hits) == [("fast", 30), ("missing", 20)]


def test_memory_of_repeats_is_bounded(monkeypatch):
    monkeypatch.setattr(rules, "MOST_IPS", 50)
    recent = Recent()
    go(*many("/.env", 500), recent=recent)
    assert len(recent.same) == 50
    go(line("/.env", at=5), recent=recent)
    assert len(recent.same) == 1

"""白名单：IP 段，和照常记录但不封禁。"""
# ruff: noqa: E501
import pytest
from conftest import line, many
from test_bans import A, B, ban, banned, items, rule
from test_security import checks, everything, tag


def allow(lab, address, **more):
    return lab.me.post("/security/allow", json={"address": address} | more)


@pytest.fixture
def real(lab):
    lab.site.stored |= {"safety_ban": "enforce", "security_auto": True, "security_auto_mode": "enforce"}
    return lab


def test_range(real):
    real.feed(line("/.env"))
    ban(real, A)
    assert banned(real, A) and allow(real, "203.0.113.0/24", note="公司").status_code == 200
    assert not banned(real, A) and items(real) == [] and "203.0.113.0" not in everything(real)
    (row,) = real.me.get("/security/allow").json()["items"]
    assert (row["address"], row["size"], row["record"], row["note"]) == ("203.0.113.0/24", 256, False, "公司")
    (one,) = real.top()
    assert one["trusted"] and one["score"] == 0 and not one["recorded"]
    real.feed(line("/.git/"), line("/.env", ip="203.0.113.200"), line("/.env", ip=B))
    assert {x["address"]: x["hits"] for x in real.top()} == {A: 1, B: 1}
    assert ban(real, A).status_code == 409 and ban(real, B).status_code == 200
    assert real.me.post(f"/security/allow/{row['tag']}/remove").status_code == 200
    real.feed(line("/.git/", ip="203.0.113.200"))
    assert len(real.top()) == 3 and not banned(real, A)


@pytest.mark.parametrize("address,code", [("203.0.0.0/15", 422), ("2001:db8::/47", 422), ("203.0.113.0/33", 422), ("203.0.112.0/23", 409), ("10.0.0.0/24", 200), ("2001:db8::/60", 200), ("2001:db8::1", 200)])
def test_how_big(lab, address, code):
    assert allow(lab, address).status_code == code


def test_big_range_after_a_second_yes(lab):
    assert allow(lab, "203.0.112.0/22", sure=True).status_code == 200 and allow(lab, "203.0.113.9/22", sure=True).status_code == 409


def test_recorded_but_never_banned(real):
    rule(real, times=1, forever=True)
    assert allow(real, A, record=True).status_code == 200
    real.feed(*many("/.env", 9))
    (one,) = real.top()
    assert one["hits"] == 9 and one["level"] == "severe" and one["trusted"] and one["recorded"] and items(real) == [] and checks(real) == {}
    assert real.me.get(f"/security/sources/{one['tag']}").json()["score"] == one["score"]
    assert real.me.post(f"/security/allow/{one['tag']}", json={"record": False}).status_code == 200
    real.feed(line("/.git/"))
    (one,) = real.top()
    assert one["hits"] == 9 and one["score"] == 0 and not one["recorded"]
    assert real.me.post(f"/security/allow/{'0' * 32}", json={"record": True}).status_code == 404


def test_the_narrowest_one_decides(real):
    allow(real, "203.0.113.0/24", record=True)
    allow(real, A)
    real.feed(line("/.env"), line("/.env", ip="203.0.113.8"))
    assert [x["address"] for x in real.top()] == ["203.0.113.8"]
    real.me.post(f"/security/allow/{tag(real)}/remove")
    real.feed(line("/.git/"))
    assert len(real.top()) == 2


def test_from_the_list_without_seeing_the_address(lab):
    lab.feed(line("/.env"))
    who = lab.client("security:read security:edit")
    assert who.post(f"/security/sources/{tag(lab)}/allow", json={"record": True}).status_code == 200
    lab.feed(line("/.git/"))
    assert lab.top()[0]["hits"] == 2
    assert who.post("/security/allow", json={"address": "203.0.113.0/24"}).status_code == 403
    allow(lab, "198.51.100.0/24")
    assert {x["address"] for x in who.get("/security/allow").json()["items"]} == {"203.0.*.*", "198.51.*.*/24"}


def test_dangerous_step_needs_a_fresh_check(lab):
    lab.site.verified = False
    assert allow(lab, "203.0.113.0/24").status_code == 428

"""几个人一起用：谁做的都记下，同时改不互相覆盖，不把别的管理员封在外面。"""
# ruff: noqa: E501
from datetime import timedelta

import pytest
from conftest import line
from eavekit.host import Person
from sqlalchemy import select, update

from eavekit_security import service, store

A, B = "203.0.113.7", "198.51.100.8"
ALL = "security:read security:edit security:address security:rules"


@pytest.fixture
def two(lab, monkeypatch):
    """两位管理员，编号都不是 1，各从各的地址来。没写 x-from 的是测试自己的。"""
    monkeypatch.setattr(type(lab.site), "client_ip", lambda self, request: request.headers.get("x-from", ""))
    lab.site.stored["safety_ban"] = "enforce"
    lab.site.persons = {7: Person(7, "张三"), 8: Person(8, "李四")}
    lab.zhang, lab.li = lab.client(ALL, 7, **{"x-from": "192.0.2.7"}), lab.client(ALL, 8, **{"x-from": "192.0.2.8"})
    return lab


def bans(who):
    return who.get("/security/bans").json()["items"]


def test_everyone_sees_who_did_it(two):
    two.feed(line("/.env"), line("/.env", ip=B))
    tags = {x["address"]: x["tag"] for x in two.top()}
    two.zhang.post("/security/bans", json={"address": A, "forever": True})
    two.li.post(f"/security/sources/{tags[B]}/handled")
    two.zhang.post("/security/allow", json={"address": "192.0.2.99"})
    two.li.post("/security/auto", json={"name": "x", "times": 9, "forever": True})
    assert [b["by"] for b in bans(two.li)] == ["张三"]
    assert {x["address"]: x["by"] for x in two.top()} == {A: "", B: "李四"}
    assert [two.zhang.get(f"/security{p}").json()["items"][0]["by"] for p in ("/allow", "/auto")] == ["张三", "李四"]
    log = two.client("safety:read").get("/safety/log")
    if log.status_code == 200:
        assert {(x["action"], x["actor"]) for x in log.json()["items"]} == {("ban.add", "7"), ("security.handled", "8"), ("trust.add", "7"), ("security.rule.save", "8")}


def test_names_are_optional(two):
    two.site.persons = {}
    two.zhang.post("/security/bans", json={"address": A, "forever": True})
    assert bans(two.li)[0]["by"] == ""
    two.site.capabilities = frozenset()
    assert bans(two.li)[0]["by"] == ""


def test_later_ban_edit_does_not_overwrite(two):
    two.zhang.post("/security/bans", json={"address": A, "seconds": 3600})
    (seen,) = bans(two.li)
    edit = lambda who, **v: who.post(f"/security/bans/{seen['id']}", json=v)
    assert edit(two.zhang, forever=True, mark=seen["mark"]).status_code == 200
    late = edit(two.li, seconds=60, mark=seen["mark"])
    assert late.status_code == 409 and "其他人修改" in late.text and bans(two.li)[0]["forever"]
    assert edit(two.li, reason="新", mark=bans(two.li)[0]["mark"]).status_code == 200 and bans(two.zhang)[0]["reason"] == "新"
    assert two.zhang.post("/security/bans", json={"address": A, "seconds": 60}).status_code == 409


def test_later_rule_edit_does_not_overwrite(two):
    two.zhang.post("/security/auto", json={"name": "旧", "times": 9, "forever": True})
    seen = {k: v for k, v in two.li.get("/security/auto").json()["items"][0].items() if k != "by"}
    assert two.zhang.post("/security/auto", json=seen | {"name": "张"}).status_code == 200
    assert two.li.post("/security/auto", json=seen | {"name": "李"}).status_code == 409
    assert two.li.get("/security/auto").json()["items"][0]["name"] == "张"


@pytest.mark.parametrize("address", ["192.0.2.8", "192.0.2.0/24"])
def test_warns_before_locking_out_a_colleague(two, address):
    two.li.get("/security")
    ask = lambda **v: two.zhang.post("/security/bans", json={"address": address, "forever": True} | v)
    if "/" in address:  # 自己也在这一段里，先换个地方
        assert ask(sure=True).status_code == 409
        two.zhang = two.client(ALL, 7, **{"x-from": A})
    assert two.zhang.post("/security/bans/check", json={"address": address}).json() == {"size": 256 if "/" in address else 1, "others": 1}
    got = ask()
    assert got.status_code == 409 and "1 位其他管理员" in got.text and bans(two.zhang) == []
    assert ask(sure=True).status_code == 200


def test_source_of_a_colleague_is_marked_and_never_banned_automatically(two):
    two.li.get("/security")
    two.zhang.post("/security/auto", json={"name": "x", "times": 1, "forever": True})
    two.site.stored["security_auto"] = True
    two.feed(line("/.env", ip="192.0.2.8"), line("/.env", ip=A))
    assert [b["address"] for b in bans(two.zhang)] == [A]
    tag = next(x["tag"] for x in two.top() if x["address"] == "192.0.2.8")
    assert two.zhang.get(f"/security/sources/{tag}").json()["others"] == 1 and two.li.get(f"/security/sources/{tag}").json()["others"] == 0
    assert "192.0.2.8" not in str(two.zhang.post("/security/trial", json={"values": {}, "rules": []}).json()["fewer"])
    assert two.zhang.post(f"/security/sources/{tag}/ban", json={"forever": True}).status_code == 409


def test_looking_does_not_write_and_old_places_are_forgotten(two):
    rows = lambda: staff(two)
    two.li.get("/security")
    assert rows() == []
    two.feed()
    assert {r.user for r in rows()} == {8}
    with two.site.session() as db:
        db.execute(update(store.staff).values(seen=service.ms() - service.STAFF - 1))
        db.commit()
        assert service.colleagues(db, [r.tag for r in db.execute(select(store.staff))]) == {}
        two.plugin.sweep(db)
    assert rows() == []


def staff(lab):
    with lab.site.session() as db:
        return db.execute(select(store.staff)).all()


def test_weekly_goes_to_everyone_who_may_read(two):
    two.site.grants = {7: {"security:read"}, 8: {"security:read", "security:edit"}, 1: set()}
    two.site.clock += timedelta(days=-two.site.clock.weekday())
    with two.site.session() as db:
        two.plugin.weekly(db)
    assert [sorted(n[0]) for n in two.site.notices] == [[7, 8]]

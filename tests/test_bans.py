"""永久和自定义封禁、封一段、自动封禁规则、试算。"""
# ruff: noqa: E501
import time
from unittest.mock import ANY

import pytest
from conftest import line, many
from eavekit import Refuse
from sqlalchemy import select, update

from eavekit_security import bans, rules, service, store
from eavekit_security.rules import Auto, Judge, Rules

A, B = "203.0.113.7", "198.51.100.8"
HOUR = 3_600_000
SEVERE = {"name": "严重", "level": "severe", "seconds": 86_400}


def banned(lab, ip):
    with lab.site.session() as db:
        return lab.kit.service("safety").banned(db, lab.kit.service("vault").tag("ip", ip))


def ban(lab, address, **more):
    return lab.me.post("/security/bans", json={"address": address} | (more or {"forever": True}))


def items(lab, **q):
    return lab.me.get("/security/bans", params=q).json()["items"]


def raw(lab):
    with lab.site.session() as db:
        return "\n".join(str(tuple(r)) for t in store.meta.sorted_tables for r in db.execute(select(t)))


@pytest.fixture
def real(lab):
    lab.site.stored |= {"safety_ban": "enforce", "security_auto_mode": "enforce"}
    return lab


# ---------------- 封谁 ----------------


@pytest.mark.parametrize("text,name,number", [
    (" 203.0.113.7 ", "203.0.113.7", 1), ("203.0.113.7/32", "203.0.113.7", 1), ("203.0.113.7/24", "203.0.113.0/24", 256), ("203.0.0.0/16", "203.0.0.0/16", 65_536),
    ("2001:db8:1:2::9", "2001:db8:1:2::/64", 1), ("2001:db8:1:2::9/128", "2001:db8:1:2::/64", 1), ("2001:db8:1::/56", "2001:db8:1::/56", 256), ("::ffff:203.0.113.7", "203.0.113.7", 1)])
def test_target(text, name, number):
    got = bans.target(text)
    assert (got[0], len(got[1])) == (name, number)


@pytest.mark.parametrize("text", ["x", "0.0.0.0/0", "203.0.0.0/15", "2001:db8::/47", "::/0", "10.0.0.1", "127.0.0.1", "192.168.1.0/24", "172.16.0.0/16", "::1", "fd00::1"])
def test_target_refuses(text):
    with pytest.raises(Refuse):
        bans.target(text)


def test_forever_by_hand_without_a_record(real):
    got = ban(real, A, forever=True, reason=" 反复扫描 ").json()
    assert got["forever"] and got["enforced"] and banned(real, A) and not banned(real, B)
    (one,) = items(real)
    assert (one["address"], one["reason"], one["forever"], one["size"], one["rule"], one["source"]) == (A, "反复扫描", True, 1, "", "")
    assert A not in raw(real) and ban(real, A).status_code == 409
    assert real.top() == []


def test_forever_is_still_named_after_the_records_are_gone(real):
    real.feed(line("/.env"))
    real.me.post(f"/security/sources/{real.top()[0]['tag']}/ban", json={"forever": True})
    ban(real, B, seconds=60)
    with real.site.session() as db:
        db.execute(update(store.source).values(last=1))
        db.execute(update(store.hit).values(at=1))
        db.commit()
        real.plugin.sweep(db)
    assert real.top() == [] and {i["address"] for i in items(real)} == {A, B} and [i["address"] for i in items(real, forever=True)] == [A]
    assert banned(real, A)


def test_addresses_go_when_safety_forgets_the_ban(real, monkeypatch):
    ban(real, A)
    ban(real, B)
    (one,) = [i for i in items(real) if i["address"] == A]
    safety = real.kit.service("safety")
    get = safety.get
    monkeypatch.setattr(safety, "get", lambda db, ids: {k: v for k, v in get(db, ids).items() if k != one["id"]})
    with real.site.session() as db:
        real.plugin.sweep(db)
        kept = db.scalars(select(store.block.c.id)).all()
    assert kept == [i["id"] for i in items(real) if i["address"] == B]


def test_range(real):
    real.feed(line("/.env"))
    real.me.post("/security/allow", json={"address": "203.0.113.9"})
    assert ban(real, "203.0.113.0/24", seconds=3600).status_code == 200
    assert [banned(real, ip) for ip in (A, "203.0.113.255", "203.0.113.9", "203.0.114.1", B)] == [True, True, False, False, False]
    one = real.top()[0]
    assert one["ban"]["range"] == "203.0.113.0/24" and items(real)[0]["size"] == 256
    assert real.me.post("/security/bans/find", json={"address": A}).json()["items"][0]["address"] == "203.0.113.0/24"
    assert real.me.post("/security/bans/find", json={"address": B}).json()["items"] == []
    assert real.me.post(f"/security/sources/{one['tag']}/lift").status_code == 200 and not banned(real, A) and items(real) == []


def test_ipv6_range(real):
    assert ban(real, "2001:db8:1::/56").status_code == 200
    assert banned(real, "2001:db8:1:ff::5") and not banned(real, "2001:db8:1:100::5")


def test_wide_range_needs_a_second_yes(real):
    got = ban(real, "203.0.112.0/22")
    assert got.status_code == 409 and "1024" in got.json()["detail"] and items(real) == []
    assert ban(real, "203.0.112.0/22", forever=True, sure=True).status_code == 200 and banned(real, A)


def test_cannot_ban_the_range_i_am_in(real, monkeypatch):
    monkeypatch.setattr(type(real.site), "client_ip", lambda self, request: A)
    assert "当前" in ban(real, "203.0.113.0/24").json()["detail"] and "当前" in ban(real, A).json()["detail"]


@pytest.mark.parametrize("more", [{}, {"forever": True, "seconds": 60}, {"seconds": 1}, {"seconds": 10**10}, {"forever": True, "reason": "x" * 101}])
def test_length_must_make_sense(real, more):
    assert real.me.post("/security/bans", json={"address": A} | more).status_code == 422


# ---------------- 改、批量解除 ----------------


def test_change(real):
    bid = ban(real, A, seconds=3600).json()["id"]
    edit = lambda **v: real.me.post(f"/security/bans/{bid}", json={"mark": next((i["mark"] for i in items(real)), "")} | v).status_code
    assert edit(forever=True, reason="改过") == 200
    assert (items(real)[0]["forever"], items(real)[0]["reason"]) == (True, "改过")
    assert edit(seconds=7200) == 200 and abs(items(real)[0]["until"] - time.time() * 1000 - 2 * HOUR) < 60_000 and items(real)[0]["reason"] == "改过"
    assert edit() == edit(forever=True, seconds=60) == 422
    real.me.post("/security/bans/lift", json={"ids": [bid]})
    assert edit(reason="x") == 404


def test_watched_ban_put_in_force(lab):
    bid = ban(lab, A).json()["id"]
    lab.site.stored["safety_ban"] = "enforce"
    assert not items(lab)[0]["active"] and not banned(lab, A)
    assert lab.me.post(f"/security/bans/{bid}", json={"enforce": True, "mark": items(lab)[0]["mark"]}).status_code == 200 and items(lab)[0]["active"] and banned(lab, A)


def test_lift_many(real):
    ids = [ban(real, f"203.0.113.{n}").json()["id"] for n in range(1, 4)]
    assert real.me.post("/security/bans/lift", json={"ids": [*ids[:2], ids[0], "none"]}).json() == {"lifted": 2}
    assert [i["id"] for i in items(real)] == ids[2:] and real.me.post("/security/bans/lift", json={"ids": ids}).json() == {"lifted": 1}


def test_bans_by_safety_itself_are_listed(real):
    with real.site.session() as db:
        real.kit.service("safety").ban(db, real.kit.service("vault").tag("ip", A), "登录失败")
        db.commit()
    (one,) = items(real)
    assert one["address"] == "" and len(one["who"]) == 6
    real.feed(line("/.env"))
    assert items(real)[0]["address"] == A


# ---------------- 自动封禁规则 ----------------


def rule(lab, **more):
    return lab.me.post("/security/auto", json={"name": "规则"} | more)


def test_off_by_default_even_with_rules(real):
    assert real.me.get("/security/auto").json() == {"on": False, "enforce": True, "follow": False, "items": [], "suggested": ANY}
    rule(real, **SEVERE)
    real.feed(*many("/.env", 40))
    assert real.top()[0]["level"] == "severe" and items(real) == []
    real.site.stored["security_auto"] = True
    real.feed()
    assert items(real)[0]["rule"] == "严重" and items(real)[0]["reason"] == "自动封禁：严重" and items(real)[0]["address"] == A and banned(real, A)


def test_a_rule_turned_off_does_nothing(real):
    real.site.stored["security_auto"] = True
    rule(real, **SEVERE, enabled=False)
    real.feed(*many("/.env", 40))
    assert items(real) == []


def test_not_banned_again_for_the_old_records(real):
    real.site.stored["security_auto"] = True
    rule(real, **SEVERE)
    real.feed(*many("/.env", 40))
    real.me.post(f"/security/sources/{real.top()[0]['tag']}/lift")
    time.sleep(0.01)
    real.feed(line("/.env", at=0.05))
    assert items(real) == [] and real.top()[0]["level"] == "severe"
    real.feed(*many("/.git/", 9, at=0.05))
    assert len(items(real)) == 1


def test_by_kind_and_times_and_the_longest_wins(real):
    real.site.stored["security_auto"] = True
    rule(real, name="穿越", kinds=["climb"], times=2, hours=1, seconds=3600)
    rule(real, name="久", kinds=["climb", "inject"], times=3, hours=1, forever=True)
    real.feed(line("/../etc/passwd"), line("/.env"), *many("/../etc/passwd", 3, ip=B), *many("/../etc/passwd", 5, ip="203.0.113.9", at=-90))
    assert {i["address"]: i["rule"] for i in items(real)} == {B: "久"}
    real.feed(line("/../etc/passwd?again"))
    assert {i["address"]: (i["rule"], i["forever"]) for i in items(real)} == {B: ("久", True), A: ("穿越", False)}


def test_grows_when_it_comes_back(real):
    real.site.stored["security_auto"] = True
    rule(real, name="翻倍", times=1, seconds=3600, grow=True)
    safety, one = real.kit.service("safety"), real.kit.service("vault").tag("ip", A)
    with real.site.session() as db:
        for _ in range(2):
            safety.change(db, safety.ban(db, one, "以前", seconds=60)["id"], None, seconds=-1)
        db.commit()
    real.feed(line("/.env", at=0.05))
    assert abs(items(real)[0]["until"] - time.time() * 1000 - 4 * HOUR) < 60_000


def test_too_fast_alone_never_bans(real):
    real.site.stored |= {"security_auto": True, "security_fast": 30}
    rule(real, level="middle", forever=True)
    rule(real, times=1, forever=True)
    real.feed(*[line("/", status=200, at=-m) for m in range(20, 0, -1) for _ in range(30)])
    assert real.top()[0]["level"] == "middle" and items(real) == []
    assert rule(real, kinds=["fast", "admin"], times=1, forever=True).status_code == 422


def test_whitelist_wins(real):
    real.site.stored["security_auto"] = True
    rule(real, times=1, forever=True)
    real.me.post("/security/allow", json={"address": A})
    real.feed(line("/.env"))
    assert items(real) == []


@pytest.mark.parametrize("more", [{}, {"forever": True}, {"level": "low", "forever": True}, {"kinds": ["admin"], "level": "high", "forever": True}, {"times": 51, "forever": True}, {"times": 1, "hours": 721, "forever": True},
                                  {"times": 1}, {"name": " ", "times": 1, "forever": True}, {"kinds": ["x"], "times": 1, "forever": True}])
def test_rule_must_make_sense(lab, more):
    assert rule(lab, **more).status_code == 422 and lab.me.get("/security/auto").json()["items"] == []


def rows(lab):
    """能原样存回去的写法，by 是给人看的。"""
    return [{k: v for k, v in x.items() if k != "by"} for x in lab.me.get("/security/auto").json()["items"]]


def test_rules_can_be_edited_and_removed(lab, monkeypatch):
    monkeypatch.setattr(bans, "MOST_RULES", 2)
    assert [rule(lab, times=n, forever=True).status_code for n in (1, 2, 3)] == [200, 200, 409]
    first, second = rows(lab)
    assert rule(lab, **first | {"name": "新", "enabled": False, "forever": False, "seconds": 60}).status_code == 200
    assert rows(lab)[0] == first | {"name": "新", "enabled": False, "forever": False, "seconds": 60, "version": 2}
    assert [lab.me.post(f"/security/auto/{second['id']}/remove").status_code for _ in range(2)] == [200, 404] and rule(lab, **second).status_code == 404


def test_judge_window():
    judge = Judge(Rules(), [Auto(1, "x", times=3, hours=1)])
    for at in (0, HOUR, HOUR + 1):
        judge.add(at + HOUR, "admin")
    assert judge.met(2 * HOUR + 1) == []
    judge.add(2 * HOUR + 2, "admin")
    assert len(judge.met(2 * HOUR + 2)) == 1 and judge.met(4 * HOUR) == []


# ---------------- 试算 ----------------


def test_trial_scores(lab):
    rule(lab, **SEVERE)
    lab.feed(*many("/.env", 7), *many("/../etc/passwd", 3, ip=B))  # 210 分和 120 分
    before = raw(lab)
    ask = lambda **v: lab.me.post("/security/trial", json={"values": {f"security_{k}": x for k, x in v.items()}}).json()
    same = ask()
    assert (same["more_total"], same["fewer_total"], same["sources"], same["bans_before"], same["bans_after"]) == (0, 0, 2, 1, 1) and same["before"] == same["after"]
    more = ask(p_climb=80)
    assert [r["address"] for r in more["more"]] == [B] and more["fewer"] == [] and more["more"][0]["now_ban"] == {"name": "严重", "seconds": 86_400} and more["bans_after"] == 2
    assert [r["address"] for r in ask(p_secret=5)["fewer"]] == [A]
    assert raw(lab) == before and lab.site.notices == [] and items(lab) == []
    lab.me.post("/security/allow", json={"address": B})
    assert ask(p_climb=80)["more"] == []


def test_trial_rules(lab):
    rule(lab, **SEVERE)
    (now,) = rows(lab)
    lab.feed(*many("/.env", 7), *many("/../etc/passwd", 3, ip=B))
    before = raw(lab)
    ask = lambda *some: lab.me.post("/security/trial", json={"values": {}, "rules": some}).json()
    new = {"name": "穿越", "kinds": ["climb"], "times": 2, "hours": 1, "forever": True}
    got = ask(now, new)
    assert [r["address"] for r in got["more"]] == [B] and got["more"][0]["now_ban"] == {"name": "穿越", "seconds": 0} and got["fewer"] == got["other"] == []
    assert [r["address"] for r in ask()["fewer"]] == [A] and [r["address"] for r in ask(now | {"enabled": False})["fewer"]] == [A]
    longer = ask(now | {"forever": True, "seconds": None})
    assert [r["address"] for r in longer["other"]] == [A] and longer["more"] == longer["fewer"] == []
    assert lab.me.post("/security/trial", json={"values": {}, "rules": [new | {"times": 0}]}).status_code == 422
    assert raw(lab) == before


def test_trial_refuses_nonsense(lab):
    ask = lambda v: lab.me.post("/security/trial", json={"values": v})
    assert ask({"security_high": 300}).status_code == 422 and ask({"visits_log": "x"}).status_code == 422 and ask({"security_auto": True}).status_code == 422
    assert ask({"security_p_climb": 9999}).status_code in (400, 422)


def test_addresses_are_sealed_with_the_same_use():
    assert ("security_ban", "address", service.USE) in __import__("eavekit_security").Security.sealed and rules.SAME == 50

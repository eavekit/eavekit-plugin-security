"""自动封禁：单独分仅记录和执行，翻倍上限，告警，简报，推荐规则，从 0.1.0 升级。"""
# ruff: noqa: E501
import time
from datetime import timedelta

import pytest
from conftest import line, many
from eavekit import Kit
from sqlalchemy import select, text
from test_bans import A, B, ban, banned, items, rule
from test_security import checks, tag

from eavekit_security import Security, rules, service, store

HOUR, DAY = 3600, 86_400


@pytest.fixture
def auto(lab):
    """安全防护是真封，自动封禁开着，只记录。"""
    lab.site.stored |= {"safety_ban": "enforce", "security_auto": True, "security_auto_mode": "watch"}
    rule(lab, name="一次", times=1, seconds=HOUR, grow=True)
    return lab


def test_watch_only_while_manual_bans_work(auto):
    auto.feed(line("/.env"))
    assert ban(auto, B).json()["enforced"] and banned(auto, B) and not banned(auto, A)
    assert {i["address"]: (i["enforced"], i["rule"]) for i in items(auto)} == {B: (True, ""), A: (False, "一次")}
    (one,) = auto.top()
    assert one["ban"]["enforced"] is False  # 来源列表里也看得出是仅记录
    for _ in range(2):  # 记过了就不再记
        auto.feed(line("/.git/", at=0.05))
    assert len(items(auto)) == 2
    got = auto.me.get("/security").json()
    assert (got["auto"], got["auto_enforce"], got["enforce"], got["auto_today"]) == (True, False, True, {"ban": 0, "watch": 1})


def test_watched_ones_do_not_count_after_switching(auto):
    auto.feed(line("/.env"))
    auto.site.stored["security_auto_mode"] = "enforce"
    auto.feed()
    (one,) = items(auto)
    assert one["enforced"] and banned(auto, A) and abs(one["until"] - time.time() * 1000 - HOUR * 1000) < 60_000  # 还是第一次的时长，只剩一条


def test_enforce_while_safety_only_watches(auto):
    auto.site.stored |= {"safety_ban": "watch", "security_auto_mode": "enforce"}
    auto.feed(line("/.env"))
    assert banned(auto, A) and not ban(auto, B).json()["enforced"] and not banned(auto, B)


def test_lifted_by_hand_is_respected_after_switching(auto):
    auto.feed(line("/.env"))
    assert auto.me.post(f"/security/sources/{tag(auto)}/lift").status_code == 200
    auto.site.stored["security_auto_mode"] = "enforce"
    auto.feed()
    assert items(auto) == []


def test_can_ban_by_hand_what_was_only_watched(auto):
    auto.feed(line("/.env"))
    got = auto.me.post(f"/security/sources/{tag(auto)}/ban", json={"forever": True})
    assert got.status_code == 200 and banned(auto, A) and [i["forever"] for i in items(auto)] == [True]
    assert auto.me.post("/security/bans/find", json={"address": A}).json()["items"][0]["forever"]


# ---------------- 翻倍上限 ----------------


def test_growing_stops_at_the_cap(lab):
    grow = rules.Auto(0, "x", seconds=DAY, grow=True)
    assert [grow.length(n) // DAY for n in (0, 1, 4, 5, 90)] == [1, 2, 16, 30, 30]
    assert rules.Auto(0, "x", seconds=0, grow=True).length(9) == 0 and rules.Auto(0, "x", seconds=DAY).length(9) == DAY  # 永久的还是永久
    assert rules.Auto(0, "x", seconds=60 * DAY, grow=True).length(3) == 60 * DAY
    assert [rule(lab, times=1, grow=True, **x).status_code for x in ({"seconds": DAY}, {"seconds": DAY, "most": 7 * DAY}, {"seconds": 60 * DAY}, {"forever": True}, {"seconds": DAY, "most": HOUR})] == [200] * 4 + [422]
    assert [x["most"] // DAY for x in lab.me.get("/security/auto").json()["items"]] == [30, 7, 60, 30]


# ---------------- 让管理员知道 ----------------


@pytest.mark.parametrize("mode,key", [("watch", "security auto watch"), ("enforce", "security auto")])
def test_too_many_in_a_day(auto, mode, key):
    auto.site.stored |= {"security_auto_mode": mode, "security_auto_alert": 2}
    auto.feed(line("/.env"), line("/.env", ip=B))
    assert checks(auto) == {}
    auto.feed(line("/.env", ip="203.0.113.9"))
    first = checks(auto)
    assert list(first) == [key] and "超过 2 个" in first[key] and "203" not in first[key]
    auto.feed(line("/.env", ip="203.0.113.10"))
    assert checks(auto) == first  # 说法不变，告警插件只发一次
    auto.site.clock += timedelta(days=1)
    assert checks(auto) == {}
    auto.site.clock -= timedelta(days=1)
    auto.site.stored["security_auto_alert"] = 0
    assert checks(auto) == {}


def weekly(lab):
    sent = []
    lab.site.notify = lambda db, ids, kind, title, body="", link="": sent.append(body)
    lab.site.clock += timedelta(days=7 - lab.site.clock.weekday())
    with lab.site.session() as db:
        lab.plugin.weekly(db)
    return sent[0]


def test_weekly_says_how_many_and_by_which_rule(auto):
    rule(auto, name="穿越 203.0.113.99", kinds=["climb"], times=1, forever=True)
    auto.feed(line("/.env"))
    auto.site.stored["security_auto_mode"] = "enforce"
    auto.feed(line("/.env", ip=B), line("/../etc/passwd", ip="203.0.113.9"))
    ban(auto, "192.0.2.1")  # 手动的不算
    told = weekly(auto)
    assert "自动封禁 3 个访问来源：“一次”2 个、“穿越 203.0.*.*”1 个。" in told and "自动封禁仅记录、未执行 1 个访问来源：“一次”1 个。" in told
    assert not any(ip in told for ip in (A, B, "203.0.113.9"))


def test_weekly_without_bans_says_nothing_about_them(lab):
    lab.feed(line("/.env"))
    assert "自动封禁" not in weekly(lab)


# ---------------- 推荐规则 ----------------


def test_suggested_rules_are_added_turned_off(auto, monkeypatch):
    monkeypatch.setattr(rules, "SUGGESTED", (rules.Auto(0, name="一次", times=9, seconds=HOUR), rules.Auto(0, name="甲", level="high", seconds=DAY), rules.Auto(0, name="乙", times=3)))
    assert [x["name"] for x in auto.me.get("/security/auto").json()["suggested"]] == ["甲", "乙"]  # 同名的已经有了
    assert auto.client("security:read security:edit").post("/security/auto/suggested").status_code == 403
    assert auto.me.post("/security/auto/suggested").json() == {"added": 2}
    got = auto.me.get("/security/auto").json()
    assert [(x["name"], x["enabled"]) for x in got["items"]] == [("一次", True), ("甲", False), ("乙", False)] and got["suggested"] == []


def test_suggested_rules_do_what_they_say(lab):
    """四条都能存，添加后不启用；启用后按各自的条件封，差一次的不封。"""
    lab.site.stored |= {"security_auto": True, "security_auto_mode": "enforce", "security_severe": 9999}
    assert lab.me.post("/security/auto/suggested").json() == {"added": 4}
    lab.feed(*many("/.env", 9, ip="203.0.113.1"))
    assert items(lab) == []
    for x in lab.me.get("/security/auto").json()["items"]:
        assert not x["enabled"] and x["grow"] and x["most"] == 30 * DAY and x["hours"] == 24
        assert rule(lab, **{k: v for k, v in x.items() if k != "by"} | {"enabled": True}).status_code == 200
    lab.feed(*many("/../etc/passwd", 3, ip="203.0.113.2"), *many("/../etc/passwd", 2, ip="203.0.113.3"), *many("/.env", 2, ip="203.0.113.4"),
             *many("/x.php", 5, ip="203.0.113.5"), *many("/phpmyadmin/", 5, ip="203.0.113.5"), *many("/x.php", 9, ip="203.0.113.6"))
    assert {i["address"]: i["rule"] for i in items(lab)} == {"203.0.113.1": "翻找敏感文件", "203.0.113.2": "攻击特征", "203.0.113.5": "批量探测"}
    lab.site.stored["security_severe"] = 200
    lab.feed(*many("/.git/", 2, ip="203.0.113.3"), *many("/../etc/passwd", 2, ip="203.0.113.4"), *many("/admin.php", 9, ip="203.0.113.7", status=200), *many("/.git/", 2, ip="203.0.113.6"))
    assert len(items(lab)) == 3
    lab.site.stored["security_severe"] = 101
    lab.feed()
    assert {(i["address"], i["rule"]) for i in items(lab)} >= {("203.0.113.3", "严重风险"), ("203.0.113.4", "严重风险")}


# ---------------- 从 0.1.0 升级 ----------------


def upgrade(lab, guard, rules_before=True):
    """把库改回 0.1.0 的样子，再用现在的插件打开。"""
    lab.kit.stop()
    with lab.site.session() as db:
        for table, column in (("security_hit", "log"), ("security_rule", "most"), ("security_allow", "size"), ("security_allow", "record")):
            db.execute(text(f"ALTER TABLE {table} DROP COLUMN {column}"))
        db.execute(text("DROP TABLE security_state"))
        db.execute(text("DELETE FROM plugin_migrations WHERE plugin_migrations.key LIKE '%auto_follow%'"))
        if rules_before:
            by = db.get_bind().dialect.identifier_preparer.quote("by")
            db.execute(text(f"INSERT INTO security_rule (id, name, enabled, level, kinds, times, hours, seconds, grow, created, version, {by}) VALUES (1, '旧', true, '', '', 1, 24, 3600, true, 1, 1, 1)"))
        db.commit()
    lab.plugin = Security()
    lab.plugin.engines.ask = lambda ip: ("", set())
    lab.kit = Kit(lab.site, [type(guard)(*([guard.key] if hasattr(guard, "key") else [])), lab.plugin])
    lab.kit.prepare()
    lab.app.router.routes.clear()
    lab.app.include_router(lab.kit.router())
    lab.kit.start()


@pytest.mark.parametrize("safety", ["watch", "enforce"])
def test_upgraded_site_goes_on_as_before(lab, guard, safety):
    lab.site.stored |= {"safety_ban": safety, "security_auto": True}
    upgrade(lab, guard)
    try:
        lab.feed(line("/.env"))
        assert banned(lab, A) == (safety == "enforce")
        got = lab.me.get("/security/auto").json()
        assert got["follow"] and got["enforce"] == (safety == "enforce") and got["items"][0]["most"] == 3650 * DAY  # 旧规则的上限也照旧
        lab.site.stored["security_auto_mode"] = "watch"  # 选过以后就按选的
        lab.feed(line("/.env", ip=B))
        got = lab.me.get("/security/auto").json()
        assert not banned(lab, B) and not got["follow"] and not got["enforce"]
    finally:
        lab.kit.stop()


def test_upgraded_site_does_not_ban_old_watched_ones(lab, guard):
    """0.1.0 只记录过的，改成真封以后要有新的可疑访问才封。没选过方式的照旧。"""
    lab.site.stored |= {"safety_ban": "watch", "security_auto": True}
    upgrade(lab, guard)
    try:
        lab.feed(line("/.env"))
        lab.site.stored["safety_ban"] = "enforce"
        lab.feed()
        assert not banned(lab, A)
        lab.feed(line("/.git/", at=0.05))
        assert banned(lab, A)
    finally:
        lab.kit.stop()


def test_upgraded_site_without_rules_only_watches(lab, guard):
    lab.site.stored |= {"safety_ban": "enforce", "security_auto": True}
    upgrade(lab, guard, rules_before=False)
    try:
        rule(lab, times=1, forever=True)
        lab.feed(line("/.env"))
        assert not banned(lab, A) and lab.me.get("/security/auto").json()["follow"] is False
    finally:
        lab.kit.stop()


def test_new_site_only_watches_by_default(lab):
    lab.site.stored |= {"safety_ban": "enforce", "security_auto": True}
    rule(lab, times=1, forever=True)
    lab.feed(*many("/.env", 9))
    assert not banned(lab, A) and len(items(lab)) == 1
    with lab.site.session() as db:
        assert not service.follows(db) and db.execute(select(store.state)).all() == []

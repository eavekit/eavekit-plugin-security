# ruff: noqa: E501
import logging
import time
from datetime import timedelta

import pytest
from conftest import line, many, stamp
from eavekit import check
from eavekit.testing import Me
from sqlalchemy import func, select, update

from eavekit_security import bans, engines, rules, service, store, trust
from eavekit_security.engines import Engines

A, B = "203.0.113.7", "198.51.100.8"
GOOGLE = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"


def everything(lab):
    with lab.site.session() as db:
        return "\n".join(str(tuple(r)) for t in store.meta.sorted_tables for r in db.execute(select(t)))


def tag(lab, ip=A):
    return lab.kit.service("vault").tag("ip", ip)


# ---------------- 记下什么 ----------------


def test_only_suspicious_ones_are_kept(lab):
    got = lab.feed(line("/", status=200, ip=B), line("/post/", status=200, ip=B), line("/none/", ip=B), line("/.env?token=hunter2"), line("/wp-login.php"))
    assert (got["days"][-1]["hits"], got["days"][-1]["sources"]) == (2, 1)
    (one,) = lab.top()
    assert (one["address"], one["hits"]) == (A, 2) and one["score"] in (39, 40)  # 刚过去几秒，可能少一分
    raw = everything(lab)
    assert A not in raw and B not in raw and "hunter2" not in raw and tag(lab, B) not in raw


def test_same_line_is_not_counted_twice(lab):
    lab.feed(line("/.env"))
    for _ in range(3):
        assert lab.feed()["days"][-1]["hits"] == 1
    lab.log.rename(lab.log.with_name("access.log.1"))
    lab.log.write_text("")
    assert lab.feed(line("/.git/HEAD"))["days"][-1]["hits"] == 2


def test_restart_goes_on_from_the_same_place(lab):
    lab.feed(line("/.env"))
    lab.kit.stop()
    lab.plugin.setup(lab.kit)
    lab.kit.start()
    assert lab.feed(line("/.env"))["days"][-1]["hits"] == 2


def test_two_processes_do_not_count_twice(lab):
    """两个进程同时读同一段，只有一个记得进去。"""
    lab.feed(line("/.env"))
    with lab.site.session() as db:
        old = service.place(db, str(lab.log))
        assert service.move(db, str(lab.log), old, rules_place(old, 5000))
        assert not service.move(db, str(lab.log), old, rules_place(old, 6000))


def rules_place(old, place):
    return type(old)(old.file, place, old.head, old.size)


def test_failure_in_the_middle_loses_nothing(lab, monkeypatch):
    """存到一半出错，读到哪和记录一起撤回，下次从原处再读。"""
    real, calls = service.sql.put, []

    def broken(*a, **k):
        calls.append(1)
        if len(calls) == 2:
            raise RuntimeError("断了")
        return real(*a, **k)

    monkeypatch.setattr(service.sql, "put", broken)
    lab.feed(line("/.env"))
    assert lab.top() == [] and lab.plugin.wrongs()
    got = lab.feed()
    assert got["days"][-1]["hits"] == 1 and got["wrong"] == "" and lab.top()[0]["hits"] == 1


def test_limits_per_day(lab, monkeypatch):
    monkeypatch.setattr(service, "MOST_NEW", 3)
    got = lab.feed(*(line("/.env", ip=f"203.0.113.{n}") for n in range(10)))
    assert len(lab.top()) == 3 and got["days"][-1]["hits"] == 10 and got["lost"] == 7
    monkeypatch.setattr(service, "MOST_KEPT", 5)
    assert lab.feed(*many("/.env", 10, ip="203.0.113.1"))["lost"] == 15


def test_one_source_keeps_at_most_fifty_alike(lab):
    lab.feed(*many("/.env", 40))
    lab.feed(*many("/.git/", 40), line("/x.php"))
    with lab.site.session() as db:
        kept = dict(tuple(r) for r in db.execute(select(store.hit.c.kinds, func.count()).group_by(store.hit.c.kinds)))
    assert kept["secret"] == rules.SAME and kept["script"] == 1 and lab.top()[0]["hits"] >= 81


# ---------------- 页面看到的 ----------------


def test_forged_content_comes_out_as_plain_text(lab):
    """路径和浏览器标识原样当文字给出去，由页面当文字显示，见 web/page.test.js。看不见的控制字符换成写法。"""
    lab.feed(line("/%3Cimg%20src=x%20onerror=alert(1)%3E%E2%80%AE", agent="<script>alert(1)</script>"))
    got = lab.me.get(f"/security/sources/{tag(lab)}")
    assert got.headers["content-type"] == "application/json"
    (one,) = got.json()["items"]
    assert one["path"] == "/<img src=x onerror=alert(1)>\\u202e" and one["agent"] == "<script>alert(1)</script>"


def test_detail(lab):
    begin = -10 - time.time() % 600 / 60  # 404 按整十分钟一段数，所以都放进上一段里，几点跑都一样
    lab.feed(line("/.env", at=begin - 50), line("/x.php", at=begin + 4), *many("/.git/", 49, at=begin + 5), *many("/a.asp", 20, at=begin + 6))
    got = lab.me.get(f"/security/sources/{tag(lab)}").json()
    assert {p["kind"]: p["number"] for p in got["parts"]} == {"secret": 50, "script": 21, "missing": 1}
    assert abs(sum(p["score"] for p in got["parts"]) - got["score"]) <= 2
    ats = [i["at"] for i in got["items"]]
    assert len(ats) == 50 and got["more"] and ats == sorted(ats, reverse=True)
    rest = lab.me.get(f"/security/sources/{tag(lab)}/visits?before={got['items'][-1]['id']}").json()
    assert len(rest["items"]) == 22 and not rest["more"] and not {i["id"] for i in rest["items"]} & {i["id"] for i in got["items"]}


def test_find_by_address(lab):
    lab.feed(line("/.env", ip="2001:db8:1:1::5"))
    assert lab.me.post("/security/find", json={"address": "2001:db8:1:1::ffff"}).json()["address"] == "2001:db8:1:1::5"
    assert lab.me.post("/security/find", json={"address": B}).status_code == 404
    assert lab.me.post("/security/find", json={"address": "no"}).status_code == 422


def test_levels_and_pages(lab):
    lab.feed(*(line("/.env", ip=f"203.0.113.{n}") for n in range(60)), *many("/.env", 8, ip=B))
    first = lab.me.get("/security/sources").json()
    assert first["items"][0]["address"] == B and first["items"][0]["level"] == "severe" and first["more"]
    assert len(lab.me.get("/security/sources?skip=50").json()["items"]) == 11
    assert [len(lab.me.get(f"/security/sources?level={x}").json()["items"]) for x in rules.LEVELS] == [50, 0, 0, 1]
    assert lab.me.get("/security").json()["levels"] == {"low": 60, "middle": 0, "high": 0, "severe": 1}


def test_compared_with_yesterday(lab):
    days = lab.feed(line("/.env", at=-24 * 60), line("/.env"), line("/.env", ip=B))["days"]
    assert [(d["hits"], d["sources"]) for d in days[-2:]] == [(1, 1), (2, 2)] and len(days) == 30


# ---------------- 风险分 ----------------


def test_score_fades_and_follows_the_settings(lab):
    lab.feed(line("/../../etc/passwd", at=-3 * 24 * 60))
    assert lab.top()[0]["score"] in (19, 20)
    lab.site.stored["security_p_climb"] = 200
    lab.feed()
    assert lab.top()[0]["score"] in (99, 100)


def test_fast_alone_stays_middle(lab):
    lab.site.stored |= {"security_fast": 30, "security_p_fast": 500}
    at = [stamp(-n) for n in range(5, 0, -1)]
    lab.feed(*(line("/a.css", status=200, at=t) for t in at for _ in range(40)))
    assert (lab.top()[0]["score"], lab.top()[0]["level"]) in ((50, "middle"), (49, "middle"))


# ---------------- 处置 ----------------


def test_ban_and_lift(lab):
    lab.feed(line("/.env"))
    one = tag(lab)
    assert lab.me.post(f"/security/sources/{one}/ban", json={"seconds": 604800}).json()["enforced"] is False  # 默认仅记录
    assert lab.top()[0]["ban"]["enforced"] is False
    with lab.site.session() as db:
        assert not lab.kit.service("safety").banned(db, one)
    assert lab.me.post(f"/security/sources/{one}/ban", json={"forever": True}).status_code == 409
    assert lab.me.post(f"/security/sources/{one}/lift").status_code == 200
    assert lab.me.post(f"/security/sources/{one}/lift").status_code == 404
    lab.site.stored["safety_ban"] = "enforce"
    got = lab.me.post(f"/security/sources/{one}/ban", json={"seconds": 86400}).json()
    assert got["enforced"] and abs(got["until"] - time.time() * 1000 - service.DAY) < 60_000
    with lab.site.session() as db:
        assert lab.kit.service("safety").banned(db, one)
    assert lab.me.post(f"/security/sources/{'0' * 32}/ban", json={"forever": True}).status_code == 404


def test_cannot_ban_myself(lab, monkeypatch):
    lab.feed(line("/.env"))
    monkeypatch.setattr(type(lab.site), "client_ip", lambda self, request: A)
    assert "当前" in lab.me.post(f"/security/sources/{tag(lab)}/ban", json={"forever": True}).json()["detail"]


def test_allow(lab):
    lab.site.stored["safety_ban"] = "enforce"
    lab.feed(*many("/.env", 8))
    one = tag(lab)
    lab.me.post(f"/security/sources/{one}/ban", json={"forever": True})
    assert lab.me.post("/security/allow", json={"address": A, "note": "家里"}).json() == {"tag": one}
    assert lab.me.post("/security/allow", json={"address": A}).status_code == 409
    (row,) = lab.me.get("/security/allow").json()["items"]
    assert (row["address"], row["note"]) == (A, "家里") and A not in everything(lab)
    with lab.site.session() as db:
        assert not lab.kit.service("safety").banned(db, one)
    lab.feed(line("/.env"))
    (it,) = lab.top()
    assert it["trusted"] and it["score"] == 0 and it["hits"] == 8 and it["ban"] is None
    assert lab.me.get(f"/security/sources/{one}").json()["score"] == 0
    assert lab.me.post(f"/security/sources/{one}/ban", json={"forever": True}).status_code == 409
    assert lab.me.post(f"/security/allow/{one}/remove").status_code == 200
    assert lab.me.post(f"/security/allow/{one}/remove").status_code == 404
    assert lab.me.post("/security/allow", json={"address": "11.0.0.0/8"}).status_code == 422


def test_dangerous_steps_need_a_fresh_check(lab):
    lab.feed(line("/.env"))
    lab.me.post(f"/security/sources/{tag(lab)}/ban", json={"forever": True})
    lab.site.verified = False
    assert lab.me.post(f"/security/sources/{tag(lab)}/lift").status_code == 428
    assert lab.me.post("/security/allow", json={"address": A}).status_code == 428
    assert lab.me.post("/security/bans/lift", json={"ids": ["x"]}).status_code == lab.me.post("/security/bans/x", json={"forever": True, "mark": ""}).status_code == 428


@pytest.mark.parametrize("method,path,edit", [
    ("get", "", False), ("get", "/sources", False), ("post", "/find", False), ("get", f"/sources/{'0' * 32}", False), ("get", f"/sources/{'0' * 32}/visits?before=1", False), ("get", "/allow", False),
    ("get", "/rules", False), ("post", "/trial", False), ("post", f"/sources/{'0' * 32}/ban", True), ("post", f"/sources/{'0' * 32}/lift", True), ("post", f"/sources/{'0' * 32}/handled", True), ("post", f"/sources/{'0' * 32}/allow", True),
    ("get", "/bans", False), ("post", "/bans", True), ("post", "/bans/find", False), ("post", "/bans/lift", True), ("post", "/bans/x", True), ("post", "/bans/check", True),
    ("get", "/auto", False), ("post", "/auto", True), ("post", "/auto/1/remove", True), ("post", "/allow", True), ("post", f"/allow/{'0' * 32}/remove", True)])
def test_who_may(lab, method, path, edit):
    ask = lambda who: getattr(lab.client(who), method)(f"/security{path}").status_code
    assert (ask(None), ask("")) == (401, 403)
    assert (ask("security:read security:address") == 403) is edit
    assert ask("security:read security:edit security:address security:rules") not in (401, 403)
    by_rule = method == "post" and path.startswith("/auto")
    by_address = path in ("/find", "/bans/find") or (method, path) in (("post", "/bans"), ("post", "/bans/check"), ("post", "/allow"))
    assert (ask("security:read security:edit") == 403) is (by_address or by_rule)
    assert not by_rule or ask("security:read security:rules") not in (401, 403)


# ---------------- 搜索引擎 ----------------


def test_real_search_engine_is_not_scored(lab):
    lab.plugin.engines.ask = lambda ip: ("crawl-1.googlebot.com", {ip})
    got = lab.feed(line("/.env", agent=GOOGLE), *(line(f"/{n}/", agent=GOOGLE) for n in range(30)))
    assert lab.top() == [] and got["engines"] == 2 and got["days"][-1]["hits"] == 0


@pytest.mark.parametrize("answer", [("", set()), ("evilgooglebot.com", {A}), ("a.googlebot.com.evil.test", {A}), ("crawl.googlebot.com", {B})])
def test_pretending_does_not_help(lab, answer):
    lab.plugin.engines.ask = lambda ip: answer
    lab.feed(line("/.env", agent=GOOGLE))
    assert lab.top()[0]["score"] >= 29


def test_mixed_source_is_scored(lab):
    lab.plugin.engines.ask = lambda ip: ("crawl-1.googlebot.com", {ip})
    lab.feed(line("/.env", agent=GOOGLE), line("/.git/"))
    assert lab.top()[0]["hits"] == 2


def test_dns_trouble_is_asked_again(lab):
    def down(ip):
        raise TimeoutError

    lab.plugin.engines.ask = down
    lab.feed(line("/.env", agent=GOOGLE))
    assert lab.top()[0]["waiting"]
    lab.plugin.engines = Engines(lambda ip: ("crawl-1.googlebot.com", {ip}))
    lab.feed()
    assert lab.top() == []


def test_only_those_who_claim_are_looked_up(lab):
    asked = []
    lab.plugin.engines.ask = lambda ip: asked.append(ip) or ("", set())
    lab.feed(line("/.env", ip=B), line("/", ip=B, agent=GOOGLE, status=200), line("/.env", agent=GOOGLE))
    assert asked == [A]


def test_engines_without_official_domains_are_like_everyone_else(lab):
    """花瓣和搜狗没有官方的核实办法：不反查，平常的抓取不记，命中规则照样计分。"""
    asked = []
    lab.plugin.engines.ask = lambda ip: asked.append(ip) or ("", set())
    petal, sogou = "Mozilla/5.0 (compatible;PetalBot;+https://webmaster.petalsearch.com/site/petalbot)", "Sogou web spider/4.0(+http://www.sogou.com/docs/help/webmasters.htm#07)"
    lab.feed(line("/", agent=petal, status=200), line("/none/", ip=B, agent=sogou))
    assert lab.top() == []
    lab.feed(line("/.env", agent=petal))
    assert [(x["address"], x["score"] > 0, x["waiting"]) for x in lab.top()] == [(A, True, False)] and asked == []


def test_last_column_of_the_owner(lab, caplog):
    """访问统计的“站长标记”会让日志行尾多一栏。新旧两种行混着也都要认得，站长的行照样检查，标记不存也不显示。"""
    caplog.set_level("DEBUG")
    ends = ("", ' "owner-7f3k"', " owner-7f3k", ' "-"', " -")
    lab.feed(*(line("/.env", ip=f"203.0.113.{n}").rstrip("\n") + end + "\n" for n, end in enumerate(ends, 1)), *(line("/", status=200).rstrip("\n") + end + "\n" for end in ends))
    top = lab.top()
    assert {x["address"] for x in top} == {f"203.0.113.{n}" for n in range(1, 6)} and {x["hits"] for x in top} == {1} and min(x["score"] for x in top) > 0
    with lab.site.session() as db:
        kept = [str(tuple(r)) for t in store.meta.sorted_tables for r in db.execute(select(t))]
        assert {(r.path, r.agent) for r in db.execute(select(store.hit))} == {("/.env", "Mozilla/5.0 (X11) Firefox/140")}
        shown = [service.detail(db, lab.plugin.tools(), lab.plugin.told(), x["tag"]) for x in top]
    assert kept and "owner-7f3k" not in f"{kept}{shown}{top}{caplog.text}"


def test_apple_is_known():
    apple = "Mozilla/5.0 (Macintosh) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)"
    it = Engines(lambda ip: ("17-58-101-179.applebot.apple.com", {"17.58.101.179"}))
    assert it.check({"17.58.101.179": apple, "203.0.113.5": apple}) == {"17.58.101.179": True, "203.0.113.5": False}


def test_slow_dns_is_not_waited_for(monkeypatch):
    monkeypatch.setattr(engines, "WAIT", 0.05)
    it, begin = Engines(lambda ip: time.sleep(2)), time.monotonic()
    assert set(it.check({f"203.0.113.{n}": GOOGLE for n in range(50)}, patience=0.2).values()) == {None}
    assert time.monotonic() - begin < 1


# ---------------- 告警、简报 ----------------


def checks(lab):
    with lab.site.session() as db:
        return dict(lab.kit.slot("monitor.checks", db)).get("security", {})


def test_alerts_are_merged_and_go_away_when_handled(lab):
    assert checks(lab) == {}
    lab.feed(*(x for ip in (A, B, "203.0.113.9") for x in many("/.env", 4, ip=ip)), *many("/.env", 9, ip="203.0.113.10"))
    assert checks(lab) == {"security high": "3 个访问来源达到高风险，请在安全中心处理", "security severe": "1 个访问来源达到严重风险，请在安全中心处理"}
    lab.me.post(f"/security/sources/{tag(lab)}/handled")
    lab.me.post(f"/security/sources/{tag(lab, B)}/ban", json={"forever": True})
    lab.me.post("/security/allow", json={"address": "203.0.113.9"})
    assert list(checks(lab)) == ["security severe"]
    lab.site.clock += timedelta(minutes=1)
    lab.feed(line("/.env", at=0.1))  # 又来了
    assert checks(lab)["security high"].startswith("1 个")


def test_cannot_read_the_log(lab):
    lab.log.unlink()
    with lab.site.session() as db:
        lab.plugin.follow(db)
    assert "无法读取" in checks(lab)["security log"]
    assert lab.me.get("/security").status_code == 200
    lab.log.write_text("")
    lab.feed()
    assert checks(lab) == {}


def test_broken_inside_is_told_and_nothing_else_stops(lab, monkeypatch, caplog):
    def boom(*_):
        raise ValueError("坏了 203.0.113.7")

    monkeypatch.setattr(rules, "scan", boom)
    with caplog.at_level(logging.CRITICAL):
        got = lab.feed(line("/.env"))
    assert "出错" in got["wrong"] and list(checks(lab)) == ["security log"] and A not in checks(lab)["security log"]
    assert lab.me.get("/security/sources").status_code == 200


def test_log_without_real_addresses(lab):
    lab.feed(*[line("/", ip="172.18.0.1", status=200)] * 100)
    assert "内网地址" in checks(lab)["security log"]
    lab.feed(line("/", ip=B, status=200))
    assert checks(lab) == {}


def test_off_until_a_log_is_given(lab):
    lab.site.stored["security_log"] = ""
    assert lab.feed(line("/.env"))["on"] is False and lab.top() == [] and checks(lab) == {}


def test_weekly(lab):
    lab.site.grants[1] = {"security:read"}
    monday = lab.site.clock - timedelta(days=lab.site.clock.weekday()) + timedelta(days=7)
    lab.feed(line("/.env"), line("/x.php"))

    def go(day):
        lab.site.clock, lab.site.notices[:] = day, []
        with lab.site.session() as db:
            lab.plugin.weekly(db)
        return lab.site.notices

    assert go(monday) == [([1], "security.weekly", "安全中心每周简报")]
    assert go(monday + timedelta(days=1)) == []
    with lab.site.session() as db:
        text = service.weekly(db, rules.Rules(), monday.date())
        assert "可疑访问 2 次，较前 7 天增加 2 次" in text and A not in text
        assert service.weekly(db, rules.Rules(), (monday + timedelta(days=30)).date()) == "过去 7 天没有可疑访问。"
    lab.site.stored["security_weekly"] = False
    assert go(monday) == []


# ---------------- 清理和别的 ----------------


def test_sweep(lab):
    lab.feed(line("/.env"), line("/.env", ip=B))
    lab.me.post("/security/allow", json={"address": "192.0.2.1"})
    old = service.ms() - 31 * service.DAY
    with lab.site.session() as db:
        db.execute(update(store.source).where(store.source.c.tag == tag(lab)).values(last=old))
        db.execute(update(store.hit).where(store.hit.c.tag == tag(lab)).values(at=old))
        db.commit()
        lab.plugin.sweep(db)
    assert [s["address"] for s in lab.top()] == [B] and tag(lab) not in everything(lab)
    assert len(lab.me.get("/security/allow").json()["items"]) == 1


def test_old_lines_are_not_stored(lab):
    assert lab.feed(line("/.env", at=-40 * 24 * 60))["days"][-1]["hits"] == 0 and lab.top() == []


def test_sealed_with_a_lost_key_still_opens_the_page(lab):
    lab.feed(line("/.env"))
    with lab.site.session() as db:
        db.execute(update(store.source).values(address="x"))
        db.commit()
    assert lab.top()[0]["address"] == ""


def test_functions_do_not_commit(lab):
    lab.feed(*many("/.env", 9))
    tools, told, me = lab.plugin.tools(), rules.Rules(), Me(7)
    with lab.site.session() as db, check.no_commit(db):
        service.rescore(db, tools, told)
        bans.save_auto(db, rules.Auto(0, "x", level="high"), tools, me)
        assert bans.run(db, tools, told, False, "2027-01-01") == 1
        bans.lift_source(db, tools, tag(lab), me)
        bid = bans.add(db, tools, "192.0.2.0/30", me, "", seconds=None)["id"]
        bans.change(db, tools, bid, me, bans.listing(db, tools)["items"][0]["mark"], {"seconds": 60})
        bans.lift(db, tools, [bid], me)
        bans.sweep(db, tools)
        trust.permit(db, tools, A, "", me)
        trust.change(db, tools, tag(lab), True, me)
        trust.forbid(db, tools, tag(lab), me)
        service.sweep(db, 30, lab.site.clock.date())


def test_names_that_are_stored_never_change():
    assert sorted(rules.KINDS) == ["admin", "climb", "fast", "inject", "method", "missing", "script", "secret"] and service.USE == "security.address"
    assert set(service.NAMES) == set(rules.KINDS)


def test_in_english(lab):
    """页面、报错、告警和简报都能换成英文，推荐规则用添加的人正在用的语言存，换了语言不会再推荐一遍。"""
    lab.site.languages = ("zh-CN", "en")
    en = {"accept-language": "en"}
    lab.feed(line("/.env"), line("/x.php"))
    assert lab.me.post("/security/find", json={"address": "x.y"}, headers=en).json()["detail"] == "Invalid IP address. Enter a single IPv4 or IPv6 address"
    assert lab.me.get("/security/rules", headers=en).json()["items"][0]["name"] == "Path traversal score"
    assert "choose permanent" in lab.me.post(f"/security/sources/{tag(lab)}/ban", json={}, headers=en).text
    assert lab.me.post("/security/auto/suggested", headers=en).json() == {"added": 4}
    got = lab.me.get("/security/auto").json()
    assert got["items"][0]["name"] == "Attack patterns" and got["suggested"] == []
    lab.site.stored["security_log"] = str(lab.log) + ".gone"
    lab.feed()
    assert lab.me.get("/security", headers=en).json()["wrong"].startswith("Couldn't read the access log: FileNotFoundError")
    monday = (lab.site.clock - timedelta(days=lab.site.clock.weekday()) + timedelta(days=7)).date()
    with lab.site.session() as db:
        text = service.weekly(db, rules.Rules(), monday, "x").to("en")
    assert text.split("\n")[0] == "2 suspicious requests in the last 7 days, 2 more than the 7 days before." and text.endswith("\nx")

"""没有“查看完整 IP”权限的人，任何接口里都看不到完整的地址，也试不出来。"""
# ruff: noqa: E501
from datetime import timedelta

import pytest
from conftest import line, many

from eavekit_security import service

A, SIX = "203.0.113.7", "2001:db8:1:2::9"


@pytest.mark.parametrize("ip,want", [(A, "203.0.*.*"), ("203.0.113.0/24", "203.0.*.*/24"), (SIX, "2001:0db8:****"), ("2001:db8:1:2::/64", "2001:0db8:****/64"), ("", "")])
def test_hide(ip, want):
    assert service.hide(ip) == want


@pytest.mark.parametrize("text,want", [
    ("家里 203.0.113.7，公司 198.51.100.0/24", "家里 203.0.*.*，公司 198.51.*.*/24"), ("来自2001:db8:1:2::9", "来自2001:0db8:****"), ("::1 a", "0000:0000:**** a"),
    ("12:30:45 封的", "12:30:45 封的"), ("999.1.1.1", "999.1.1.1"), ("普通原因", "普通原因")])
def test_text(text, want):
    assert service.Tools(None, None, False).text(text) == want and service.Tools(None, None).text(text) == text


def test_nothing_gives_the_address_away(lab):
    lab.site.stored["safety_ban"] = "enforce"
    lab.feed(*[line(f"/.env?from={A}", agent=f"scan {A} x/{A} Chrome/140.0.0.0")] * 8, line("/.env", ip=SIX), line("/.env", ip="198.51.100.8"), line("/.env", ip="192.0.2.9"))
    tags = {x["address"]: x["tag"] for x in lab.top()}
    lab.me.post("/security/bans", json={"address": "203.0.113.0/24", "forever": True, "reason": f"见 {A}"})
    lab.me.post("/security/bans", json={"address": SIX, "forever": True})
    lab.me.post("/security/allow", json={"address": "192.0.2.9", "note": "机房 192.0.2.9"})
    lab.me.post("/security/auto", json={"name": "x", "times": 1, "forever": True})
    who = lab.client("security:read security:edit")
    got = [who.get(f"/security{p}") for p in ("", "/sources", "/bans", "/allow", "/auto", "/rules", *(f"/sources/{t}" for t in tags.values()), f"/sources/{tags[A]}/visits?before=99999999")]
    got.append(who.post("/security/trial", json={"values": {}, "rules": []}))
    assert {r.status_code for r in got} == {200}
    text = "\n".join(r.text for r in got)
    for part in ("203.0.113", "198.51.100", "192.0.2", "2001:db8", "db8:1", "0db8:0001"):
        assert part not in text
    assert "203.0.*.*/24" in text and "2001:0db8:****" in text
    with lab.site.session() as db:
        assert "203.0" not in str(lab.kit.slot("monitor.checks", db))
    assert "Chrome/140.0.0.0" in text
    full = lab.me.get("/security/bans").text
    assert "203.0.113.0/24" in full


def test_can_still_act_on_what_is_listed(lab):
    lab.site.stored["safety_ban"] = "enforce"
    lab.feed(line("/.env"), line("/.env", ip="198.51.100.8"))
    who = lab.client("security:read security:edit")
    one, two = (x["tag"] for x in who.get("/security/sources").json()["items"])
    assert "203.0.113" not in who.post(f"/security/sources/{one}/ban", json={"forever": True, "reason": "x"}).text
    (ban,) = who.get("/security/bans").json()["items"]
    again = who.post(f"/security/sources/{one}/ban", json={"forever": True})
    assert again.status_code == 409 and "*" not in again.text and "203" not in again.text and "198" not in again.text
    assert who.post(f"/security/bans/{ban['id']}", json={"seconds": 60, "mark": ban["mark"]}).status_code == 200
    assert who.post("/security/bans/lift", json={"ids": [ban["id"]]}).json() == {"lifted": 1}
    assert who.post(f"/security/sources/{two}/allow", json={"note": "自己人"}).status_code == 200
    assert {x["address"] for x in who.get("/security/allow").json()["items"]} <= {"203.0.*.*", "198.51.*.*"}
    assert {x["address"] for x in lab.me.get("/security/allow").json()["items"]} <= {A, "198.51.100.8"}


def test_cannot_probe_by_typing_addresses(lab):
    lab.feed(line("/.env"))
    who = lab.client("security:read security:edit")
    for path in ("/find", "/bans/find", "/bans/check", "/allow"):
        assert who.post(f"/security{path}", json={"address": A}).status_code == 403
    assert who.post("/security/bans", json={"address": "203.0.0.0/17", "forever": True, "sure": True}).status_code == 403


def test_logs_alerts_and_weekly_have_no_address(lab):
    """人自己把地址写进原因、备注和规则名称，也不会原样落到操作日志和安全防护的页面上。"""
    lab.site.stored |= {"safety_ban": "enforce", "security_auto": True}
    say = f"见 {A} 和 {SIX}"
    assert lab.me.post("/security/auto", json={"name": f"像 {A} 的", "times": 1, "forever": True}).status_code == 200
    lab.feed(*many("/.env", 8, ip="198.51.100.8"))
    assert lab.me.post("/security/bans", json={"address": A, "forever": True, "reason": say}).status_code == 200
    ban = next(b for b in lab.me.get("/security/bans").json()["items"] if b["address"] == A)
    assert ban["reason"] == "见 203.0.*.* 和 2001:0db8:****"
    assert lab.me.post(f"/security/bans/{ban['id']}", json={"reason": f"改 {say}", "mark": ban["mark"]}).status_code == 200
    assert lab.me.post("/security/allow", json={"address": A, "note": say}).status_code == 200
    with lab.site.session() as db:
        seen = [service.weekly(db, lab.plugin.told(), lab.site.clock.date() + timedelta(days=1)), str(lab.kit.slot("monitor.checks", db)), str(lab.site.audits)]
    assert "可疑访问" in seen[0]
    if lab.client("safety:read").get("/safety/log").status_code == 200:  # 替身没有这一页
        seen += [lab.client("safety:read").get(p).text for p in ("/safety/log", "/safety/bans")]
        assert "203.0.*.*" in seen[-2]
    for part in ("203.0.113", "198.51.100", "2001:db8:1"):
        assert part not in "\n".join(seen)


def test_masked_text_still_fits(lab):
    """IPv6 的缩写打码后会变长，不能超出数据库的长度。"""
    assert lab.me.post("/security/allow", json={"address": A, "note": " ".join(["1::"] * 25)}).status_code == 200

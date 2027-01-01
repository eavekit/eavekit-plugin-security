"""同时读多份访问日志。"""
# ruff: noqa: E501
import logging

import pytest
from conftest import line, many
from sqlalchemy import select
from test_bans import A, B
from test_security import checks, tag

from eavekit_security import reader, rules, store
from eavekit_security.store import mark


@pytest.fixture
def two(lab, tmp_path):
    """第二份是后台所在域名的。"""
    lab.other = tmp_path / "admin" / "access.log"
    lab.other.parent.mkdir()
    lab.other.write_text("")
    lab.site.stored["security_log"] = f"{lab.log}, {lab.other}"
    return lab


def write(path, *lines):
    with path.open("a") as f:
        f.write("".join(lines))


def test_labels():
    assert reader.labels(["/var/log/nginx/a.log"]) == {"/var/log/nginx/a.log": "a.log"}
    assert list(reader.labels(["/v/x/access.log", "/v/y/access.log", "/v/b.log"]).values()) == ["x/access.log", "y/access.log", "b.log"]
    assert list(reader.labels(["/a/x/l", "/b/x/l"]).values()) == ["a/x/l", "b/x/l"] and reader.labels([]) == {}
    assert sorted(reader.labels(["/l", "/a/l"]).values()) == ["/l", "a/l"]


def test_both_are_read_and_scored_together(two):
    write(two.other, line("/.env"), line("/.env", ip=B))
    got = two.feed(line("/.env"))
    assert got["logs"] == 2 and got["days"][-1]["hits"] == 3 and {x["address"]: (x["hits"], round(x["score"], -1)) for x in two.top()} == {A: (2, 60), B: (1, 30)}
    items = two.me.get(f"/security/sources/{tag(two)}").json()["items"]
    assert sorted(x["log"] for x in items) == sorted([f"{two.log.parent.name}/access.log", "admin/access.log"])
    with two.site.session() as db:
        assert {r.path for r in db.execute(select(mark))} == {str(two.log), str(two.other)}
    write(two.other, line("/.git/"))  # 各记各的位置，不重读
    assert two.feed()["days"][-1]["hits"] == 4


def test_one_broken_log_does_not_stop_the_other(two):
    two.other.unlink()
    got = two.feed(line("/.env"))
    assert got["days"][-1]["hits"] == 1 and two.top()[0]["score"] > 0
    assert list(checks(two)) == ["security log admin/access.log"] and "无法读取网站访问日志 admin/access.log" in got["wrong"]
    two.other.write_text(line("/.git/"))
    got = two.feed()
    assert checks(two) == {} and got["wrong"] == "" and got["days"][-1]["hits"] == 2


def test_trouble_inside_one_is_told_for_that_one(two, monkeypatch, caplog):
    real = rules.scan
    monkeypatch.setattr(rules, "scan", lambda lines, *a: 1 / 0 if any("boom" in x for x in lines) else real(lines, *a))
    write(two.other, line("/boom"))
    with caplog.at_level(logging.CRITICAL):
        got = two.feed(line("/.env"))
    assert got["days"][-1]["hits"] == 1 and list(checks(two)) == ["security log admin/access.log"]


def test_inside_addresses_are_told_for_that_one(two):
    write(two.other, *[line("/", ip="172.18.0.1", status=200)] * 100)
    two.feed(line("/.env"))
    told = checks(two)
    assert list(told) == ["security log admin/access.log"] and told["security log admin/access.log"].startswith("admin/access.log：日志中只有内网地址")


def test_same_file_written_twice_is_read_once(lab, tmp_path):
    (tmp_path / "link.log").symlink_to(lab.log)
    lab.site.stored["security_log"] = f"{lab.log},{lab.log},{tmp_path / 'link.log'}"
    got = lab.feed(line("/.env"))
    assert got["logs"] == 1 and got["days"][-1]["hits"] == 1
    lab.site.stored["security_log"] = str(lab.log)
    assert lab.feed()["days"][-1]["hits"] == 1  # 换回一份，接着原来的位置


def test_a_big_one_does_not_keep_the_other_waiting(two, monkeypatch):
    monkeypatch.setattr("eavekit_security.TIME", -1)  # 时间用完了，每份也至少读一批
    monkeypatch.setattr(reader.read, "__defaults__", (500,))
    write(two.other, line("/.env", ip=B))
    two.feed(*many("/.env", 50))
    assert {x["address"] for x in two.top()} == {A, B} and two.top()[0]["hits"] < 50


def test_adding_a_second_log_keeps_the_first_place(lab, tmp_path):
    lab.feed(line("/.env"))
    other = tmp_path / "admin.log"
    other.write_text(line("/.git/"))
    lab.site.stored["security_log"] = f"{lab.log},{other}"
    assert lab.feed()["days"][-1]["hits"] == 2
    with lab.site.session() as db:
        assert set(db.scalars(select(store.hit.c.log))) == {"access.log", "admin.log"}

"""读日志：换日志不漏不重。"""

import os
import shutil
import time

import pytest

from eavekit_security import reader


@pytest.fixture
def log(tmp_path):
    path, state = tmp_path / "access.log", {"at": None}
    path.write_text("")

    def go(batch=reader.BATCH):
        """一直读到没有，返回这次读到的行。"""
        out = []
        for _ in range(200):
            step = reader.read(path, state["at"], batch)
            out += [x for x in step.lines if x.strip()]
            state["at"] = step.to
            if not step.more:
                break
        return out

    go.path = path
    go.write = lambda *names, to=path: to.open("a").write("".join(f"{n} {'x' * 100}\n" for n in names))
    go.names = lambda *a: [x.split()[0] for x in go(*a)]
    return go


def test_only_new_and_whole_lines(log):
    log.write("a", "b")
    assert log.names() == ["a", "b"] and log.names() == []
    log.path.open("a").write("半")
    assert log.names() == []
    log.path.open("a").write("行\n")
    assert log.names() == ["半行"]


def test_small_batches(log):
    log.write(*range(100))
    assert log.names(250) == [str(n) for n in range(100)]


@pytest.mark.parametrize("end", [b"\n", b"\r\n"])  # Windows 上写的日志，行尾多一个 \r
def test_a_very_long_line_does_not_stop_it(log, end):
    log.path.write_bytes(b"z" * 5000 + end)
    log.write("a")
    assert log.names(1000)[-1] == "a"


def test_renamed(log):
    """改名再新建：没读完的旧的先读完，改名以后又写进旧的也读到。"""
    log.write("a")
    log.names()
    log.write("b")
    old = log.path.with_name("access.log.1")
    log.path.rename(old)
    log.path.write_text("")
    assert log.names() == ["b"]
    log.write("c", to=old)  # 网站服务器还没换过去
    assert log.names() == ["c"]
    log.write("d")
    assert log.names() == ["d"] and log.names() == []


def test_renamed_several_times_while_stopped(log):
    log.write("a")
    log.names()
    log.write("b")
    now = time.time()
    for n, name in enumerate(("c", "d", "e")):
        for i in range(5, 0, -1):
            if (p := log.path.with_name(f"access.log.{i}")).exists():
                p.rename(p.with_name(f"access.log.{i + 1}"))
        os.utime(log.path, (now - 300 + n, now - 300 + n))
        log.path.rename(log.path.with_name("access.log.1"))
        log.path.write_text("")
        log.write(name)
    assert log.names() == ["b", "c", "d", "e"]


@pytest.mark.parametrize("after", [("c",), ("c", "d", "e", "f", "g", "h")])
def test_copied_then_emptied(log, after):
    """copytruncate：旧内容在另一个文件里，编号变了。新的长得比以前还长也认得出来。"""
    log.write("a", "b")
    log.names()
    log.write("b2")
    shutil.copy(log.path, log.path.with_name("access.log.1"))
    log.path.write_text("")
    log.write(*after)
    assert log.names() == ["b2", *after]


def test_old_one_is_compressed(log):
    """旧的压缩了就读不到了，从新的开头读，不会卡住，也不会重。"""
    log.write("a")
    log.names()
    log.path.rename(log.path.with_name("access.log.1.gz"))
    log.write("b")
    assert log.names() == ["b"]


def test_other_files_are_left_alone(log):
    log.write("a")
    log.names()
    log.write("x", to=log.path.with_name("access.log.bak"))
    log.write("y", to=log.path.with_name("access.log-error"))
    assert log.names() == []


def test_missing(log):
    log.path.unlink()
    with pytest.raises(OSError):
        log()

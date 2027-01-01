# ruff: noqa: E501
"""量内存和处理器占用，不是测试，手动跑：python tests/measure.py [日志有多少 MB] [可疑的占百分之几]

用自造的日志从头读到尾，再量没有新日志时一轮要多久、来源和记录都存满时一轮要多久。"""

import random
import resource
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

from conftest import ZONE, line, stamp
from eavekit import testing
from fakes import Fake
from sqlalchemy import insert, update

from eavekit_security import Security, service, store


def peak() -> float:
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024


def write(path: Path, size: int, bad: float) -> int:
    """平常的访问占大头，2000 个访客；可疑的来自 300 个地址。"""
    random.seed(1)
    usual, odd = ["/", "/post/hello/", "/assets/app.js?v=3", "/img/a.webp", "/about/", "/api/list?page=2&sort=new"], ["/.env", "/wp-login.php", "/a.php?id=1%27%20or%201=1", "/%2e%2e/%2e%2e/etc/passwd", "/none/"]
    whens, agent = [stamp(-n) for n in range(600, 0, -1)], "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
    lines = 0
    with path.open("w") as f:
        total = size * 1_000_000 // len(line("/assets/app.js", at=whens[0], agent=agent))
        while lines < total:
            wrong = random.random() * 100 < bad
            ip = f"198.51.100.{random.randrange(100)}" if wrong else f"{random.choice((20, 40, 60, 80))}.1.{random.randrange(4)}.{random.randrange(125)}"
            f.write(line(random.choice(odd if wrong else usual), ip=ip, at=whens[lines * 600 // total], status=404 if wrong else 200, agent=agent))
            lines += 1
    return lines


def extra(it, round_) -> None:
    """自动封禁、试算和封一大段。规则故意设成大多数来源都要看、都不够。"""
    it.site.stored |= {"security_auto": True, "security_auto_mode": "enforce"}
    me = it.client("security:read security:edit security:address security:rules")
    for n in range(5):
        assert me.post("/security/auto", json={"name": f"规则 {n}", "times": 6 + n, "hours": 720, "forever": True}).status_code == 200
    with it.site.session() as db:
        db.execute(update(store.source).values(hits=99))
        db.commit()
    print(f"开着 5 条自动封禁规则的一轮：处理器 {round_()[0]:.1f} 秒")
    for name, ask in (("试算 30 天", lambda: me.post("/security/trial", json={"values": {}, "days": 30})), ("封一个 /16", lambda: me.post("/security/bans", json={"address": "203.0.0.0/16", "forever": True, "sure": True}))):
        a = time.perf_counter()
        assert ask().status_code == 200
        print(f"{name}：{time.perf_counter() - a:.1f} 秒；内存最高 {peak():.0f} MB")


def main(size: int, bad: float) -> None:
    folder, plugin = Path(tempfile.mkdtemp()), Security()
    log = folder / "access.log"
    lines = write(log, size, bad)
    with testing.lab(folder, Fake(), plugin, capabilities=("people",)) as it:
        it.site.clock = datetime.now(ZONE)
        it.site.stored["security_log"] = str(log)
        ran = 0

        def round_() -> tuple[float, float]:
            a, b = time.process_time(), time.perf_counter()
            with it.site.session() as db:
                plugin.follow(db)
            return time.process_time() - a, time.perf_counter() - b

        start = peak()
        cpu = wall = 0.0
        while True:
            c, w = round_()
            cpu, wall, ran = cpu + c, wall + w, ran + 1
            with it.site.session() as db:
                if service.place(db, str(log)).place >= log.stat().st_size:
                    break
        assert not plugin.wrongs(), plugin.wrongs()
        print(f"读 {log.stat().st_size / 1e6:.0f} MB、{lines} 行，可疑 {bad}%：处理器 {cpu:.1f} 秒，用时 {wall:.1f} 秒，分 {ran} 轮，每秒 {lines / cpu:.0f} 行；内存 {start:.0f} MB → 最高 {peak():.0f} MB")
        print(f"没有新日志的一轮：处理器 {round_()[0] * 1000:.0f} 毫秒")
        now = service.ms()
        with it.site.session() as db:  # 存满：一天 1 万条、2000 个新来源，留 30 天
            for day in range(30):
                at = now - day * service.DAY - 1000
                rows = [{"tag": f"{day:02}{n:030}", "address": "", "first": at, "last": at, "hits": 5, "score": 0, "day": "", "handled": 0, "engine": ""} for n in range(2000)]
                db.execute(insert(store.source), rows)
                db.execute(insert(store.hit), [{"tag": r["tag"], "at": at + i, "day": "", "kinds": "secret", "number": 1, "method": "GET", "path": "/.env", "status": 404, "agent": "x", "log": "access.log"} for r in rows for i in range(5)])
            db.commit()
        before = peak()
        first = round_()[0]
        assert not plugin.wrongs(), plugin.wrongs()
        print(f"存满 30 万条记录、6 万个来源时：重算一遍的一轮，处理器 {first:.1f} 秒，平常一轮 {round_()[0]:.1f} 秒；内存 {before:.0f} MB → 最高 {peak():.0f} MB")
        extra(it, round_)


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 50, float(sys.argv[2]) if len(sys.argv) > 2 else 2)

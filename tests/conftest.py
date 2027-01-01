import base64
import os
from datetime import datetime, timedelta, timezone

import pytest
from eavekit import testing
from fakes import Fake

from eavekit_security import Security

try:
    from eavekit_safety import Safety
except ImportError:
    Safety = None

ZONE = timezone(timedelta(hours=8))


def stamp(minutes: float = 0) -> str:
    """离现在几分钟的日志时间，负的是以前。"""
    t = datetime.now(ZONE) + timedelta(minutes=minutes)
    return f"{t.day:02}/{'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split()[t.month - 1]}/{t.year}:{t:%H:%M:%S} +0800"


def line(path="/", ip="203.0.113.7", at=0.0, status=404, agent="Mozilla/5.0 (X11) Firefox/140", method="GET", ask=None):
    return f'{ip} - - [{at if isinstance(at, str) else stamp(at)}] "{ask if ask is not None else f"{method} {path} HTTP/1.1"}" {status} 123 "-" "{agent}"\n'


def many(path, number, **more):
    """地址各不相同的一批：同一个地址一分钟内只计一次。"""
    return [line(f"{path}?n={n}", **more) for n in range(number)]


@pytest.fixture(params=["替身", "真的"])
def guard(request):
    """安全防护：替身总会测，装了真的再测一遍，vendor/ 里有正式安装包。"""
    if request.param == "替身":
        return Fake()
    if Safety is None or not hasattr(Safety, "version") or tuple(map(int, Safety.version.split("."))) < (0, 1, 11):
        (pytest.fail if os.environ.get("CI") else pytest.skip)("没有装安全防护 0.1.11，先装 vendor/ 里的")  # 自动检查里不许跳过
    return Safety(base64.b64encode(b"k" * 32).decode())


@pytest.fixture
def lab(tmp_path, guard):
    """装好插件的假站点，日志是空的，反查域名一律查无此名。"""
    plugin = Security()
    plugin.engines.ask = lambda ip: ("", set())
    with testing.lab(tmp_path, guard, plugin, capabilities=("people", "step_up")) as it:
        it.plugin, it.log = plugin, tmp_path / "access.log"
        it.log.write_text("")
        it.site.clock = datetime.now(ZONE)
        it.site.stored["security_log"] = str(it.log)

        def feed(*lines):
            with it.log.open("a") as f:
                f.write("".join(lines))
            with it.site.session() as db:
                plugin.follow(db)
            return it.client("security:read security:address").get("/security").json()

        it.feed = feed
        it.me = it.client("security:read security:edit security:address security:rules")
        it.top = lambda: it.me.get("/security/sources").json()["items"]
        yield it

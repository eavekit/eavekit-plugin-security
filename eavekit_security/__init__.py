"""安全中心：从网站访问日志里认出可疑的访问来源，打分、记录、告警，由管理员处置。

认和打分在 rules.py，读日志在 reader.py，认搜索引擎在 engines.py，表在 store.py，封禁在 bans.py，白名单在 trust.py，别的做事的函数在 service.py。"""

import logging
import os
from collections import Counter, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from time import monotonic
from typing import Literal

from eavekit import Migration, Permission, Plugin, Refuse, Setting, Task
from fastapi import APIRouter, Depends, Query, Request
from fastapi import Path as InPath
from pydantic import BaseModel, ConfigDict, Field, model_validator

from . import bans, engines, reader, rules, service, store, trust

log = logging.getLogger("eavekit.security")
TAG = InPath(pattern=r"^[0-9a-f]{32}$")
SCORES = "安全中心风险分"  # 这一组设置能试算
TIME = 20  # 一次最多读几秒，读不完下一轮接着读


@dataclass
class Reading:
    """一份日志读到现在的情况，只在内存里。"""

    label: str = ""  # 给人看的名字
    recent: rules.Recent = field(default_factory=rules.Recent)
    at: reader.Place | None = None
    inside: bool = False  # 里面只有内网地址
    wrong: str = ""

    def reset(self) -> None:
        self.recent, self.at = rules.Recent(), None


BAN = InPath(pattern=r"^\w{1,32}$")
Kind = Literal["climb", "inject", "secret", "method", "admin", "missing", "script", "fast"]


class LongIn(BaseModel):
    """封多久：forever 是永久，不然写 seconds，两样写一样。"""
    model_config = ConfigDict(extra="forbid")
    seconds: int | None = Field(None, ge=60, le=bans.LONGEST)
    forever: bool = False

    @model_validator(mode="after")
    def one(self):
        if self.forever == (self.seconds is not None):
            raise ValueError("请填写封禁时长，或选择永久")
        return self


class BanIn(LongIn):
    reason: str = Field("", max_length=100)
    sure: bool = False  # 地址很多的一段，或有别的管理员在用的，要确认过才封


class BanAtIn(BanIn):
    address: str = Field(min_length=2, max_length=60)


class ChangeIn(BaseModel):
    """不写的不改。enforce 是把只记录的改成执行。"""
    model_config = ConfigDict(extra="forbid")
    seconds: int | None = Field(None, ge=60, le=bans.LONGEST)
    forever: bool = False
    reason: str | None = Field(None, max_length=100)
    enforce: bool = False
    mark: str = Field(max_length=16)  # 列表里给的，对不上说明别人先改过


class LiftIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ids: list[str] = Field(min_length=1, max_length=200)


class RuleIn(LongIn):
    id: int = Field(0, ge=0, lt=2**63)
    name: str = Field(min_length=1, max_length=40)
    enabled: bool = True
    level: Literal["", "middle", "high", "severe"] = ""
    kinds: list[Kind] = Field(default_factory=list, max_length=8)
    times: int = Field(0, ge=0, le=rules.SAME)
    hours: int = Field(24, ge=1, le=720)
    grow: bool = False
    most: int | None = Field(None, ge=60, le=bans.LONGEST)  # 翻倍最多翻到多少秒，不写是 30 天，时长本来就更久的就是那个时长
    version: int = Field(0, ge=0, lt=2**31 - 1)  # 改哪一版，对不上说明别人先改过

    def auto(self) -> rules.Auto:
        seconds = self.seconds or 0
        most = max(rules.Auto.most, seconds) if self.most is None else self.most
        return rules.Auto(self.id, self.name, self.enabled, self.level, tuple(dict.fromkeys(self.kinds)), self.times, self.hours, seconds, self.grow, most, self.version)


class AddressIn(BaseModel):
    """地址放在请求体里，不放网址：网址会留在服务器的访问日志里。"""
    model_config = ConfigDict(extra="forbid")
    address: str = Field(min_length=2, max_length=60)


class RecordIn(BaseModel):
    """record 是照常记录，只是不封禁。"""
    model_config = ConfigDict(extra="forbid")
    record: bool


class NoteIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: str = Field("", max_length=100)
    record: bool = False


class AllowIn(NoteIn, AddressIn):
    sure: bool = False  # 地址很多的一段，要确认过才加


class TrialIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    values: dict[str, int | str] = Field(max_length=40)
    days: int = Field(7, ge=1, le=365)
    rules: list[RuleIn] | None = Field(None, max_length=bans.MOST_RULES + 1)  # 换成这些自动封禁规则，不写用现在的


def _told(a: rules.Auto) -> dict:
    return {"id": a.id, "name": a.name, "enabled": a.enabled, "level": a.level, "kinds": list(a.kinds), "times": a.times, "hours": a.hours, "seconds": a.seconds or None,
            "forever": not a.seconds, "grow": a.grow, "most": a.most, "version": a.version, "by": a.by}


def _points(kind: str, help: str = "") -> Setting:
    return Setting(f"security_p_{kind}", f"{service.NAMES[kind]}的分数", rules.KINDS[kind], help or "每条记录计几分，0 则不计分", unit="分", group=SCORES, least=0, most=500)


class Security(Plugin):
    name = "security"
    title = "安全中心"
    tags = ("安全", "网站")
    protocol = "0.1"
    version = "0.2.0"
    project = "eavekit/eavekit-plugin-security"
    depends = ("eavekit/eavekit-plugin-safety >=0.1.11,<0.2",)
    needs = ("vault", "safety")
    metadata = store.meta
    sealed = (("security_source", "address", service.USE), ("security_ban", "address", service.USE), ("security_allow", "address", service.USE))
    permissions = (
        Permission("security:read", "查看安全中心，IP 地址打码显示", "安全中心"), Permission("security:address", "查看完整 IP 地址，按地址查找、封禁和加入白名单", "安全中心"),
        Permission("security:edit", "封禁、解除封禁和管理白名单", "安全中心"), Permission("security:rules", "管理自动封禁规则", "安全中心"))
    settings = (
        Setting("security_log", "访问日志", "", "网站服务器上访问日志的路径，nginx combined 格式，多个用逗号分隔。留空则不读取", group="安全中心", many=True),
        Setting("security_days", "记录保留天数", 30, "可疑访问记录和来源地址到期后删除", unit="天", group="安全中心", least=1, most=365),
        Setting("security_auto", "自动封禁", False, "按安全中心中的自动封禁规则判定。是否执行由“自动封禁方式”决定", group="安全中心"),
        Setting("security_auto_mode", "自动封禁方式", "default",
                "watch 为仅记录，enforce 为执行封禁，与“可疑来源处理方式”无关。default 为仅记录，从 0.1.0 升级且已有规则的站点仍按“可疑来源处理方式”",
                group="安全中心", choices=("default", "watch", "enforce")),
        Setting("security_auto_alert", "自动封禁告警个数", 20, "一天内自动封禁的来源超过此个数时告警一次，0 则不告警", unit="个", group="安全中心", least=0, most=10_000),
        Setting("security_skip", "不检查的地址", "", "网站自己的后台和脚本地址，多个用逗号分隔，可用 * 代替任意文字，例如 /admin*。路径穿越和注入仍会检查", group="安全中心"),
        Setting("security_weekly", "每周简报", True, "每周一 9:00 发送给有查看权限的人", group="安全中心"),
        Setting("security_missing", "404 过多的次数", 20, "同一来源 10 分钟内达到此次数时记录", unit="次", group="安全中心", least=5, most=10_000),
        Setting("security_fast", "请求过快的次数", 300, "同一来源 1 分钟内达到此次数时记录", unit="次", group="安全中心", least=30, most=100_000),
        *(_points(k) for k in rules.KINDS if k != "fast"),
        _points("fast", "每条记录计几分，总分最多计到“高”分数线的一半"),
        Setting("security_half", "风险分减半时间", 3, unit="天", group=SCORES, least=1, most=30),
        Setting("security_middle", "中风险分数线", 40, unit="分", group=SCORES, least=1, most=10_000),
        Setting("security_high", "高风险分数线", 100, "须大于中风险分数线", unit="分", group=SCORES, least=2, most=10_000),
        Setting("security_severe", "严重风险分数线", 200, "须大于高风险分数线", unit="分", group=SCORES, least=3, most=10_000),
    )
    migrations = (Migration("auto_follow", service.remember_old),)
    tasks = (Task("读取可疑访问", "follow", 5), Task("清理可疑访问记录", "sweep", 720), Task("发送安全中心简报", "weekly", at="09:00"))
    slots = {"monitor.checks": "checks"}

    def __init__(self) -> None:
        self.engines = engines.Engines()

    def setup(self, kit):
        self.kit, self.failed = kit, ""
        self.met: dict[tuple[int, str], int] = {}  # {(谁, 从哪个来源): 时间}，还没存进库的
        self.readings: dict[str, Reading] = {}  # {日志路径: 情况}

    # ---------------- 设置 ----------------

    def tools(self, me=None) -> service.Tools:
        """me 是看结果的人，不能看完整 IP 的给打码的。不写是插件自己用。"""
        return service.Tools(self.kit.service("vault"), self.kit.service("safety"), me is None or self.kit.host.can(me, "security:address"))

    def names(self, db, items: list[dict]) -> list[dict]:
        """by 是人的编号，换成名字。0、站点不能查人、人已经不在的都是空的。"""
        host, ids = self.kit.host, {x["by"] for x in items} - {0}
        people = host.people(db, ids) if ids and "people" in host.capabilities else {}
        return [x | {"by": people[x["by"]].name if x["by"] in people else ""} for x in items]

    def told(self, new: dict | None = None) -> rules.Rules:
        """现在的规则，new 里的换成新的。分数线颠倒了就往上顶一分，不让等级乱掉。"""
        get = lambda key: (new or {}).get(f"security_{key}", self.kit.host.setting(f"security_{key}"))
        middle = get("middle")
        high = max(get("high"), middle + 1)
        return rules.Rules({k: get(f"p_{k}") for k in rules.KINDS}, get("half"), middle, high, max(get("severe"), high + 1))

    def logs(self) -> list[str]:
        """要读的几份日志。写了两遍的、指向同一个文件的，只读一份，不然会计两次。"""
        return list({os.path.realpath(p): p for p in reversed(self.kit.host.setting("security_log"))}.values())[::-1]

    def mode(self, db) -> tuple[bool, bool]:
        """自动封禁是不是真封，和是不是还照 0.1.0 的办，跟着安全防护的设置。"""
        mode = self.kit.host.setting("security_auto_mode")
        old = mode == "default" and service.follows(db)
        return mode == "enforce" or old and self.tools().safety.enforce(), old

    def choices(self) -> list[dict]:
        """能试算的设置。"""
        host = self.kit.host
        return [{"key": s.key, "name": s.name, "value": host.setting(s.key), "least": s.least, "most": s.most, "unit": s.unit}
                for s in self.settings if s.group == SCORES]

    # ---------------- 定时任务 ----------------

    def follow(self, db):
        """一批批读，每批单独提交。出了错只记下来报告警，不往外抛：网站和后台照常，别的日志也照常。"""
        host, logs = self.kit.host, self.logs()
        names = reader.labels(logs)
        self.readings = {p: self.readings.get(p) or Reading() for p in logs}
        for p, one in self.readings.items():
            one.label = names[p]
        until, turn, wrong = monotonic() + TIME, deque(logs), dict.fromkeys(logs, "")
        while turn:  # 几份轮流读，一份再大也不会让别的等着
            path = turn.popleft()
            more, wrong[path] = self._safe(db, lambda path=path: self._read(db, path), names[path] if len(logs) > 1 else "")
            if wrong[path]:
                self.readings[path].reset()
            elif more and monotonic() < until:
                turn.append(path)
        for path, one in self.readings.items():
            one.wrong = wrong[path] or ("日志中只有内网地址，无法识别访问来源。请让网站服务器记录访客的真实地址" if one.inside else "")

        def rest():
            if met := self.met:
                self.met = {}
                service.meet(db, met)
                db.commit()
            if logs:
                self._waiting(db)
            told = self.told()
            service.rescore(db, self.tools(), told)
            db.commit()
            if logs and host.setting("security_auto"):
                enforce, old = self.mode(db)
                bans.run(db, self.tools(), told, enforce, host.now().date().isoformat(), old)

        self.failed = self._safe(db, rest)[1]

    def _safe(self, db, what: Callable[[], object], label: str = "") -> tuple[object, str]:
        """做一步并提交。没做成就撤回，返回给人看的原因。"""
        try:
            got = what()
            db.commit()
            return got, ""
        except OSError as e:
            why = f"无法读取网站访问日志{f' {label}' if label else ''}：{type(e).__name__}。请检查“访问日志”设置和文件权限"
        except Exception:  # noqa: BLE001
            log.exception("处理网站访问日志时出错")
            why = f"处理网站访问日志{f' {label} ' if label else ''}时出错，请查看服务日志"
        db.rollback()
        log.warning("%s", why)
        return None, why

    def wrongs(self) -> dict[str, str]:
        """哪里有问题，{告警的编号: 说明}。只有一份日志时编号和 0.1.0 一样。"""
        some = [(one.label, one.wrong) for one in self.readings.values() if one.wrong]
        if len(self.readings) > 1:
            out = {f"security log {label}": why if label in why else f"{label}：{why}" for label, why in some}
        else:
            out = dict.fromkeys(["security log"][:len(some)], some[0][1] if some else "")
        return ({"security log": self.failed} if self.failed else {}) | out

    def _read(self, db, path: str) -> bool:
        host, tools, mine = self.kit.host, self.tools(), self.readings[path]
        at = service.place(db, path)
        host.release(db)  # 读文件和反查域名都不占着数据库连接
        if at != mine.at:  # 刚启动，或者别的进程读过一段：内存里数到一半的接不上，重新数
            mine.recent = rules.Recent()
        step = reader.read(Path(path), at)
        limits = rules.Limits(host.setting("security_fast"), host.setting("security_missing"), rules.skips(host.setting("security_skip")))
        found = rules.scan(step.lines, mine.recent, limits, host.now().tzinfo, service.ms() - host.setting("security_days") * service.DAY)
        if found.lines >= 100 or found.inside < found.lines:
            mine.inside = found.lines == found.inside
        real, waiting = self._engines(found)
        if not service.move(db, path, at, step.to):
            db.rollback()
            mine.reset()
            return False
        if found.totals or real:
            service.save(db, tools, found, waiting, real, mine.label)
        db.commit()
        mine.at = step.to
        return step.more

    def _engines(self, found: rules.Found) -> tuple[dict[str, int], set[str]]:
        """命中了规则、又自称搜索引擎的，查一查。查实的不记，只计数。返回 ({日期: 次数}, 没查清的来源)。"""
        claimed = {h.source: (h.ip, h.agent) for h in found.hits if engines.Engines.claims(h.agent)}
        if not claimed:
            return {}, set()
        got = self.engines.check(dict(claimed.values()))
        # 同一段地址里有一条不是搜索引擎的，整个来源都不放过
        mixed = {h.source for h in found.hits if h.source in claimed and not engines.Engines.claims(h.agent)}
        real = {s for s, (ip, _) in claimed.items() if got.get(ip)} - mixed
        numbers: Counter = Counter()
        for (source, day, _), n in found.totals.items():
            if source in real:
                numbers[day] += n
        found.hits = [h for h in found.hits if h.source not in real]
        found.totals = Counter({k: n for k, n in found.totals.items() if k[0] not in real})
        return dict(numbers), {s for s, (ip, _) in claimed.items() if got.get(ip) is None}

    def _waiting(self, db) -> None:
        """上次没查清的再查一遍。"""
        rows = service.waiting(db, self.tools())
        if not rows:
            return
        self.kit.host.release(db)
        got = self.engines.check({ip: agent for _, ip, agent in rows if ip})
        for tag, ip, _ in rows:
            if (real := got.get(ip)) is not None:
                service.settle(db, tag, real)
        db.commit()

    def sweep(self, db):
        host = self.kit.host
        service.sweep(db, host.setting("security_days"), host.now().date())
        bans.sweep(db, self.tools())
        db.commit()

    def weekly(self, db):
        host = self.kit.host
        today = host.now().date()
        if today.weekday() or not host.setting("security_weekly") or not host.setting("security_log") or "people" not in host.capabilities:
            return
        midnight = host.now().replace(hour=0, minute=0, second=0, microsecond=0)
        stamp = lambda days: int((midnight - timedelta(days=days)).timestamp() * 1000)
        text = service.weekly(db, self.told(), today, service.told_bans(db, self.tools(), stamp(7), stamp(0)))
        host.notify(db, host.who_can(db, "security:read"), "security.weekly", "安全中心每周简报", text)
        db.commit()

    def checks(self, db):
        """同一等级的合成一条，不会一个来源发一次。"""
        out = self.wrongs()
        if most := self.kit.host.setting("security_auto_alert"):
            day = self.kit.host.now().date()
            number, when = service.banned_on(db, day.isoformat()), f"{day.month} 月 {day.day} 日"
            if number["ban"] > most:
                out["security auto"] = f"{when}自动封禁的访问来源超过 {most} 个，请在安全中心核对是否有误判"
            if number["watch"] > most:
                out["security auto watch"] = f"{when}达到自动封禁规则的访问来源超过 {most} 个，均仅记录、未执行，请在安全中心核对规则"
        for level, number in service.urgent(db, self.tools(), self.told()).items():
            out[f"security {level}"] = f"{number} 个访问来源达到{'严重' if level == 'severe' else '高'}风险，请在安全中心处理"
        return out

    # ---------------- 接口 ----------------

    def routers(self):
        host = self.kit.host
        read, edit = lambda: host.user("security:read"), lambda: host.user("security:read", "security:edit")
        rule_by = lambda: host.user("security:read", "security:rules")

        def meet(request: Request, me=read()):
            """记下这个人从哪来，只放在内存里，定时任务再存，看一眼不写库。"""
            if ip := host.client_ip(request):
                self.met[me.id, self.tools().tag(ip)] = service.ms()

        api = APIRouter(prefix="/security", dependencies=[Depends(meet)])
        # 填地址的都要能看完整 IP：不然封一段、看哪些来源变成已封禁，几次就试出来了
        find_by, edit_by = lambda: host.user("security:read", "security:address"), lambda: host.user("security:read", "security:edit", "security:address")

        def sure(db, request: Request, me, what: str) -> None:
            if "step_up" in host.capabilities:
                host.step_up(db, request, me, what)

        def one(db, me, tag: str) -> dict:
            got = self.names(db, [service.detail(db, self.tools(me), self.told(), tag)])[0]
            return got | {"others": len(service.colleagues(db, [tag], me.id).get(tag, ()))}

        def mine(request: Request) -> str:
            return self.tools().tag(host.client_ip(request))

        @api.get("")
        def look(me=read(), db=host.db()):
            """今天和近 30 天的可疑访问，风险最高的几个来源"""
            day = host.now().date()
            got, (real, old) = service.overview(db, self.tools(me), self.told(), day), self.mode(db)
            return {"on": bool(self.logs()), "logs": len(self.logs()), "wrong": "\n".join(self.wrongs().values()), "enforce": self.tools().safety.enforce(),
                    "auto": host.setting("security_auto"), "auto_enforce": real, "auto_follow": old, "auto_today": service.banned_on(db, day.isoformat()),
                    "keep": host.setting("security_days")} | got | {"top": self.names(db, got["top"])}

        @api.get("/sources")
        def sources(level: Literal["", "low", "middle", "high", "severe"] = "", skip: int = Query(0, ge=0, le=1_000_000), me=read(), db=host.db()):
            """访问来源，风险分高的在前，一次 50 个"""
            got = service.sources(db, self.tools(me), self.told(), level, skip)
            return got | {"items": self.names(db, got["items"])}

        @api.post("/find")
        def find(body: AddressIn, me=find_by(), db=host.db()):
            """按地址找来源"""
            tag = self.tools().tag(service.address(body.address))
            return one(db, me, tag)

        @api.get("/sources/{tag}")
        def detail(tag: str = TAG, me=read(), db=host.db()):
            """一个来源的风险分构成和最近 50 条访问记录"""
            return one(db, me, tag)

        @api.get("/sources/{tag}/visits")
        def visits(tag: str = TAG, before: int = Query(ge=1, lt=2**63), me=read(), db=host.db()):
            """更早的访问记录"""
            return service.visits(db, self.tools(me), tag, before)

        @api.post("/sources/{tag}/ban")
        def ban(request: Request, body: BanIn, tag: str = TAG, me=edit(), db=host.db()):
            """封禁一个来源"""
            service.meet(db, dict(self.met))
            got = bans.ban_source(db, self.tools(me), tag, me, mine(request), seconds=body.seconds, reason=body.reason, sure=body.sure)
            db.commit()
            return {k: got[k] for k in ("id", "until", "forever", "enforced")}

        @api.post("/sources/{tag}/lift")
        def lift(request: Request, tag: str = TAG, me=edit(), db=host.db()):
            """解除封着这个来源的封禁，可能是一整段"""
            sure(db, request, me, "解除封禁")
            bans.lift_source(db, self.tools(me), tag, me)
            db.commit()
            return {"ok": True}

        @api.post("/sources/{tag}/allow")
        def permit_source(request: Request, body: NoteIn, tag: str = TAG, me=edit(), db=host.db()):
            """把一个来源加入白名单，还没到期的封禁一并解除"""
            sure(db, request, me, "加入白名单")
            trust.permit_source(db, self.tools(me), tag, body.note, me, body.record)
            db.commit()
            return {"ok": True}

        @api.post("/sources/{tag}/handled")
        def handled(tag: str = TAG, me=edit(), db=host.db()):
            """标为已处理，没有新的可疑访问就不再告警"""
            service.handled(db, tag, me)
            self.tools().safety.audit(db, me, "security.handled", tag[:6])
            db.commit()
            return {"ok": True}

        @api.get("/bans")
        def banned(forever: bool = False, skip: int = Query(0, ge=0, le=1_000_000), me=read(), db=host.db()):
            """还没解除的封禁，新的在前，一次 50 条"""
            got = bans.listing(db, self.tools(me), skip, forever)
            return got | {"items": self.names(db, got["items"])}

        @api.post("/bans")
        def ban_at(request: Request, body: BanAtIn, me=edit_by(), db=host.db()):
            """封禁一个地址或一段地址，不必先出现在来源里"""
            service.meet(db, dict(self.met))
            got = bans.add(db, self.tools(me), body.address, me, mine(request), seconds=body.seconds, reason=body.reason, sure=body.sure)
            db.commit()
            return {k: got[k] for k in ("id", "until", "forever", "enforced")}

        @api.post("/bans/check")
        def check(body: AddressIn, me=edit_by(), db=host.db()):
            """封禁前看一下：包含多少个地址，有几位别的管理员在用"""
            service.meet(db, dict(self.met))
            db.commit()
            return bans.look(db, self.tools(), body.address, me)

        @api.post("/bans/find")
        def ban_of(body: AddressIn, me=find_by(), db=host.db()):
            """封着这个地址的那一条"""
            got = bans.search(db, self.tools(me), body.address)
            return got | {"items": self.names(db, got["items"])}

        @api.post("/bans/lift")
        def lift_many(request: Request, body: LiftIn, me=edit(), db=host.db()):
            """批量解除"""
            sure(db, request, me, "解除封禁")
            done = bans.lift(db, self.tools(me), body.ids, me)
            db.commit()
            return {"lifted": done}

        @api.post("/bans/{ban}")
        def change(request: Request, body: ChangeIn, ban: str = BAN, me=edit(), db=host.db()):
            """改时长、原因，或把只记录的改成执行"""
            if body.forever and body.seconds is not None or not (body.forever or body.enforce or body.seconds is not None or body.reason is not None):
                raise Refuse("请填写要修改的内容", 422)
            sure(db, request, me, "修改封禁")
            bans.change(db, self.tools(me), ban, me, body.mark, body.model_dump(exclude={"mark"}))
            db.commit()
            return {"ok": True}

        @api.get("/auto")
        def autos(me=read(), db=host.db()):
            """自动封禁规则"""
            real, old = self.mode(db)
            return {"on": host.setting("security_auto"), "enforce": real, "follow": old, "items": self.names(db, [_told(a) for a in bans.autos(db)]),
                    "suggested": [_told(a) for a in bans.suggested(db)]}

        @api.post("/auto/suggested")
        def suggest(me=rule_by(), db=host.db()):
            """添加推荐规则，添加后不启用"""
            done = bans.suggest(db, self.tools(), me)
            db.commit()
            return {"added": done}

        @api.post("/auto")
        def save_auto(body: RuleIn, me=rule_by(), db=host.db()):
            """添加或修改一条自动封禁规则"""
            bans.save_auto(db, body.auto(), self.tools(), me)
            db.commit()
            return {"ok": True}

        @api.post("/auto/{rule}/remove")
        def drop_auto(rule: int = InPath(ge=1, lt=2**63), me=rule_by(), db=host.db()):
            """删除一条自动封禁规则，已有的封禁不变"""
            bans.drop_auto(db, rule, self.tools(), me)
            db.commit()
            return {"ok": True}

        @api.get("/allow")
        def allowed(me=read(), db=host.db()):
            """白名单"""
            return {"items": self.names(db, trust.allowed(db, self.tools(me)))}

        @api.post("/allow")
        def permit(request: Request, body: AllowIn, me=edit_by(), db=host.db()):
            """把一个地址或一段地址加入白名单，还没到期的封禁一并解除"""
            sure(db, request, me, "加入白名单")
            tag = trust.permit(db, self.tools(me), body.address, body.note, me, body.record, body.sure)
            db.commit()
            return {"tag": tag}

        @api.post("/allow/{tag}")
        def record(body: RecordIn, tag: str = TAG, me=edit(), db=host.db()):
            """改要不要照常记录"""
            trust.change(db, self.tools(), tag, body.record, me)
            db.commit()
            return {"ok": True}

        @api.post("/allow/{tag}/remove")
        def forbid(tag: str = TAG, me=edit(), db=host.db()):
            """移出白名单"""
            trust.forbid(db, self.tools(me), tag, me)
            db.commit()
            return {"ok": True}

        @api.get("/rules")
        def choices(me=read()):
            """现在的分数和分数线"""
            return {"items": self.choices()}

        @api.post("/trial")
        def trial(body: TrialIn, me=read(), db=host.db()):
            """换一套分数或自动封禁规则，看近期会多封谁、少封谁。按自动封禁已开启算，不写库，不告警"""
            known = {s["key"] for s in self.choices()}
            if odd := sorted(set(body.values) - known):
                raise Refuse(f"无法识别的设置：{'、'.join(odd)[:100]}", 422)
            new = {k: self.kit.clean_setting(k, v)[0] for k, v in body.values.items()}
            line = [new.get(f"security_{k}", host.setting(f"security_{k}")) for k in ("middle", "high", "severe")]
            if not line[0] < line[1] < line[2]:
                raise Refuse("分数线须依次增大：中、高、严重", 422)
            was = bans.autos(db)
            to = [bans.check_auto(r.auto()) for r in body.rules] if body.rules is not None else was
            days = min(body.days, host.setting("security_days"))
            return {"days": days} | bans.trial(
                db, self.tools(me), self.told(), self.told(new), [a for a in was if a.enabled], [a for a in to if a.enabled], days)

        return [api]

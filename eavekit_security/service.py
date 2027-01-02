"""真正做事的函数：不认识 HTTP，也不提交，由接口或定时任务提交。"""

import ipaddress
import logging
import re
import time
from collections import Counter
from collections.abc import Collection, Iterator, Mapping
from dataclasses import dataclass
from datetime import date, timedelta
from itertools import batched, groupby
from typing import Any

from eavekit import Refuse, i18n, sql
from eavekit.i18n import join
from sqlalchemy import bindparam, delete, func, insert, select, update

from . import rules
from .reader import Place
from .store import allow, auto, block, day, hit, mark, source, staff, state
from .text import T

log = logging.getLogger("eavekit.security")
HOUR, DAY = 3_600_000, 86_400_000
STAFF = 30 * DAY  # 用安全中心的人从哪来，记多久
LOCK = "security ban"  # 封禁和白名单一次只处理一个
MOST_NEW, MOST_KEPT = 2000, 10_000  # 一天最多记这么多个新来源、这么多条记录，有人换着地址乱扫也撑不大
USE = "security.address"  # 封地址用的钥匙，定了不能改
NAMES = {"climb": T("kind.climb"), "inject": T("kind.inject"), "secret": T("kind.secret"), "method": T("kind.method"), "admin": T("kind.admin"),
         "missing": T("kind.missing"), "fast": T("kind.fast"), "script": T("kind.script")}


def ms() -> int:
    return int(time.time() * 1000)


def hide(ip: str) -> str:
    """打码：IPv4 只留前两段，IPv6 只留前两组，段的大小照写。留多了，剩下的几下就能试出来。"""
    head, _, size = ip.partition("/")
    if ":" in head:
        head = ":".join(ipaddress.ip_address(head).exploded.split(":")[:2]) + ":****"
    elif head:
        head = ".".join(head.split(".")[:2]) + ".*.*"
    return f"{head}/{size}" if size else head


_IP = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.]*\w)(?:/\d{1,3})?|(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:/\d{1,3})?(?![\w:])", re.A)


def _hide_one(m: re.Match) -> str:
    try:
        ipaddress.ip_address(m[0].partition("/")[0])
        return hide(m[0])
    except ValueError:
        return m[0]


def clean(text: str, most: int) -> str:
    """人填的原因、备注和名称，存之前就把里面的地址打码：这些字不加密，原因和名称还会写进安全防护的操作日志。"""
    return _IP.sub(_hide_one, text.strip())[:most]


@dataclass(frozen=True)
class Tools:
    """用到的别人的能力。full 是给能看完整 IP 的人用的，不是的话给出去的地址都打码。"""

    vault: Any
    safety: Any
    full: bool = True

    def shown(self, sealed: str) -> str:
        """给人看的地址。"""
        ip = self.address(sealed)
        return ip if self.full else hide(ip)

    def text(self, text: str, own: str = "", versions: bool = False) -> str:
        """给人看的一段文字，里面写着的地址同样打码。own 是这个来源自己的地址，versions 是斜杠后面的当版本号，不动。"""
        text = i18n.local(text)
        if self.full:
            return text
        if own:
            text = text.replace(own, hide(own))
        return _IP.sub(lambda m: m[0] if versions and text[: m.start()].endswith("/") else _hide_one(m), text)

    def tag(self, ip: str) -> str:
        return self.vault.tag("ip", ip)

    def address(self, sealed: str) -> str:
        """解不开就给空的，一条坏了不能让整页打不开。"""
        try:
            return self.vault.open(USE, sealed)
        except ValueError:
            return ""


# ---------------- 存 ----------------


def place(db, path: str) -> Place | None:
    row = db.execute(select(mark).where(mark.c.path == path)).first()
    return Place(row.file, row.place, row.head, row.size) if row else None


def move(db, path: str, old: Place | None, new: Place) -> bool:
    """记下读到哪了。别的进程抢先读过这一段就返回假，这批作废。"""
    values = {"file": new.file, "place": new.place, "head": new.head, "size": new.size}
    if old is None:
        return bool(sql.add(db, mark, {"path": path, **values}))
    if old == new:
        return True
    return db.execute(update(mark).where(mark.c.path == path, mark.c.file == old.file, mark.c.place == old.place).values(**values)).rowcount == 1


def muted(db, tools: Tools, tags: Collection[str]) -> set[str]:
    """白名单里不记录的。一个来源有几条管着时，听范围最小的那条：单独加过的比它所在的段优先。"""
    told = tools.safety.trusts(db, tags)
    rows = {r.tag: r for some in batched(sorted({x for v in told.values() for x in v}), 500)
            for r in db.execute(select(allow.c.tag, allow.c.size, allow.c.record).where(allow.c.tag.in_(some)))}
    near = {t: min((rows[x] for x in some if x in rows), key=lambda r: r.size, default=None) for t, some in told.items()}
    return {t for t, r in near.items() if r is None or not r.record}


def _plus(db, counts: Mapping[tuple[str, str], int]) -> None:
    for (when, kind), number in sorted(counts.items()):
        if number:
            sql.put(db, day, {"day": when, "kind": kind, "number": number}, plus=["number"])


def _today(db, when: str, kind: str) -> int:
    return db.scalar(select(day.c.number).where(day.c.day == when, day.c.kind == kind)) or 0


def save(db, tools: Tools, found: rules.Found, waiting: Collection[str] = (), engines: Mapping[str, int] | None = None, log: str = "") -> None:
    """把一批认出来的存进去。白名单里的不记，选了照常记录的除外。log 是哪份日志。waiting 是自称搜索引擎、还没查清的来源；engines 是 {日期: 查实的次数}，只计数。"""
    counts: Counter = Counter({(when, "engine"): n for when, n in (engines or {}).items()})
    tags = {s: tools.tag(s) for s in {k[0] for k in found.totals}}
    quiet = muted(db, tools, tags.values())
    mine = {s: t for s, t in tags.items() if t not in quiet}
    have: dict[str, Any] = {}
    for some in batched(sorted(mine.values()), 500):
        have |= {r.tag: r for r in db.execute(select(source).where(source.c.tag.in_(some)))}
        same = Counter({(r.tag, r.day, r.kinds): r.n for r in db.execute(
            select(hit.c.tag, hit.c.day, hit.c.kinds, func.count().label("n")).where(hit.c.tag.in_(some)).group_by(hit.c.tag, hit.c.day, hit.c.kinds))})
        _save(db, tools, found, {s: t for s, t in mine.items() if t in some}, have, same, waiting, counts, log)
    _plus(db, counts)


def _save(db, tools: Tools, found: rules.Found, mine: Mapping[str, str], have: Mapping[str, Any], same: Counter, waiting: Collection[str], counts: Counter,
          log: str) -> None:
    rows, seen = [], dict[str, dict]()
    totals = sorted((k, n) for k, n in found.totals.items() if k[0] in mine)
    room: dict[tuple[str, str], int] = {}

    def left(when: str, kind: str, most: int) -> int:
        if (when, kind) not in room:
            room[when, kind] = most - _today(db, when, kind) - counts[when, kind]
        return room[when, kind]

    for (who, when, kinds), number in totals:
        counts[when, "hit"] += number
        for kind in kinds.split(","):
            counts[when, kind] += number
        tag = mine[who]
        if who not in seen:
            if tag not in have:
                if left(when, "new", MOST_NEW) <= 0:
                    counts[when, "lost"] += number
                    continue
                room[when, "new"] -= 1
                counts[when, "new"] += 1
            seen[who] = {"hits": 0, "day": have[tag].day if tag in have else "", "first": 0, "last": 0}
        it = seen[who]
        it["hits"] += number
        if when > it["day"]:
            it["day"] = when
            counts[when, "source"] += 1
    for h in found.hits:
        if h.source not in seen:
            continue
        it, tag = seen[h.source], mine[h.source]
        it["ip"], it["first"], it["last"] = h.ip, min(it["first"] or h.at, h.at), max(it["last"], h.at)
        key = (tag, h.day, h.kinds)
        if same[key] >= rules.SAME:
            continue
        if left(h.day, "kept", MOST_KEPT) <= 0:
            counts[h.day, "lost"] += 1
            continue
        room[h.day, "kept"] -= 1
        counts[h.day, "kept"] += 1
        same[key] += 1
        rows.append({"tag": tag, "at": h.at, "day": h.day, "kinds": h.kinds, "number": h.number, "method": h.method, "path": h.path, "status": h.status,
                     "agent": h.agent, "log": log})
    for who, it in sorted(seen.items(), key=lambda x: mine[x[0]]):
        tag, old = mine[who], have.get(mine[who])
        if old:
            db.execute(update(source).where(source.c.tag == tag).values(hits=source.c.hits + it["hits"], last=max(old.last, it["last"]), day=it["day"]))
        else:
            db.execute(insert(source).values(tag=tag, address=tools.vault.seal(USE, it["ip"]), first=it["first"], last=it["last"], hits=it["hits"], score=0,
                                             day=it["day"], handled=0, engine="wait" if who in waiting else ""))
    for some in batched(rows, 500):
        db.execute(insert(hit), list(some))


# ---------------- 算分 ----------------


def by_source(db, since: int, tags: Collection[str] | None = None) -> Iterator[tuple[str, Iterator[Any]]]:
    """按来源分好的记录，每个来源里按时间先后。一边取一边给，不全放进内存。"""
    query = select(hit.c.tag, hit.c.at, hit.c.kinds).where(hit.c.at > since).order_by(hit.c.tag, hit.c.at, hit.c.id)
    if tags is not None:
        query = query.where(hit.c.tag.in_(tags))
    yield from groupby(db.execute(query, execution_options={"yield_per": 2000}), key=lambda r: r.tag)


def reach(told: rules.Rules, now: int) -> int:
    """再早的记录减半过十次，不到原来的千分之一，不算了。"""
    return now - 10 * told.half * DAY


def rescore(db, tools: Tools, told: rules.Rules) -> None:
    """把每个来源的风险分重新算一遍。分数随时间降，规则也可能改过，所以每次都全算。"""
    now, new = ms(), dict[str, int]()
    old = {r.tag: r.score for r in db.execute(select(source.c.tag, source.c.score))}
    quiet = muted(db, tools, old) if old else set()
    for tag, some in by_source(db, reach(told, now)):
        meter = rules.Meter(told)
        for r in some:
            meter.add(r.at, r.kinds)
        new[tag] = 0 if tag in quiet else meter.score(now)
    changed = [{"t": tag, "s": new.get(tag, 0)} for tag, score in sorted(old.items()) if new.get(tag, 0) != score]
    if changed:
        db.connection().execute(update(source).where(source.c.tag == bindparam("t")).values(score=bindparam("s")), changed)


def named(db, tools: Tools, rows: list[dict], most: int = 100) -> list[dict]:
    rows = sorted(rows, key=lambda r: (-r["now"], r["tag"]))[:most]
    sealed = {r.tag: r.address for r in db.execute(select(source.c.tag, source.c.address).where(source.c.tag.in_([r["tag"] for r in rows])))} if rows else {}
    return [r | {"address": tools.shown(sealed.get(r["tag"], ""))} for r in rows]


# ---------------- 看 ----------------


def overview(db, tools: Tools, told: rules.Rules, today: date, days: int = 30) -> dict:
    every = [(today - timedelta(days=n)).isoformat() for n in range(days - 1, -1, -1)]
    got = Counter({(r.day, r.kind): r.number for r in db.execute(select(day).where(day.c.day >= every[0]))})
    totals = {k: sum(got[d, k] for d in every) for k in (*rules.KINDS, "engine")}
    level = {k: 0 for k in rules.LEVELS}
    for score, n in db.execute(select(source.c.score, func.count()).group_by(source.c.score)):
        level[told.level(score)] += n
    return {
        "days": [{"day": d, "hits": got[d, "hit"], "sources": got[d, "source"]} for d in every], "since": db.scalar(select(func.min(day.c.day))) or "",
        "kinds": sorted(({"kind": k, "number": totals[k]} for k in rules.KINDS if totals[k]), key=lambda x: (-x["number"], x["kind"])),
        "levels": level, "engines": totals["engine"], "lost": got[every[-1], "lost"],
        "top": sources(db, tools, told, top=5)["items"],
    }


def bans_of(db, tools: Tools, tags: Collection[str]) -> dict[str, dict]:
    """这些来源还没解除、没到期的封禁。真封着的优先，只记录的也给，看 enforced。"""
    now, out = ms(), {}
    for tag, rows in tools.safety.past(db, tags).items() if tags else ():
        if live := [b for b in rows if not b["lifted"] and b["until"] > now]:
            out[tag] = max(live, key=lambda b: (b["enforced"], b["created"]))
    return out


def _state(row: Any, told: rules.Rules, tools: Tools, bans: Mapping[str, dict], trusted: Collection[str], quiet: Collection[str], ranges: Mapping[str, str]) -> dict:
    ban = bans.get(row.tag)
    return {"tag": row.tag, "address": tools.shown(row.address), "score": row.score, "level": told.level(row.score), "first": row.first, "last": row.last, "hits": row.hits,
            "handled": row.handled >= row.last, "by": row.handler if row.handled >= row.last else 0, "waiting": row.engine == "wait",
            "trusted": row.tag in trusted, "recorded": row.tag in trusted and row.tag not in quiet,
            "ban": {k: ban[k] for k in ("id", "until", "forever", "enforced")} | {"range": ranges.get(ban["id"], ""), "reason": tools.text(ban["reason"])} if ban else None}


def _ranges(db, tools: Tools, bans: Mapping[str, dict]) -> dict[str, str]:
    """被一整段封着的来源，写出是哪一段。"""
    ids = {b["id"] for tag, b in bans.items() if b["tag"] != tag}
    return {r.id: tools.shown(r.address) for r in db.execute(select(block.c.id, block.c.address).where(block.c.id.in_(ids)))} if ids else {}


def sources(db, tools: Tools, told: rules.Rules, level: str = "", skip: int = 0, top: int = 50) -> dict:
    """风险分高的在前。"""
    query = select(source).order_by(source.c.score.desc(), source.c.last.desc(), source.c.tag)
    if level:
        lines = (0, told.middle, told.high, told.severe, None)
        low, high = lines[rules.LEVELS.index(level)], lines[rules.LEVELS.index(level) + 1]
        query = query.where(source.c.score >= low, *([source.c.score < high] if high is not None else []))
    rows = db.execute(query.limit(top + 1).offset(skip or None)).all()
    tags = [r.tag for r in rows]
    bans, trusted, quiet = bans_of(db, tools, tags), tools.safety.trusted(db, tags), muted(db, tools, tags)
    ranges = _ranges(db, tools, bans)
    return {"items": [_state(r, told, tools, bans, trusted, quiet, ranges) for r in rows[:top]], "more": len(rows) > top}


def one(db, tag: str) -> Any:
    if (row := db.execute(select(source).where(source.c.tag == tag)).first()) is None:
        raise Refuse(T("no.source"), 404)
    return row


def detail(db, tools: Tools, told: rules.Rules, tag: str) -> dict:
    """一个来源：分数是怎么来的，和最近的访问记录。"""
    row, now, meter, number = one(db, tag), ms(), rules.Meter(told), Counter()
    for _, some in by_source(db, reach(told, now), [tag]):
        for r in some:
            meter.add(r.at, r.kinds)
            number[told.top(r.kinds)] += 1
    trusted = tools.safety.trusted(db, [tag])
    quiet = muted(db, tools, [tag])
    score = 0 if quiet else meter.score(now)
    parts = [{"kind": k, "score": round(v), "number": number[k]} for k, v in sorted(meter.parts.items(), key=lambda x: -x[1])]
    bans = bans_of(db, tools, [tag])
    return _state(row, told, tools, bans, trusted, quiet, _ranges(db, tools, bans)) | {"score": score, "level": told.level(score), "parts": parts} | visits(db, tools, tag)


def visits(db, tools: Tools, tag: str, before: int | None = None, top: int = 50) -> dict:
    """访问记录，新的在前。"""
    query = select(hit).where(hit.c.tag == tag).order_by(hit.c.at.desc(), hit.c.id.desc())
    if before is not None:
        at = select(hit.c.at).where(hit.c.id == before, hit.c.tag == tag).scalar_subquery()
        query = query.where((hit.c.at < at) | ((hit.c.at == at) & (hit.c.id < before)))
    rows = db.execute(query.limit(top + 1)).all()
    own = "" if tools.full or not rows else tools.address(one(db, tag).address)
    items = [{"id": r.id, "at": r.at, "kinds": r.kinds.split(","), "number": r.number, "method": r.method, "status": r.status, "log": r.log,
              "path": tools.text(r.path, own), "agent": tools.text(r.agent, own, versions=True)}
             for r in rows[:top]]
    return {"items": items, "more": len(rows) > top}


# ---------------- 处置 ----------------


def address(text: str) -> str:
    try:
        return str(ipaddress.ip_address(text.strip()))
    except ValueError:
        raise Refuse(T("bad.ip"), 422) from None


def handled(db, tag: str, user: Any) -> None:
    row = one(db, tag)
    db.execute(update(source).where(source.c.tag == tag).values(handled=max(ms(), row.last), handler=user.id))


# ---------------- 用安全中心的人 ----------------


def meet(db, seen: Mapping[tuple[int, str], int]) -> None:
    """记下谁从哪个来源用过安全中心。"""
    for (user, tag), at in sorted(seen.items()):
        sql.put(db, staff, {"user": user, "tag": tag, "seen": at}, set=("seen",))


def colleagues(db, tags: Collection[str], but: int = 0) -> dict[str, set[int]]:
    """这些来源里，哪些是近 30 天有人用过安全中心的，各是谁。but 是不算的人。"""
    out: dict[str, set[int]] = {}
    for r in db.execute(select(staff.c.tag, staff.c.user).where(staff.c.seen > ms() - STAFF, staff.c.user != but)):
        out.setdefault(r.tag, set()).add(r.user)
    tags = set(tags)
    return {t: who for t, who in out.items() if t in tags}


# ---------------- 告警、简报、清理 ----------------


def urgent(db, tools: Tools, told: rules.Rules) -> dict[str, int]:
    """还没处理的高风险来源各有几个。封禁了的、在白名单里的、标过已处理又没有再来的，都不算。"""
    rows = {r.tag: told.level(r.score) for r in db.execute(select(source.c.tag, source.c.score).where(source.c.score >= told.high, source.c.last > source.c.handled).limit(5000))}
    if not rows:
        return {}
    done = tools.safety.trusted(db, rows) | {tag for tag, b in tools.safety.find(db, rows).items() if b["active"]}
    return dict(Counter(level for tag, level in rows.items() if tag not in done))


def remember_old(db) -> None:
    """从 0.1.0 升上来、已有自动封禁规则的站点，没选过方式以前照旧跟着安全防护的设置，不悄悄改变。"""
    if db.execute(select(auto.c.id).limit(1)).first():
        sql.add(db, state, {"key": "auto_follow", "value": "1"})


def follows(db) -> bool:
    return db.scalar(select(state.c.value).where(state.c.key == "auto_follow")) == "1"


def count_bans(db, when: str, number: int, enforce: bool) -> None:
    """今天自动封禁了几个，超过设定的个数要提醒。"""
    _plus(db, {(when, "ban" if enforce else "watch"): number})


def banned_on(db, when: str) -> dict[str, int]:
    return {k: _today(db, when, k) for k in ("ban", "watch")}


def told_bans(db, tools: Tools, since: int, until: int) -> str:
    """这段时间自动封禁了几个，各按哪条规则。没有就是空的。"""
    rows = {r.id: r.rule for r in db.execute(select(block.c.id, block.c.rule).where(block.c.rule != "", block.c.created >= since, block.c.created < until))}
    real: dict[bool, Counter] = {True: Counter(), False: Counter()}
    for bid, b in tools.safety.get(db, rows).items():
        real[b["enforced"]][rows[bid]] += 1

    def told(some: Counter) -> dict:
        top = some.most_common(5)
        return {"n": some.total(), "rules": [T("told.rule", name=name, n=n) for name, n in top],
                "rest": T("told.rest", n=some.total() - sum(n for _, n in top)) if len(some) > 5 else ""}

    return join([T("told.ban", **told(real[True])) if real[True] else "", T("told.watch", **told(real[False])) if real[False] else ""])


def weekly(db, told: rules.Rules, today: date, bans: str = "") -> str:
    """前七个整天的简报，和再前面七天比。bans 是这几天自动封禁的情况。"""
    def week(end: date) -> Counter:
        first, out = (end - timedelta(days=7)).isoformat(), Counter()
        for r in db.execute(select(day.c.kind, day.c.number).where(day.c.day >= first, day.c.day < end.isoformat())):
            out[r.kind] += r.number
        return out

    now, was = week(today), week(today - timedelta(days=7))
    if not now["hit"]:
        return join([T("weekly.none"), bans])
    gap = now["hit"] - was["hit"]
    top = sorted((k for k in rules.KINDS if now[k]), key=lambda k: -now[k])[:3]
    high = db.scalar(select(func.count()).select_from(source).where(source.c.score >= told.high))
    return join([
        T("weekly.more", n=now["hit"], gap=gap) if gap > 0 else T("weekly.less", n=now["hit"], gap=-gap) if gap else T("weekly.same", n=now["hit"]),
        T("weekly.top", kinds=[T("weekly.kind", kind=NAMES[k], n=now[k]) for k in top]), T("weekly.high", n=high), bans])


def waiting(db, tools: Tools, most: int = 20) -> list[tuple[str, str, str]]:
    """自称搜索引擎、还没查清的来源：(指纹, 地址, 浏览器标识)。"""
    out = []
    for r in db.execute(select(source.c.tag, source.c.address).where(source.c.engine == "wait").order_by(source.c.last.desc()).limit(most)).all():
        agent = db.scalar(select(hit.c.agent).where(hit.c.tag == r.tag).order_by(hit.c.id.desc()).limit(1)) or ""
        out.append((r.tag, tools.address(r.address), agent))
    return out


def settle(db, tag: str, real: bool) -> None:
    """查清了。真是搜索引擎就把它的记录删掉。"""
    if real:
        db.execute(delete(hit).where(hit.c.tag == tag))
        db.execute(delete(source).where(source.c.tag == tag))
    else:
        db.execute(update(source).where(source.c.tag == tag).values(engine=""))


def sweep(db, keep: int, today: date) -> None:
    """到期的记录、来源和地址一起删。没查清的搜索引擎过一天就不再查。每日总数没有来源，留 400 天。"""
    old = ms() - keep * DAY
    db.execute(delete(hit).where(hit.c.at < old))
    db.execute(delete(source).where(source.c.last < old))
    db.execute(update(source).where(source.c.engine == "wait", source.c.last < ms() - DAY).values(engine=""))
    db.execute(delete(staff).where(staff.c.seen < ms() - STAFF))
    db.execute(delete(day).where(day.c.day < (today - timedelta(days=400)).isoformat()))

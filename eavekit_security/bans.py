"""封禁：手动封一个地址或一段地址、改、解除，按自己设的规则自动封，试算。真正执行的是安全防护，这里另存封的是谁。

不认识 HTTP，也不提交，由接口或定时任务提交。"""

import hashlib
import ipaddress
from collections import Counter
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from itertools import batched
from typing import Any

from eavekit import Refuse, sql
from sqlalchemy import and_, delete, func, insert, or_, select, update

from . import rules, service
from .service import DAY, USE, Tools, ms
from .store import auto, block, source

MANY = 256  # 超过这么多个地址要再确认一次
WIDEST = {4: 16, 6: 48}  # 最大的一段，都是 65,536 个来源
LONGEST = 3650 * 86_400  # 秒。再久就用永久
MOST_RULES = 20
MOST_ROUND = 1000  # 一轮最多自动封这么多个，剩下的下一轮接着


# ---------------- 封谁 ----------------


def target(text: str, inside: bool = False) -> tuple[str, list[str]]:
    """填进来的地址或 CIDR，返回写法统一的和里面每个来源的地址。IPv6 按 /64 算一个来源。inside 是内网地址也行。"""
    try:
        net = ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        raise Refuse("IP 地址格式不正确，请填写单个 IP 地址或 IP 段，例如 203.0.113.0/24", 422) from None
    if net.version == 6 and net.prefixlen == 128 and (old := net.network_address.ipv4_mapped):
        net = ipaddress.ip_network(old)
    one = 32 if net.version == 4 else 64
    if net.prefixlen > one:
        net = net.supernet(new_prefix=one)
    if net.prefixlen < WIDEST[net.version]:
        raise Refuse("IP 段过大，IPv4 最大为 /16，IPv6 最大为 /48", 422)
    if not inside and any(net.version == n.version and net.overlaps(n) for n in rules.INSIDE):
        raise Refuse("不能封禁内网地址", 422)
    if net.prefixlen == one:
        return str(net.network_address) if net.version == 4 else str(net), [str(net.network_address)]
    return str(net), [str(a) for a in net] if net.version == 4 else [str(n.network_address) for n in net.subnets(new_prefix=64)]


def tag_of(tools: Tools, name: str, members: Sequence[str]) -> str:
    return tools.tag(members[0]) if len(members) == 1 else tools.vault.tag("ip.range", name)


def add(db, tools: Tools, text: str, user: Any, mine: str, *, seconds: int | None, reason: str = "", sure: bool = False) -> dict:
    """手动封禁，seconds 不写是永久。mine 是操作的人自己的指纹，免得把自己封在外面。"""
    name, members = target(text)
    if len(members) > MANY and not sure:
        raise Refuse(f"{name} 包含 {len(members)} 个地址，请确认后再封禁", 409)
    tag = tag_of(tools, name, members)
    covers = [tools.tag(ip) for ip in members] if len(members) > 1 else []
    if mine == tag or mine in covers:
        raise Refuse("不能封禁当前正在使用的网络地址", 409)
    sql.lock(db, service.LOCK)
    if (others := set().union(*service.colleagues(db, covers or [tag], user.id).values())) and not sure:
        raise Refuse(f"近 30 天有 {len(others)} 位其他管理员在此地址使用过安全中心，封禁后对方可能无法进入后台，请确认后再封禁", 409)
    if tools.safety.trusted(db, [tag]):
        raise Refuse("此地址在白名单中，请先移出白名单", 409)
    if tools.safety.find(db, [tag]).get(tag, {}).get("active"):
        raise Refuse("此地址已封禁，可在封禁列表中修改", 409)
    try:
        got = tools.safety.ban(db, tag, service.clean(reason, 100) or "手动封禁", user, seconds, forever=seconds is None, covers=covers)
    except ValueError:
        raise Refuse("封禁的 IP 段过多，请先解除不再需要的", 409) from None
    db.execute(insert(block).values(id=got["id"], tag=tag, address=tools.vault.seal(USE, name), size=len(members), rule="", created=ms(), by=user.id))
    return got


def look(db, tools: Tools, text: str, user: Any) -> dict:
    """封之前给人看的：一共几个来源，近 30 天有几位别的管理员在里面用过安全中心。"""
    _, members = target(text)
    return {"size": len(members), "others": len(set().union(*service.colleagues(db, [tools.tag(ip) for ip in members], user.id).values()))}


def ban_source(db, tools: Tools, tag: str, *args: Any, **more: Any) -> dict:
    """封一个可疑来源。"""
    if not (ip := tools.address(service.one(db, tag).address)):
        raise Refuse("地址无法解密，不能封禁。请检查主密钥是否已更换", 409)
    return add(db, tools, ip, *args, **more)


def lift_source(db, tools: Tools, tag: str, user: Any) -> None:
    """解除封着这个来源的，可能是一整段。"""
    now = service.bans_of(db, tools, [tag]).get(tag)
    if not now or not tools.safety.lift(db, now["id"], user):
        raise Refuse("封禁已解除或已到期", 404)


def lift(db, tools: Tools, ids: Collection[str], user: Any) -> int:
    """批量解除，返回解除了几条。已经解除、到期的跳过。"""
    now = tools.safety.get(db, ids)
    return sum(now[i]["until"] > ms() and tools.safety.lift(db, i, user) for i in dict.fromkeys(ids) if i in now)


def _mark(row: Mapping[str, Any]) -> str:
    """这条封禁现在的样子。改的时候带回来，对不上就是别人先改过。"""
    return hashlib.sha256(f"{row['until']} {row['enforced']} {row['reason']}".encode()).hexdigest()[:16]


def change(db, tools: Tools, bid: str, user: Any, mark: str, more: Mapping[str, Any]) -> None:
    sql.lock(db, service.LOCK)
    now = tools.safety.get(db, [bid]).get(bid)
    if now and now["until"] > ms() and _mark(now) != mark:
        raise Refuse("此封禁已被其他人修改，请刷新后再试", 409)
    if more.get("reason") is not None:
        more = {**more, "reason": service.clean(more["reason"], 100)}
    if not tools.safety.change(db, bid, user, **more):
        raise Refuse("封禁已解除或已到期", 404)


def listing(db, tools: Tools, skip: int = 0, forever: bool = False, top: int = 50) -> dict:
    """还没解除的封禁，新的在前。登录失败这类由安全防护自己封的也在里面，可能不知道地址。"""
    rows = tools.safety.live(db, skip, top + 1, forever)
    return {"items": _items(db, tools, rows[:top]), "more": len(rows) > top, "enforce": tools.safety.enforce()}


def search(db, tools: Tools, text: str) -> dict:
    """封着这个地址的那一条，可能是一整段。"""
    name, members = target(text)
    tag = tag_of(tools, name, members)
    got = service.bans_of(db, tools, [tag]).get(tag)
    return {"items": _items(db, tools, [got]) if got else [], "more": False, "enforce": tools.safety.enforce()}


def _items(db, tools: Tools, rows: list[dict]) -> list[dict]:
    mine = {b.id: b for b in db.execute(select(block).where(block.c.id.in_([r["id"] for r in rows])))} if rows else {}
    seen = {r.tag: r.address for r in db.execute(select(source.c.tag, source.c.address).where(source.c.tag.in_([r["tag"] for r in rows])))} if rows else {}
    out = []
    for r in rows:
        b = mine.get(r["id"])
        out.append({"reason": tools.text(r["reason"])} | {k: r[k] for k in ("id", "created", "until", "forever", "enforced", "active")} | {
            "address": tools.shown(b.address if b else seen.get(r["tag"], "")), "who": r["tag"][:6], "size": b.size if b else 1, "rule": b.rule if b else "",
            "source": r["tag"] if r["tag"] in seen else "", "by": b.by if b else 0, "mark": _mark(r)})
    return out


# ---------------- 自动封禁的规则 ----------------


def autos(db, only: bool = False) -> list[rules.Auto]:
    """only 是只要启用的。"""
    rows = db.execute(select(auto).where(*([auto.c.enabled] if only else [])).order_by(auto.c.id))
    return [rules.Auto(r.id, r.name, r.enabled, r.level, tuple(k for k in r.kinds.split(",") if k), r.times, r.hours, r.seconds, r.grow, r.most, r.version, r.by) for r in rows]


def check_auto(a: rules.Auto) -> rules.Auto:
    if "fast" in a.kinds:
        raise Refuse("请求过快不能作为自动封禁的条件，以免误伤共用网络的用户", 422)
    if not a.level and not a.times:
        raise Refuse("请至少设置一个条件：风险等级或累计次数", 422)
    if a.kinds and not a.times:
        raise Refuse("选择了命中规则时，须填写累计次数", 422)
    if a.grow and a.seconds and a.most < a.seconds:
        raise Refuse("翻倍时长上限不能小于封禁时长", 422)
    if not a.name.strip():
        raise Refuse("请填写规则名称", 422)
    return a


def save_auto(db, a: rules.Auto, tools: Tools, user: Any) -> int:
    """id 是 0 就新加一条。"""
    check_auto(a)
    values = {"name": service.clean(a.name, 40), "enabled": a.enabled, "level": a.level, "kinds": ",".join(sorted(a.kinds)), "times": a.times, "hours": a.hours,
              "seconds": a.seconds, "grow": a.grow, "most": max(a.most, a.seconds)}
    by = {"version": a.version + 1, "by": user.id}
    if a.id:
        if not db.scalar(select(auto.c.id).where(auto.c.id == a.id)):
            raise Refuse("规则不存在，可能已被删除，请刷新后再试", 404)
        if not db.execute(update(auto).where(auto.c.id == a.id, auto.c.version == a.version).values(**values, **by)).rowcount:
            raise Refuse("此规则已被其他人修改，请刷新后再试", 409)
    else:
        sql.lock(db, "security rule")
        if (db.scalar(select(func.count()).select_from(auto)) or 0) >= MOST_RULES:
            raise Refuse(f"最多添加 {MOST_RULES} 条规则", 409)
        db.execute(insert(auto).values(created=ms(), **values, **by))
    tools.safety.audit(db, user, "security.rule.save", values["name"], values)
    return a.id


def drop_auto(db, number: int, tools: Tools, user: Any) -> None:
    name = db.scalar(select(auto.c.name).where(auto.c.id == number))
    if name is None:
        raise Refuse("规则不存在，可能已被删除，请刷新后再试", 404)
    db.execute(delete(auto).where(auto.c.id == number))
    tools.safety.audit(db, user, "security.rule.remove", name)


def longest(some: Iterable[rules.Auto]) -> rules.Auto | None:
    """几条规则都够了，按封得最久的算。"""
    return max(some, key=lambda a: a.seconds or float("inf"), default=None)


def suggested(db) -> list[rules.Auto]:
    """还没添加过的推荐规则，按名称认。"""
    have = set(db.scalars(select(auto.c.name)))
    return [a for a in rules.SUGGESTED if a.name not in have]


def suggest(db, tools: Tools, user: Any) -> int:
    """把推荐规则都添加进来，不启用。返回添加了几条。"""
    some = suggested(db)
    for a in some:
        save_auto(db, replace(a, id=0, version=0, enabled=False), tools, user)
    return len(some)


@dataclass(frozen=True)
class _Before:
    """一个来源以前被封的情况。"""

    busy: bool  # 正封着，不用再判定
    after: int  # 这以后的记录才算
    times: int  # 被封过几次

    @classmethod
    def of(cls, tag: str, rows: list[dict], enforce: bool, old: bool, now: int) -> "_Before":
        """真封的时候，以前只记录的一概不算；解除过的算到解除那时为止，不会马上又封回去。old 见 run。"""
        some = [b for b in rows if b["enforced"] or not enforce]
        ends = [b["until"] if b["lifted"] else b["created"] for b in rows if b in some or b["lifted"] or old]
        return cls(any(not b["lifted"] and b["until"] > now for b in some), max(ends, default=0), sum(b["tag"] == tag and not b["lifted"] for b in some))


def run(db, tools: Tools, told: rules.Rules, enforce: bool, today: str = "", old: bool = False) -> int:
    """够了哪条规则就交给安全防护去封。enforce 是真封，不然只留记录，不看安全防护自己的开关。today 是记到哪一天的总数里。
    old 是还照 0.1.0 的办：改成真封以后，以前只记录的那些要有新的可疑访问才封。

    上一次封禁以后的记录才算：刚解除的不会马上又被封回去。"""
    if not (some := autos(db, only=True)):
        return 0
    sql.lock(db, service.LOCK)
    now, met, ways = ms(), list[tuple[str, rules.Auto, int]](), []
    if levels := [told.line(a.level) for a in some if a.level]:
        ways.append(source.c.score >= min(levels))
    if counted := [a for a in some if not a.level]:
        ways.append(and_(source.c.hits >= min(a.times for a in counted), source.c.last > now - max(a.hours for a in counted) * service.HOUR))
    since = min(service.reach(told, now), now - max((a.hours for a in some if a.times), default=0) * service.HOUR)
    rows = {r.tag: r for r in db.execute(select(source.c.tag, source.c.last, source.c.address).where(or_(*ways)).order_by(source.c.score.desc(), source.c.tag))}
    for part in batched(rows, 500):
        past, skip = tools.safety.past(db, part), tools.safety.trusted(db, part) | set(service.colleagues(db, part))
        before = {t: _Before.of(t, past.get(t, []), enforce, old, now) for t in part if t not in skip}
        before = {t: b for t, b in before.items() if not b.busy and b.after < rows[t].last}
        for tag, hits in service.by_source(db, since, list(before)) if before else ():
            judge = rules.Judge(told, some)
            for r in hits:
                if r.at > before[tag].after:
                    judge.add(r.at, r.kinds)
            if a := longest(judge.met(now)):
                met.append((tag, a, before[tag].times))
        if len(met) >= MOST_ROUND:
            break
    for tag, a, times in met[:MOST_ROUND]:
        seconds = a.length(times) or None
        got = tools.safety.ban(db, tag, f"自动封禁：{a.name}", None, seconds, forever=seconds is None, enforced=enforce)
        db.execute(insert(block).values(id=got["id"], tag=tag, address=rows[tag].address, size=1, rule=a.name, created=ms(), by=0))
    if met and today:
        service.count_bans(db, today, len(met[:MOST_ROUND]), enforce)
    return len(met[:MOST_ROUND])


def sweep(db, tools: Tools) -> None:
    """安全防护那边清掉了的封禁，这里的地址也删。永久的在解除以前都在。"""
    for ids in batched(db.scalars(select(block.c.id)).all(), 500):
        if gone := set(ids) - set(tools.safety.get(db, ids)):
            db.execute(delete(block).where(block.c.id.in_(gone)))


# ---------------- 试算 ----------------


def trial(db, tools: Tools, old: rules.Rules, new: rules.Rules, was: list[rules.Auto], to: list[rules.Auto], days: int) -> dict:
    """换成新的分数和规则，最近几天的记录里会多封谁、少封谁、谁的时长变了。只读，不写库，不告警。"""
    now, before, after, banned, every = ms(), Counter(), Counter(), {}, 0
    for tag, some in service.by_source(db, now - days * DAY):
        one, two = rules.Judge(old, was), rules.Judge(new, to)
        all_one, all_two = rules.Meter(old), rules.Meter(new)
        for r in some:
            for judge in (one, two):
                judge.add(r.at, r.kinds)
                judge.note(r.at)
            all_one.add(r.at, r.kinds)
            all_two.add(r.at, r.kinds)
        every += 1
        before[old.level(all_one.peak)] += 1
        after[new.level(all_two.peak)] += 1
        a, b = longest(one.ever.values()), longest(two.ever.values())
        if a or b:
            banned[tag] = {"tag": tag, "was": all_one.peak, "now": all_two.peak, "level": new.level(all_two.peak), "was_ban": _brief(a), "now_ban": _brief(b)}
    for tag in tools.safety.trusted(db, banned) | set(service.colleagues(db, banned)) if banned else ():
        del banned[tag]
    more = [r for r in banned.values() if not r["was_ban"]]
    fewer = [r for r in banned.values() if not r["now_ban"]]
    other = [r for r in banned.values() if r["was_ban"] and r["now_ban"] and r["was_ban"]["seconds"] != r["now_ban"]["seconds"]]
    return {"sources": every, "before": {k: before[k] for k in rules.LEVELS}, "after": {k: after[k] for k in rules.LEVELS},
            "bans_before": len(banned) - len(more), "bans_after": len(banned) - len(fewer), "more_total": len(more), "fewer_total": len(fewer), "other_total": len(other),
            "more": service.named(db, tools, more), "fewer": service.named(db, tools, fewer), "other": service.named(db, tools, other)}


def _brief(a: rules.Auto | None) -> dict | None:
    return {"name": a.name, "seconds": a.seconds} if a else None

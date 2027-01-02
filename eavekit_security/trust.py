"""白名单：加入、移出、改要不要记录。真正不封的是安全防护，这里另存是谁、记不记录。

不认识 HTTP，也不提交，由接口提交。"""

from typing import Any

from eavekit import Refuse, sql
from sqlalchemy import delete, select, update

from . import bans, service
from .service import LOCK, USE, Tools, clean, ms
from .store import allow, source
from .text import T


def allowed(db, tools: Tools) -> list[dict]:
    rows = db.execute(select(allow).order_by(allow.c.created.desc(), allow.c.tag))
    return [{"tag": r.tag, "address": tools.shown(r.address), "note": tools.text(r.note), "created": r.created, "by": r.by, "size": r.size, "record": r.record} for r in rows]


def permit_source(db, tools: Tools, tag: str, note: str, user: Any, record: bool = False) -> str:
    if not (ip := tools.address(service.one(db, tag).address)):
        raise Refuse(T("sealed.allow"), 409)
    return permit(db, tools, ip, note, user, record)


def permit(db, tools: Tools, text: str, note: str, user: Any, record: bool = False, sure: bool = False) -> str:
    """一个地址或一段地址加入白名单。record 是照常记录，只是不封。还没到期的封禁由安全防护一并解除。"""
    name, members = bans.target(text, inside=True) if "/" in text else (ip := service.address(text), [ip])
    if len(members) > bans.MANY and not sure:
        raise Refuse(T("many.allow", name=name, n=len(members)), 409)
    tag = bans.tag_of(tools, name, members)
    covers = [tools.tag(ip) for ip in members] if len(members) > 1 else []
    sql.lock(db, LOCK)  # 别人正在封它时等一等，免得加进来以后又冒出一条封禁
    row = {"tag": tag, "address": tools.vault.seal(USE, name), "note": clean(note, 100), "created": ms(), "by": user.id, "size": len(members), "record": record}
    if not sql.add(db, allow, row):
        raise Refuse(T("there.allow"), 409)
    try:
        tools.safety.trust(db, tag, user, covers)
    except ValueError:
        raise Refuse(T("much.allow"), 409) from None
    _quiet(db, tools, covers or [tag])
    return tag


def _quiet(db, tools: Tools, tags: list[str]) -> None:
    """不再记录的，风险分马上清零，不等下一次读日志。"""
    have = set(tags).intersection(db.scalars(select(source.c.tag).where(source.c.score > 0)))
    for some in service.batched(sorted(service.muted(db, tools, have)) if have else (), 500):
        db.execute(update(source).where(source.c.tag.in_(some)).values(score=0))


def change(db, tools: Tools, tag: str, record: bool, user: Any) -> None:
    """改要不要照常记录。"""
    if not db.execute(select(allow.c.tag).where(allow.c.tag == tag)).first():
        raise Refuse(T("gone.allow"), 404)
    db.execute(update(allow).where(allow.c.tag == tag).values(record=record))
    tools.safety.audit(db, user, "security.trust.change", tag[:6], {"record": record})


def forbid(db, tools: Tools, tag: str, user: Any) -> None:
    if not db.execute(delete(allow).where(allow.c.tag == tag)).rowcount:
        raise Refuse(T("gone.allow"), 404)
    tools.safety.distrust(db, tag, user)

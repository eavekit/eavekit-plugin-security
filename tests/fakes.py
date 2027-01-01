"""安全防护插件的替身。安全中心只靠协议第 8 节的 vault 和 safety 两种能力，这里照它们的约定写一份最小的，不用装真的也能测。

装了真的安全防护（eavekit-safety 0.1.11 起），同一批测试会自动改用真的再跑，见 conftest.py。"""

import base64
import hashlib
import ipaddress
import time
import uuid
from itertools import batched

from eavekit import Plugin, sql
from sqlalchemy import BigInteger, Boolean, Column, MetaData, String, Table, delete, insert, select, update

meta = MetaData()
bans = Table("safety_fake_ban", meta, Column("id", String(32), primary_key=True), Column("tag", String(32)), Column("reason", String(100)), Column("enforced", Boolean),
             Column("created", BigInteger), Column("until", BigInteger), Column("lifted", Boolean))
trusts = Table("safety_fake_trust", meta, Column("tag", String(32), primary_key=True))
covers = Table("safety_fake_range", meta, Column("tag", String(32), primary_key=True), Column("ban", String(32), primary_key=True))
inside = Table("safety_fake_trust_range", meta, Column("tag", String(32), primary_key=True), Column("trust", String(32), primary_key=True))
now = lambda: int(time.time() * 1000)
FOREVER = 253_402_214_400_000


class Vault:
    def tag(self, use, value):
        if use == "ip" and ":" in value:
            value = str(ipaddress.ip_network(value if "/" in value else f"{value}/64", strict=False))
        return hashlib.sha256(f"key/{use}/{value}".encode()).hexdigest()[:32]

    def seal(self, use, text):
        return base64.b85encode(f"{use}|{text}".encode()).decode()

    def open(self, use, sealed):
        if not sealed:
            return ""
        head, _, text = base64.b85decode(sealed).decode().partition("|")
        if head != use:
            raise ValueError(use)
        return text


class Service:
    def __init__(self, host):
        self.enforce = lambda: host.stored.get("safety_ban") == "enforce"

    def audit(self, *_, **__):
        pass

    def ban(self, db, tag, reason, user=None, seconds=None, *, forever=False, covers=(), enforced=None):
        row = {"id": uuid.uuid4().hex, "until": FOREVER if forever else now() + (seconds or 3600) * 1000, "enforced": self.enforce() if enforced is None else enforced}
        if row["enforced"]:
            db.execute(update(bans).where(bans.c.tag == tag, ~bans.c.enforced, ~bans.c.lifted, bans.c.until > now()).values(until=now()))
        db.execute(insert(bans).values(tag=tag, reason=reason[:100], created=now(), lifted=False, **row))
        _put(db, globals()["covers"], [{"tag": t, "ban": row["id"]} for t in covers])
        return row | {"forever": forever}

    def _row(self, b):
        active = not b.lifted and b.until > now() and (b.enforced or not self.enforce())
        return {"id": b.id, "tag": b.tag, "reason": b.reason, "created": b.created, "until": b.until, "forever": b.until >= FOREVER, "enforced": b.enforced,
                "lifted": b.lifted, "active": active}

    def banned(self, db, tag):
        return tag not in self.trusted(db, [tag]) and any(not b["lifted"] and b["until"] > now() and b["enforced"] for b in self.past(db, [tag]).get(tag, []))

    def past(self, db, tags):
        out = {}
        for part in batched(tags, 500):
            rows = [(b.tag, b) for b in db.execute(select(bans).where(bans.c.tag.in_(part)))]
            rows += [(b.who, b) for b in db.execute(select(covers.c.tag.label("who"), bans).join(bans, bans.c.id == covers.c.ban).where(covers.c.tag.in_(part)))]
            for who, b in sorted(rows, key=lambda x: x[1].created):
                out.setdefault(who, []).append(self._row(b))
        return out

    def find(self, db, tags):
        return {t: ([b for b in rows if b["active"]] or rows)[-1] for t, rows in self.past(db, tags).items()}

    def get(self, db, ids):
        return {b.id: self._row(b) for part in batched(ids, 500) for b in db.execute(select(bans).where(bans.c.id.in_(part)))}

    def live(self, db, skip=0, most=50, forever=False):
        query = select(bans).where(~bans.c.lifted, bans.c.until > now(), *([bans.c.until >= FOREVER] if forever else [])).order_by(bans.c.created.desc(), bans.c.id)
        return [self._row(b) for b in db.execute(query.limit(most).offset(skip or None))]

    def change(self, db, bid, user, *, reason=None, seconds=None, forever=False, enforce=False):
        new = {"reason": reason} if reason is not None else {}
        if forever or seconds is not None:
            new["until"] = FOREVER if forever else now() + seconds * 1000
        if enforce:
            new["enforced"] = self.enforce()
        return db.execute(update(bans).where(bans.c.id == bid, ~bans.c.lifted, bans.c.until > now()).values(**new)).rowcount > 0

    def lift(self, db, bid, user):
        return db.execute(update(bans).where(bans.c.id == bid, ~bans.c.lifted).values(lifted=True, until=now())).rowcount > 0

    def trusts(self, db, tags):
        out = {}
        for part in batched(tags, 500):
            for t in db.scalars(select(trusts.c.tag).where(trusts.c.tag.in_(part))):
                out.setdefault(t, []).append(t)
            for r in db.execute(select(inside).where(inside.c.tag.in_(part))):
                out.setdefault(r.tag, []).append(r.trust)
        return out

    def trusted(self, db, tags):
        return set(self.trusts(db, tags))

    def trust(self, db, tag, user, covers=()):
        if not sql.add(db, trusts, {"tag": tag}):
            return False
        _put(db, inside, [{"tag": t, "trust": tag} for t in covers])
        self._free(db, tag)
        return True

    def distrust(self, db, tag, user):
        self._free(db, tag)
        db.execute(delete(inside).where(inside.c.trust == tag))
        return db.execute(delete(trusts).where(trusts.c.tag == tag)).rowcount > 0

    def _free(self, db, tag):
        mine = (bans.c.tag == tag) | bans.c.tag.in_(select(inside.c.tag).where(inside.c.trust == tag))
        db.execute(update(bans).where(mine, ~bans.c.lifted, bans.c.until > now()).values(lifted=True, until=now()))


def _put(db, table, rows):
    for part in batched(rows, 1000):
        db.execute(insert(table), list(part))


class Fake(Plugin):
    name, title, protocol, version = "safety", "安全防护的替身", "0.1", "0.1.11"
    project = "eavekit/eavekit-plugin-safety"
    provides = ("vault", "safety")
    metadata = meta

    def setup(self, kit):
        super().setup(kit)
        kit.provide("vault", Vault())
        kit.provide("safety", Service(kit.host._host))

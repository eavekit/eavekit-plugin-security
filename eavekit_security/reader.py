"""读日志：从上次的位置接着读一批，换过日志也不漏不重。不认识内容，不碰数据库。"""

import hashlib
import re
import time
from dataclasses import dataclass
from pathlib import Path

BATCH = 1_000_000  # 一批最多读这么多字节，约五千行
HEAD = 256
OLD = re.compile(r"[.\-_]?\d[\d.\-_]*")  # access.log.1、access.log-20261231


@dataclass(frozen=True)
class Place:
    """读到哪了。"""

    file: str = ""
    place: int = 0
    head: str = ""
    size: int = 0


@dataclass(frozen=True)
class Step:
    lines: list[str]
    to: Place
    more: bool


def labels(paths: list[str]) -> dict[str, str]:
    """给每份日志起个分得清的短名字：文件名，重名的带上文件夹。"""
    parts, size = {p: Path(p).parts for p in paths}, dict.fromkeys(paths, 1)
    told = lambda p: "/".join(parts[p][-size[p]:]).replace("//", "/")[-60:]
    for _ in range(max(map(len, parts.values()), default=0)):
        for p in [p for p in paths if sum(told(p) == told(q) for q in paths) > 1]:
            size[p] += 1
    return {p: told(p) for p in paths}


def name(path: Path) -> str:
    """认出是不是同一个文件，改名以后编号不变。"""
    s = path.stat()
    return f"{s.st_dev}-{s.st_ino}"


def head(path: Path, size: int) -> str:
    with path.open("rb") as f:
        return hashlib.sha256(f.read(size)).hexdigest()[:32]


def _age(path: Path, whole: Path) -> tuple[float, int]:
    """先后：先写完的在前。同一时刻的，access.log.2 比 access.log.1 早，带日期的反过来。"""
    number = int("".join(re.findall(r"\d", path.name[len(whole.name):])) or 0)
    return path.stat().st_mtime, -number if number < 10_000 else number


def older(path: Path) -> list[Path]:
    """换下来的旧日志，早的在前。压缩过的不读。"""
    found = [p for p in path.parent.iterdir() if p != path and p.name.startswith(path.name) and OLD.fullmatch(p.name[len(path.name):]) and p.is_file()]
    return sorted(found, key=lambda p: _age(p, path))


def _find(path: Path, at: Place, rest: list[Path]) -> Path | None:
    """上次读的那个文件现在在哪。改过名的编号不变；先复制再清空的（copytruncate），旧内容在开头一样的那份里。"""
    def same(p: Path) -> bool:
        return p.stat().st_size >= at.place and head(p, at.size) == at.head

    every = [path, *reversed(rest)]
    return next((p for p in every if name(p) == at.file and same(p)), None) or (next((p for p in every if same(p)), None) if at.size else None)


def _put(path: Path, place: int) -> Place:
    size = min(place, HEAD)
    return Place(name(path), place, head(path, size), size)


def read(path: Path, at: Place | None, batch: int = BATCH) -> Step:
    """接着读一批，只要整行。读完旧的才换下一份，中间隔了几份的，一份份读过来。"""
    path.stat()  # 没有就在这里抛 OSError
    rest = older(path) if at else []
    here, place = (_find(path, at, rest), at.place) if at else (path, 0)
    if here is None:  # 旧的那份压缩了或者删了，只能从现在的开头读
        here, place = path, 0
    with here.open("rb") as f:
        f.seek(place)
        part = f.read(batch)
    end = part.rfind(b"\n") + 1
    if not end and len(part) == batch:  # 一行比整批还长，跳过去，不然永远停在这里
        end = batch
    if end:
        return Step(part[:end].decode("utf-8", "replace").split("\n"), _put(here, place + end), here != path or len(part) == batch)
    if here == path:
        return Step([], _put(here, place), False)
    after = [*rest, path]
    after = after[after.index(here) + 1]
    # 刚改完名，网站服务器可能还在往旧的里写。新的有内容了，或者旧的一分钟没动过，才换
    if after.stat().st_size or here.stat().st_mtime < time.time() - 60:
        return Step([], _put(after, 0), True)
    return Step([], _put(here, place), False)

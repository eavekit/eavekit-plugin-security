"""认真的搜索引擎：自称是的，反查它的域名，再正着查回来对得上才算。查询只走服务器自己设的 DNS。"""

import logging
import re
import socket
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping

log = logging.getLogger("eavekit.security")
# 只收有官方说明的，依据的链接在 README 的“识别规则”里。花瓣和搜狗没有查到，和普通访客一样看
KNOWN = [(re.compile(who, re.I), ends) for who, ends in (
    ("Googlebot|AdsBot-Google|Mediapartners-Google|Google-InspectionTool|Storebot-Google|GoogleOther", (".googlebot.com", ".google.com")),
    ("bingbot|BingPreview|adidxbot", (".search.msn.com",)), ("Baiduspider", (".baidu.com", ".baidu.jp")),
    ("Yandex", (".yandex.ru", ".yandex.net", ".yandex.com")), ("Applebot", (".applebot.apple.com",)))]
WAIT = 2.0  # 一次最多等几秒


def resolve(ip: str) -> tuple[str, set[str]]:
    """返回 (域名, 这个域名的全部地址)。没有域名的给空，DNS 出毛病就抛错。"""
    try:
        name = socket.gethostbyaddr(ip)[0].lower().rstrip(".")
        return name, {str(a[4][0]) for a in socket.getaddrinfo(name, None)}
    except (socket.herror, socket.gaierror) as e:
        if e.errno in (1, 4, socket.EAI_NONAME):  # 查过了，就是没有
            return "", set()
        raise


class Engines:
    def __init__(self, ask: Callable[[str], tuple[str, set[str]]] = resolve):
        self.ask = ask
        self.known: OrderedDict[str, tuple[bool | None, float]] = OrderedDict()

    @staticmethod
    def claims(agent: str) -> tuple[str, ...]:
        return next((ends for who, ends in KNOWN if who.search(agent)), ())

    def check(self, claimed: Mapping[str, str], patience: float = 6.0) -> dict[str, bool | None]:
        """claimed 是 {地址: 浏览器标识}。真是搜索引擎、不是、没查清（空）。总共最多等 patience 秒，没轮到的下次再查。"""
        out, until = {}, time.monotonic() + patience
        for ip, agent in claimed.items():
            if not (ends := self.claims(agent)):
                out[ip] = False
                continue
            old = self.known.get(ip)
            if old and old[1] > time.monotonic():
                out[ip] = old[0]
                continue
            left = min(WAIT, until - time.monotonic())
            got = self._one(ip, ends, left) if left > 0 else None
            if left > 0:
                self.known[ip] = got, time.monotonic() + (600 if got is None else 86_400)
                while len(self.known) > 2000:
                    self.known.popitem(last=False)
            out[ip] = got
        return out

    def _one(self, ip: str, ends: tuple[str, ...], wait: float) -> bool | None:
        """系统的查询没有时限，放在另一个线程里，等够了就走。"""
        box: list[bool | None] = [None]

        def go() -> None:
            try:
                name, back = self.ask(ip)
                box[0] = name.endswith(ends) and ip in back
            except Exception as e:  # noqa: BLE001
                log.info("反查域名失败：%s", type(e).__name__)

        thread = threading.Thread(target=go, name="eavekit-security-dns", daemon=True)
        thread.start()
        thread.join(wait)
        return box[0]

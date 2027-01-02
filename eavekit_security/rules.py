"""认可疑访问、打码、算风险分。只看给进来的文字，不碰数据库和网络。

日志里的每个字都可能是别人故意写的：正则都不会因为内容特别而变慢，存下来的只当文字看。"""

import ipaddress
import re
from collections import Counter, OrderedDict, deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, tzinfo
from functools import lru_cache
from urllib.parse import unquote

from .text import T

# 规则的名字存在库里，不能改。值是默认的分数
KINDS = {"climb": 40, "inject": 40, "secret": 30, "method": 15, "admin": 10, "missing": 10, "fast": 10, "script": 5}
LEVELS = ("low", "middle", "high", "severe")
SAME = 50  # 一个来源一天里，命中规则一样的最多存这么多条，也最多计这么多次分
TWICE = 60_000  # 同一个来源、同一个地址、命中的规则一样，这么多毫秒里只计一次
MOST_IPS = 50_000  # 内存里一段时间最多记几个来源，多出来的不数快慢

_TEXT = r'[^"\\]*(?:\\.[^"\\]*)*'
# nginx 的 combined，后面多几栏也行：地址 - 用户 [时间] "请求" 状态 大小 "从哪来" "浏览器"。用户名别人能乱写，但写不出引号
LINE = re.compile(rf'(\S+) \S+ .{{0,300}}? \[([^\]]{{20,40}})\] "({_TEXT})" (\d{{3}}) \S+ "{_TEXT}" "({_TEXT})"')
ASK = re.compile(r"([A-Z]{1,20}) (\S.*?)(?: HTTP/\d(?:\.\d)?)?", re.S)
MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
USUAL = {"GET", "HEAD", "POST", "OPTIONS", "PUT", "PATCH", "DELETE"}

SECRET = re.compile(
    r"/\.(?:env|git|svn|hg|bzr|aws|azure|ssh|docker|kube|npmrc|pypirc|netrc|htpasswd|htaccess|bash_history|mysql_history|vscode|idea|ds_store|s3cfg)(?![a-z])"
    r"|/(?:wp-config\.php|id_(?:rsa|dsa|ecdsa|ed25519)|web\.config|credentials(?:\.json)?|secrets?\.(?:json|ya?ml)|database\.ya?ml|docker-compose\.ya?ml|appsettings\.json|phpinfo\.php)(?:[.~][^/]*)?$"
    r"|/(?:backup|dump|db|database|www|wwwroot|site|website|web|html)\.(?:zip|rar|7z|tar|tgz|tar\.gz|gz)$"
    r"|\.(?:sql|bak|swp|pem|key|pfx|kdbx)(?:\.(?:gz|zip|bz2|xz|7z))?$", re.I)
ADMIN = re.compile(
    r"/(?:wp-login\.php|wp-admin|xmlrpc\.php|wp-includes|wp-content|phpmyadmin|pma|myadmin|adminer(?:\.php)?|administrator|admin|manager/html|actuator|solr|jenkins|cgi-bin|boaform|gponform|hnap1|goform"
    r"|vendor/phpunit|_ignition|telescope|owa|ecp|autodiscover|geoserver|druid|nacos|server-status|server-info|remote/login|global-protect|setup\.cgi|console)(?:[/.;]|$)", re.I)
SCRIPT = re.compile(r"\.(?:php\d?|phtml|asp|aspx|ashx|asmx|jspx?|jspa|cfm|cgi|pl|do|action)(?:[/;]|$)", re.I)
CLIMB = re.compile(r"(?:^|[/\\=&:])\.\.(?:[/\\;]|$)|/etc/(?:passwd|shadow|hosts)\b|\b(?:win|boot)\.ini\b|/proc/self/", re.I)
CLIMB_RAW = re.compile(r"%c0%a[ef]", re.I)
INJECT = re.compile(
    r"\bunion\b[\s/*+()]{1,20}(?:all\b[\s/*+()]{1,20})?select\b|['\"]\s{0,5}(?:or|and)\s{1,5}['\"\d(]|\b(?:sleep|benchmark|pg_sleep|extractvalue|updatexml|load_file)\s{0,5}\("
    r"|\bwaitfor\s{1,5}delay\b|\binformation_schema\b|;\s{0,5}(?:drop|insert|update|delete|select)\s"
    r"|<\s{0,5}(?:script|iframe|svg|img|body|object)\b|\bon(?:error|load|click|focus|mouseover)\s{0,5}=|\bjavascript:"
    r"|\$\{(?:jndi|env|sys|lower|upper|::-)|\{\{[^}]{0,40}[*_]|\bphp://|<\?(?:php|=)|\bbase64_decode\b|\ballow_url_include\b|\bauto_prepend_file\b|\beval\s{0,5}\("
    r"|(?:;|\||`|&&|\$\()\s{0,5}(?:cat|ls|id|wget|curl|bash|sh|nc|ping|whoami|uname|powershell)\b|/bin/(?:ba)?sh\b|\x00", re.I)
AGENT = re.compile(r"\$\{jndi|\(\)\s{0,5}\{|<\?php|<script", re.I)
PLAIN = re.compile(r"[\w/.\-~=&?]*", re.A)  # 只有这些字符的，不可能是注入

# ---------------- 打码 ----------------

_NAME = re.compile(r"(?<![\w.\-\[\]])([\w.\-\[\]]{1,100})[\"']?\s{0,3}[=:]\s{0,3}", re.A)
_HIDE = re.compile(r"pass|pwd|token|secret|key|auth|sess|sid$|jwt|otp|code|sign|cred|cookie|ticket|bearer|captcha|csrf|xsrf", re.I)
_LONG = re.compile(r"eyJ[\w-]{8,}(?:\.[\w-]*){0,4}|(?<![\w-])(?=[A-Za-z_-]*\d)(?=[\d_-]*[A-Za-z])[\w-]{32,}(?:\.[\w-]+){0,4}", re.A)
_WHO = re.compile(r"//[^/\s@]{1,200}@")
_BEARER = re.compile(r"\b(?:bearer|basic)\s{1,3}\S+", re.I)
_ODD = re.compile("[\x00-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb\ud800-\udfff]")


def decode(text: str) -> str:
    """百分号编码解到底，最多三层。"""
    for _ in range(3):
        if "%" not in text or (more := unquote(text, errors="replace")) == text:
            break
        text = more
    return text


def _slashes(text: str) -> str:
    r"""nginx 把引号和看不见的字节写成 \x22 这样，还原回来。"""
    if "\\" not in text:
        return text
    raw = re.sub(rb"\\x([0-9A-Fa-f]{2})", lambda m: bytes([int(m[1], 16)]), text.encode("utf-8", "replace"))
    return raw.decode("utf-8", "replace").replace('\\"', '"')


def _mask(piece: str) -> str:
    """一小段里，像密码、令牌的名字后面全部换成 ***，宁可多遮。"""
    for m in _NAME.finditer(piece):
        if _HIDE.search(m[1]):
            piece = f"{piece[:m.end()]}***"
            break
    return _LONG.sub("***", _BEARER.sub("***", _WHO.sub("//***@", piece)))


def show(text: str) -> str:
    """看不见的字符和会让文字倒着显示的，写成 \\u202e 这样。"""
    return _ODD.sub(lambda m: f"\\x{ord(m[0]):02x}" if ord(m[0]) < 256 else f"\\u{ord(m[0]):04x}", text)


def cover(target: str) -> str:
    """请求的地址，打过码、解过编码，存进库用。先按 & 拆开再解，密码里带着 %26 也不会露出后半截。"""
    path, asked, query = _slashes(target[:8192]).partition("?")
    parts = [_mask(decode(path)), *(_mask(decode(p.replace("+", " "))) for p in query.split("&"))]
    return show(parts[0] + asked + "&".join(parts[1:]))[:500]


def cover_agent(agent: str) -> str:
    return show(_mask(decode(_slashes(agent[:2000]))))[:300]


# ---------------- 认 ----------------


def skips(told: str) -> re.Pattern | None:
    """设置里不检查的地址，* 代替任意一段。"""
    some = [s.strip() for s in re.split(r"[,，\n]", told) if s.strip().startswith("/") and s.count("*") <= 2]
    return re.compile("|".join(".*".join(map(re.escape, s.split("*"))) for s in some), re.S) if some else None


def look(method: str, target: str, status: int, agent: str = "", skip: re.Pattern | None = None) -> tuple[str, ...]:
    """一次请求命中哪几条规则。method 是空的，表示请求行不成样子。"""
    out, raw = [], _slashes(target[:8192])
    path, _, query = raw.partition("?")
    path, query = decode(path), decode(query.replace("+", " "))
    # 站点自己真有的后台打开是成功的，没登录是 401，都不算；扫描的一般是 404
    failed = 400 <= status < 500 and status != 401
    if SECRET.search(path):
        out.append("secret")
    if failed and ADMIN.search(path):
        out.append("admin")
    if failed and SCRIPT.search(path):
        out.append("script")
    if out and skip and len(path) <= 1000 and skip.fullmatch(path):
        out.clear()
    if CLIMB.search(path) or CLIMB.search(query) or CLIMB_RAW.search(raw):
        out.append("climb")
    if not PLAIN.fullmatch(raw) and (INJECT.search(path) or INJECT.search(query)) or AGENT.search(agent):
        out.append("inject")
    if failed and method not in USUAL:
        out.append("method")
    return tuple(sorted(out))


@lru_cache(4096)
def when(text: str) -> int:
    """25/Dec/2026:13:05:30 +0800，换成毫秒。不用 strptime，它跟着系统语言认月份，也慢。"""
    day, month, rest = text.split("/")
    year, hour, minute, second = rest[:4], *rest[5:13].split(":")
    zone = timedelta(hours=int(rest[15:17]), minutes=int(rest[17:19])) * (-1 if rest[14] == "-" else 1)
    return int((datetime(int(year), MONTHS[month], int(day), int(hour), int(minute), int(second), tzinfo=UTC) - zone).timestamp() * 1000)


INSIDE = [ipaddress.ip_network(n) for n in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]


@lru_cache(20_000)
def place(ip: str) -> str:
    """算成哪个来源：IPv6 一家有整段 /64，合成一个。内网地址和不是地址的给空，不算访客。"""
    try:
        found = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    found = getattr(found, "ipv4_mapped", None) or found
    if any(found.version == n.version and found in n for n in INSIDE):
        return ""
    return str(ipaddress.ip_network(f"{found}/64", strict=False)) if found.version == 6 else str(found)


@dataclass(frozen=True)
class Limits:
    fast: int = 300  # 一分钟几次算请求过快
    missing: int = 20  # 十分钟几次 404 算异常
    skip: re.Pattern | None = None


@dataclass(frozen=True)
class Hit:
    source: str
    ip: str
    at: int
    day: str
    kinds: str
    method: str = ""
    path: str = ""
    status: int = 0
    agent: str = ""
    number: int = 1


@dataclass
class Recent:
    """最近几分钟每个来源请求了几次，只在内存里，过了就丢。普通访客也在这里数，但不会存下来。"""

    fast: OrderedDict = field(default_factory=OrderedDict)
    missing: OrderedDict = field(default_factory=OrderedDict)
    same: OrderedDict = field(default_factory=OrderedDict)  # {来源、地址和规则算成的数: 上次计数的时间}

    def again(self, at: int, *what: str) -> bool:
        """一分钟内计过的返回真。从计数的那次算起，一直不停地来，也是一分钟计一次。"""
        key = hash(what)
        if (last := self.same.get(key)) is not None and abs(at - last) < TWICE:
            return True
        self.same[key] = at
        self.same.move_to_end(key)
        while len(self.same) > MOST_IPS or next(iter(self.same.values())) < at - 2 * TWICE:
            self.same.popitem(last=False)
        return False

    @staticmethod
    def add(where: OrderedDict, slot: int, source: str) -> int:
        """记一次，返回这一段里的第几次。只留最近两段。"""
        if (now := where.get(slot)) is None:
            if where and slot < min(where):
                return 0
            now = where[slot] = Counter()
            while len(where) > 2:
                del where[min(where)]
        if source not in now and len(now) >= MOST_IPS:
            return 0
        now[source] += 1
        return now[source]


@dataclass
class Found:
    """一批日志里认出来的。hits 每个来源每种最多 SAME 条，totals 是没有上限的次数。"""

    hits: list[Hit] = field(default_factory=list)
    totals: Counter = field(default_factory=Counter)  # (来源, 日期, 命中的规则)
    lines: int = 0
    inside: int = 0  # 几行是内网地址

    def add(self, h: Hit) -> None:
        key = (h.source, h.day, h.kinds)
        self.totals[key] += 1
        if self.totals[key] <= SAME:
            self.hits.append(h)


def scan(lines: Iterable[str], recent: Recent, limits: Limits, zone: tzinfo, since: int = 0) -> Found:
    """看一批日志。since 以前的不看，存下来也马上要删。"""
    out = Found()
    for line in lines:
        if not (m := LINE.match(line)):
            continue
        ip, at_text, ask, status_text, agent = m.groups()
        out.lines += 1
        if not (source := place(ip)):
            out.inside += 1
            continue
        try:
            at = when(at_text)
        except (ValueError, KeyError, IndexError, OverflowError):
            continue
        if at < since:
            continue
        status, day = int(status_text), ""
        got = ASK.fullmatch(ask)
        method, target = got.groups() if got else ("", ask)
        kinds = look(method, target, status, agent, limits.skip) if ask not in ("", "-") else ()  # 连上来没说话就走的，浏览器也会这样
        often, lost = Recent.add(recent.fast, at // 60_000, source), Recent.add(recent.missing, at // 600_000, source) if status == 404 else 0
        if not kinds and often != limits.fast and lost != limits.missing:
            continue
        day = datetime.fromtimestamp(at / 1000, zone).date().isoformat()
        if kinds:
            path, told = cover(target), ",".join(kinds)
            if not recent.again(at, source, path, told):
                out.add(Hit(source, ip, at, day, told, method, path, status, cover_agent(agent)))
        # 刚好到线的那一次记一条，这一段里不再记
        if lost == limits.missing:
            out.add(Hit(source, ip, at, day, "missing", method, cover(target), status, cover_agent(agent), lost))
        if often == limits.fast:
            out.add(Hit(source, ip, at, day, "fast", agent=cover_agent(agent), number=often))
    return out


# ---------------- 风险分 ----------------


@dataclass(frozen=True)
class Rules:
    points: Mapping[str, int] = field(default_factory=lambda: dict(KINDS))
    half: int = 3  # 几天减半
    middle: int = 40
    high: int = 100
    severe: int = 200

    def level(self, score: int) -> str:
        return LEVELS[(score >= self.middle) + (score >= self.high) + (score >= self.severe)]

    def line(self, level: str) -> int:
        """到这个等级要几分。"""
        return {"low": 0, "middle": self.middle, "high": self.high, "severe": self.severe}[level]

    def top(self, kinds: str) -> str:
        """一次请求命中几条时，按分数最高的那条算。"""
        return max((k for k in kinds.split(",")), key=lambda k: self.points.get(k, 0))


class Meter:
    """按时间先后把一个来源的记录加进来，分数随时间减半。"""

    def __init__(self, rules: Rules):
        self.rules, self.at, self.parts, self.peak = rules, 0, {}, 0
        self.half = rules.half * 86_400_000

    def _to(self, at: int) -> None:
        if at > self.at:
            fade = 0.5 ** ((at - self.at) / self.half) if self.parts else 1
            self.parts = {k: v * fade for k, v in self.parts.items()}
            self.at = at

    def add(self, at: int, kinds: str) -> None:
        self._to(at)
        kind = self.rules.top(kinds)
        self.parts[kind] = self.parts.get(kind, 0) + self.rules.points.get(kind, 0)
        if kind == "fast":  # 最多算到“高”那条线的一半：一个出口后面可能有很多人
            self.parts[kind] = min(self.parts[kind], self.rules.high / 2)
        self.peak = max(self.peak, self.score())

    def score(self, now: int = 0) -> int:
        self._to(now)
        return int(sum(self.parts.values()) + 1e-6)


# ---------------- 自动封禁 ----------------


@dataclass(frozen=True)
class Auto:
    """一条自动封禁规则。等级和次数都写了的，两样都要够。"""

    id: int
    name: str
    enabled: bool = True
    level: str = ""  # 空的不看等级
    kinds: tuple[str, ...] = ()  # 空的是哪种都算
    times: int = 0  # hours 小时内累计几次，0 不看次数
    hours: int = 24
    seconds: int = 0  # 封多少秒，0 是永久
    grow: bool = False  # 再次触犯时长翻倍
    most: int = 30 * 86_400  # 翻倍最多翻到多少秒
    version: int = 0
    by: int = 0  # 最近一次改的人

    def length(self, times: int) -> int:
        """以前被封过 times 次，这次封多少秒，0 是永久。"""
        return min(self.seconds * 2 ** min(times, 30), max(self.most, self.seconds)) if self.grow else self.seconds


# 推荐规则，在页面上点一下才添加，添加后也不启用。次数和时长要调整就改这里，已经添加过的站点不受影响
SUGGESTED: tuple[Auto, ...] = (
    Auto(0, T("good.attack"), kinds=("climb", "inject"), times=3, hours=24, seconds=86_400, grow=True),
    Auto(0, T("good.files"), kinds=("secret",), times=3, hours=24, seconds=86_400, grow=True),
    Auto(0, T("good.probe"), kinds=("admin", "script"), times=10, hours=24, seconds=86_400, grow=True),
    Auto(0, T("good.severe"), level="severe", seconds=7 * 86_400, grow=True),
)


class Judge:
    """把一个来源的记录按时间加进来，看够了哪几条规则。请求过快的不算：一个出口后面可能有很多人。"""

    def __init__(self, rules: Rules, autos: Iterable[Auto]):
        self.rules, self.autos, self.meter = rules, list(autos), Meter(rules)
        self.last: dict[int, deque] = {i: deque(maxlen=a.times) for i, a in enumerate(self.autos) if a.times}
        self.ever: dict[int, Auto] = {}

    def add(self, at: int, kinds: str) -> None:
        if kinds == "fast":
            return
        self.meter.add(at, kinds)
        some = kinds.split(",")
        for i, times in self.last.items():
            if not self.autos[i].kinds or any(k in self.autos[i].kinds for k in some):
                times.append(at)

    def _met(self, i: int, now: int) -> bool:
        a = self.autos[i]
        if a.times and (len(self.last[i]) < a.times or self.last[i][0] <= now - a.hours * 3_600_000):
            return False
        return not a.level or self.meter.score(now) >= self.rules.line(a.level)

    def met(self, now: int) -> list[Auto]:
        return [a for i, a in enumerate(self.autos) if self._met(i, now)]

    def note(self, now: int) -> None:
        """试算用：记下曾经够过的规则。"""
        for i, a in enumerate(self.autos):
            if i not in self.ever and self._met(i, now):
                self.ever[i] = a

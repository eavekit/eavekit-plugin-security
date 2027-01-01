from eavekit import sql
from sqlalchemy import BigInteger, Boolean, Column, Index, Integer, MetaData, String, Table, Text, false

meta = MetaData()
# 可疑的访问来源。tag 是 vault 算的指纹，和安全防护插件封禁用的一样；address 是用 vault 封着的地址
source = Table(
    "security_source", meta,
    Column("tag", String(32), primary_key=True), Column("address", Text, nullable=False),
    Column("first", BigInteger, nullable=False), Column("last", BigInteger, nullable=False, index=True),
    Column("hits", Integer, nullable=False), Column("score", Integer, nullable=False, index=True),
    Column("day", String(10), nullable=False),  # 最近算进哪一天的来源数
    Column("handled", BigInteger, nullable=False),  # 什么时候标为已处理，之后没有新的可疑访问就不再告警
    Column("handler", BigInteger, nullable=False, server_default="0"),  # 谁标的，0 是没有
    Column("engine", String(10), nullable=False),  # wait 是自称搜索引擎、还没查清
)
# 可疑访问记录。kinds 是命中的规则，用逗号隔开，名字见 rules.KINDS，存进来就不能改名
hit = Table(
    "security_hit", meta,
    Column("id", sql.BigId, primary_key=True), Column("tag", String(32), nullable=False), Column("at", BigInteger, nullable=False, index=True),
    Column("day", String(10), nullable=False), Column("kinds", String(80), nullable=False), Column("number", Integer, nullable=False),
    Column("method", String(20), nullable=False), Column("path", String(500), nullable=False), Column("status", Integer, nullable=False),
    Column("agent", String(300), nullable=False),
    Column("log", String(60), nullable=False, server_default=""),  # 来自哪份日志，只存文件名
    Index("security_hit_tag_at", "tag", "at"),
)
# 封的是谁，封着存。时长、原因、解除没有都在安全防护的 ban 表里，编号一样。这一行跟着那边一起删，永久的留到解除以后
block = Table(
    "security_ban", meta,
    Column("id", String(32), primary_key=True), Column("tag", String(32), nullable=False), Column("address", Text, nullable=False),
    Column("size", Integer, nullable=False),  # 一共几个来源，1 是单个地址
    Column("rule", String(40), nullable=False),  # 哪条自动封禁规则封的，手动的是空
    Column("created", BigInteger, nullable=False), Column("by", BigInteger, nullable=False),  # 谁封的，0 是自动
)
# 自动封禁的规则。level 空着是不看等级，times 是 0 不看次数，seconds 是 0 永久。version 每改一次加一，靠它认出别人先改过；by 是最近一次改的人
auto = Table(
    "security_rule", meta,
    Column("id", sql.BigId, primary_key=True), Column("name", String(40), nullable=False), Column("enabled", Boolean, nullable=False), Column("level", String(10), nullable=False),
    Column("kinds", String(80), nullable=False), Column("times", Integer, nullable=False), Column("hours", Integer, nullable=False),
    Column("seconds", BigInteger, nullable=False), Column("grow", Boolean, nullable=False), Column("created", BigInteger, nullable=False),
    Column("version", Integer, nullable=False), Column("by", BigInteger, nullable=False),
    Column("most", BigInteger, nullable=False, server_default="315360000"),  # 翻倍最多翻到多少秒。0.1.0 的规则照旧是 3650 天
)
# 白名单里的地址或 IP 段，封着存。真正不封它的是安全防护插件，这里为了列出来看得懂，和定要不要记录
allow = Table(
    "security_allow", meta,
    Column("tag", String(32), primary_key=True), Column("address", Text, nullable=False),
    Column("note", String(100), nullable=False), Column("created", BigInteger, nullable=False), Column("by", BigInteger, nullable=False),
    Column("size", Integer, nullable=False, server_default="1"),  # 一共几个来源
    Column("record", Boolean, nullable=False, server_default=false()),  # 照常记录，只是不封
)
# 用安全中心的人最近从哪些来源登录，只有指纹。封禁前用来提醒会把别的管理员封在外面，自动封禁也避开它们
staff = Table(
    "security_staff", meta,
    Column("user", BigInteger, primary_key=True, autoincrement=False), Column("tag", String(32), primary_key=True, index=True), Column("seen", BigInteger, nullable=False),
)
# 每天的总数，没有来源。kind：hit 可疑访问，source 来源，engine 查实的搜索引擎，new 新来源，kept 存下的记录，lost 超过上限没存的，
# ban 自动封禁了几个，watch 自动判定要封但只记录了几个，别的是各条规则
day = Table("security_day", meta, Column("day", String(10), primary_key=True), Column("kind", String(10), primary_key=True), Column("number", Integer, nullable=False))
# 自己记的几件小事。auto_follow 是从 0.1.0 升上来、用着自动封禁规则的站点，没选过方式时还照以前的办
state = Table("security_state", meta, Column("key", String(40), primary_key=True), Column("value", String(100), nullable=False))
# 日志读到哪了。head 是文件开头 size 个字节的摘要，靠它认出换过名、复制过的日志
mark = Table(
    "security_mark", meta,
    Column("path", String(500), primary_key=True), Column("file", String(40), nullable=False), Column("place", BigInteger, nullable=False),
    Column("head", String(32), nullable=False), Column("size", Integer, nullable=False),
)

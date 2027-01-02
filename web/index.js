// 安全中心的前端：只有逻辑，页面由站点写。界面上的几块由站点传进来
import { definePlugin } from 'eavekit-web'
import { words } from './text.js'

const own = words({}) // 没说用哪种语言时是中文

export const securityPlugin = ({ blocks = [] } = {}) => definePlugin({ name: 'security', protocol: '0.1', blocks })

// 库里存的名字，换成给人看的
export const kinds = (t = own) => ({ climb: t('kind.climb'), inject: t('kind.inject'), secret: t('kind.secret'), method: t('kind.method'), admin: t('kind.admin'), missing: t('kind.missing'), fast: t('kind.fast'), script: t('kind.script') })
export const levels = (t = own) => ({ severe: t('level.severe'), high: t('level.high'), middle: t('level.middle'), low: t('level.low') })
export const KINDS = kinds(), LEVELS = levels() // 中文的，给以前的站点用

const path = tag => `/security/sources/${encodeURIComponent(tag)}`

/** 用 Vue 的站点把 reactive 传进来，s 变了页面就跟着变。host.api 见协议第 10 节 */
export const createSecurity = (host, { reactive = x => x } = {}) => {
  const { api, saveSetting } = host, t = words(host)
  // box 是概况，list 是来源，one 是点开的那一个，rules 是现在的分数，draft 是正在改的，tried 是试算结果
  const s = reactive({ box: null, bans: [], moreBans: false, forever: false, asked: '', enforce: false, autos: null, on: false, follow: false, real: false, suggested: [], level: '', list: [], more: false, one: null, allow: null, rules: null, draft: {}, days: 7, tried: null })
  let turn = 0 // 只认最后一次点开的，慢回来的不盖掉后面的
  const load = async () => { s.box = await api.get('/security') }
  const loadList = async () => {
    const level = s.level, got = await api.get('/security/sources', { level })
    if (level === s.level) Object.assign(s, { list: got.items, more: got.more })
  }
  const next = async () => {
    const level = s.level, got = await api.get('/security/sources', { level, skip: s.list.length })
    if (level !== s.level) return
    const have = new Set(s.list.map(x => x.tag))
    s.list = [...s.list, ...got.items.filter(x => !have.has(x.tag))]; s.more = got.more
  }
  const show = async ask => { const mine = ++turn, got = await ask(); if (mine === turn) s.one = got }
  const open = tag => show(() => api.get(path(tag)))
  const again = async tag => { if (s.one?.tag === tag) await open(tag); await loadList() }
  const act = name => async (tag, body = {}) => { const got = await api.post(`${path(tag)}/${name}`, body); await again(tag); return got }
  const loadAllow = async () => { s.allow = (await api.get('/security/allow')).items }
  // 封禁：asked 是正在找的地址，空的就列出全部
  const loadBans = async (skip = 0) => {
    const { forever, asked } = s, got = asked ? await api.post('/security/bans/find', { address: asked }) : await api.get('/security/bans', { forever, skip })
    if (forever !== s.forever || asked !== s.asked) return
    const have = new Set(skip ? s.bans.map(x => x.id) : [])
    Object.assign(s, { bans: [...skip ? s.bans : [], ...got.items.filter(x => !have.has(x.id))], moreBans: got.more, enforce: got.enforce })
  }
  const loadAuto = async () => { const got = await api.get('/security/auto'); Object.assign(s, { autos: got.items, on: got.on, follow: got.follow, real: got.enforce, suggested: got.suggested || [], tried: null }) }
  const loadRules = async () => { const got = await api.get('/security/rules'); Object.assign(s, { rules: got.items, draft: Object.fromEntries(got.items.map(x => [x.key, x.value])), tried: null }) }
  const changed = () => Object.fromEntries((s.rules || []).map(x => [x.key, x.value]).filter(([key, old]) => s.draft[key] !== old).map(([key]) => [key, s.draft[key]]))
  return {
    s, load, loadList, next, open, loadAllow, loadRules, loadBans, loadAuto, changed,
    find: address => show(() => api.post('/security/find', { address })), // 地址放在请求体里，不留在访问日志中
    close() { turn++; s.one = null },
    pick(level) { s.level = level; return loadList() },
    async older() { const { tag, items } = s.one, got = await api.get(`${path(tag)}/visits`, { before: items.at(-1).id }); if (s.one?.tag === tag) { s.one.items.push(...got.items); s.one.more = got.more } },
    ban: act('ban'),
    /** 按封禁编号解除：看的时候和点的时候之间，别人可能已经解除又重新封过 */
    async lift(tag, id) { const { lifted } = await api.post('/security/bans/lift', { ids: [id] }); await again(tag); if (!lifted) throw new Error(t('gone.ban')) },
    handled: act('handled'), trust: act('allow'), // 按来源操作，不用知道地址
    check: address => api.post('/security/bans/check', { address }),
    async banAt(body) { const got = await api.post('/security/bans', body); s.asked = ''; await loadBans(); return got },
    async change({ id, mark }, body) { await api.post(`/security/bans/${encodeURIComponent(id)}`, { ...body, mark }); await loadBans() },
    async liftMany(ids) { const got = await api.post('/security/bans/lift', { ids }); await loadBans(); return got.lifted },
    async saveAuto(rule) { await api.post('/security/auto', rule); await loadAuto() },
    async addSuggested() { const { added } = await api.post('/security/auto/suggested'); await loadAuto(); return added },
    /** watch 仅记录，enforce 执行，空的是停用。先定方式再启用，中途断了也不会按错的方式开始 */
    async setAuto(mode) {
      if (mode) await saveSetting('security_auto_mode', mode)
      if (s.on !== !!mode) await saveSetting('security_auto', !!mode)
      await loadAuto()
    },
    async dropAuto(id) { await api.post(`/security/auto/${encodeURIComponent(id)}/remove`); await loadAuto() },
    /** 换上正在改的这条再算。它总按启用算，不然看不出效果 */
    async tryAuto(rule) { const some = s.autos.filter(x => x.id !== rule.id); s.tried = await api.post('/security/trial', { values: {}, days: s.days, rules: [...some.map(({ by: _, ...x }) => x), { ...rule, enabled: true }] }) },
    async permit(address, note = '', more = {}) { const { tag } = await api.post('/security/allow', { address, note, ...more }); await Promise.all([loadAllow(), again(tag)]) },
    /** 在白名单里的，要不要照常记录 */
    async record(tag, record) { await api.post(`/security/allow/${encodeURIComponent(tag)}`, { record }); await Promise.all([loadAllow(), again(tag)]) },
    async forbid(tag) { await api.post(`/security/allow/${encodeURIComponent(tag)}/remove`); await Promise.all([loadAllow(), again(tag)]) },
    async trial() { s.tried = await api.post('/security/trial', { values: changed(), days: s.days }) },
    /** 一项项存。中途没存成的，报错里带上哪几项还没存 */
    async save() {
      const todo = Object.entries(changed())
      try { while (todo.length) { await saveSetting(...todo[0]); todo.shift() } } catch (e) {
        const left = todo.map(([key]) => s.rules.find(x => x.key === key)?.name || key), draft = { ...s.draft }
        await loadRules().catch(() => {}); s.draft = draft
        throw new Error(t('unsaved', { why: e.message, left }), { cause: e })
      }
      await loadRules()
    }
  }
}

/** 今天和昨天全天比 */
export const change = (days, t = own) => {
  const [was, now] = days.slice(-2).map(d => d.hits), more = now - was
  return more > 0 ? t('gap.more', { n: more }) : more < 0 ? t('gap.less', { n: -more }) : t('gap.same')
}

/** 坐标顶上那一格，凑成好念的数 */
export const roof = (most, by = 1) => [4, 6, 10, 20, 30].map(n => n * by).find(n => n >= most) ?? roof(most, by * 10)

export const units = (t = own) => ({ 60: t('unit.minutes'), 3600: t('unit.hours'), 86400: t('unit.days') })
export const UNITS = units()
/** 多少秒写成“7 天”。0 和空是永久 */
export const long = seconds => longIn(seconds, own)
/** 同上，用 t 的语言 */
export const longIn = (seconds, t) => {
  if (!seconds) return t('forever')
  const unit = [86400, 3600, 60].find(n => seconds % n === 0) || 60
  const n = Math.round(seconds / unit)
  return unit === 60 ? t('long.minutes', { n }) : unit === 3600 ? t('long.hours', { n }) : t('long.days', { n })
}
/** 填的一段里有几个来源，填得不对给 0，由后端说原因。IPv6 按 /64 算一个 */
export const count = text => {
  const [ip, size] = text.trim().split('/'), all = ip.includes(':') ? 64 : 32, n = size === undefined ? all : Number(size)
  return Number.isInteger(n) && n >= 0 && n <= (all === 64 ? 128 : 32) ? 2 ** Math.max(0, all - n) : 0
}

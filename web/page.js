// 现成的安全中心页，在后台安装时由插件管理加载。站点也可以不用它，照 index.js 自己写
// 路径和浏览器标识是别人写的，只用 h() 的文字子节点显示，不用 innerHTML，也不做成链接
import { h, reactive } from 'vue'
import { KINDS, LEVELS, UNITS, change, count, createSecurity, long, roof, securityPlugin } from './index.js'
import { ago, inZone, page, stamp } from './parts.js'

const OFF = '未启用，请先在设置中填写“访问日志”'
const QUICK = [[3600, '1 小时'], [86400, '1 天'], [604800, '7 天'], [2592000, '30 天'], ['forever', '永久'], ['own', '自定义']]
const date = d => { const [, m, n] = d.split('-').map(Number); return `${m} 月 ${n} 日` }, short = d => d.split('-').slice(1).map(Number).join('/')
// 打了码的地址会重样，后面带上来源编号才分得清
const name = x => x.address.includes('*') && x.tag ? `${x.address}（${x.tag.slice(0, 6)}）` : x.address || '地址无法解密', badge = x => h('span', { class: ['ek-level', `ek-${x.level}`] }, `${LEVELS[x.level]}风险 ${x.score}`)
const autoToday = n => [n.ban && `，今天已封禁 ${n.ban} 个`, n.watch && `，今天已记录 ${n.watch} 个`].filter(Boolean).join('')
const others = n => n > 0 ? `近 30 天有 ${n} 位其他管理员在此地址使用过安全中心，封禁后对方可能无法进入后台。` : ''
const banned = b => `${b.enforced ? '已封禁' : '仅记录封禁'}${b.range ? `（IP 段 ${b.range}）` : ''}，${b.forever ? '永久' : `至 ${stamp(b.until)}`}`
// 封多久：how 是选的哪一项，own 和 unit 是自己填的
const LONG = { how: 604800, own: 3, unit: 86400 }
const length = x => x.how === 'forever' ? { forever: true } : { seconds: x.how === 'own' ? Math.round(Number(x.own) * x.unit) : Number(x.how) }
const spell = x => x.how === 'forever' ? '永久' : long(length(x).seconds)
const split = seconds => {
  if (!seconds) return { ...LONG, how: 'forever' }
  if (QUICK.some(([n]) => n === seconds)) return { ...LONG, how: seconds }
  const unit = [86400, 3600, 60].find(n => seconds % n === 0) || 60
  return { how: 'own', own: Math.max(1, Math.round(seconds / unit)), unit }
}
const picker = (k, x, name = '封禁时长') => [
  k.field(name, { value: x.how, onChange: e => { x.how = Number(e.target.value) || e.target.value } }, 'select', QUICK.map(([value, text]) => h('option', { value }, text))),
  x.how === 'own' && h('div', { class: 'ek-pair' }, [
    k.field('自定义时长', { type: 'number', inputmode: 'numeric', required: true, min: 1, max: Math.floor(315360000 / x.unit), step: 1, value: x.own, onInput: e => { x.own = e.target.value } }),
    k.field('单位', { value: x.unit, onChange: e => { x.unit = Number(e.target.value) } }, 'select', Object.entries(UNITS).map(([value, text]) => h('option', { value }, text)))])]
const RULE = { id: 0, name: '', enabled: true, level: 'severe', kinds: [], times: 0, hours: 24, grow: false, most: 2592000 }
const when = x => [x.level && `达到${LEVELS[x.level]}风险`, x.times > 0 && `${x.hours} 小时内${x.kinds.length ? x.kinds.map(n => KINDS[n]).join('、') : '任意规则'}累计 ${x.times} 次`].filter(Boolean).join('，且')

const chart = (k, days) => {
  const top = roof(Math.max(...days.map(d => d.hits))), last = days.length - 1, now = k.s.at < 0 ? last : k.s.at, keys = { ArrowLeft: now - 1, ArrowRight: now + 1, Home: 0, End: last }
  const where = e => { const r = e.currentTarget.getBoundingClientRect(); return Math.min(last, Math.max(0, Math.floor((e.clientX - r.left) / r.width * days.length))) }, pin = n => { k.s.at = Math.min(last, Math.max(0, n)) }
  const d = days[now]
  return h('div', { class: 'ek-chart' }, [
    h('p', { class: 'ek-told', 'aria-live': 'polite' }, k.s.at < 0 ? '近 30 天可疑访问次数，点选柱形查看当天' : `${date(d.day)}：可疑访问 ${d.hits} 次，访问来源 ${d.sources} 个`),
    h('div', { class: 'ek-days', role: 'slider', tabindex: 0, 'aria-label': '选择日期', 'aria-valuemin': 0, 'aria-valuemax': last, 'aria-valuenow': now, 'aria-valuetext': `${date(d.day)}，${d.hits} 次，${d.sources} 个来源`,
      onPointerdown: e => pin(where(e)), onPointermove: e => pin(where(e)), onPointerleave: () => { k.s.at = -1 }, onKeydown: e => { if (e.key in keys) { e.preventDefault(); pin(keys[e.key]) } } }, [
      h('span', { class: 'ek-line', style: { bottom: '100%' } }, top), h('span', { class: 'ek-line', style: { bottom: '50%' } }, top / 2),
      ...days.map((x, i) => h('i', { key: x.day, class: { 'ek-on': i === now }, style: { '--n': x.hits / top } }))]),
    h('p', { class: 'ek-ends', 'aria-hidden': 'true' }, [0, 1, 2, 3].map(i => h('span', short(days[Math.round(last * i / 3)].day))))])
}
// 概况里的一组，标题和内容包在一起，宽屏上站点可以左右并排
const part = (key, title, inside) => h('section', { key }, [h('h3', title), inside])
const bars = items => { const top = Math.max(...items.map(x => x.number), 1); return h('ol', items.map(x => h('li', { key: x.name, style: { '--w': x.number / top } }, [h('span', x.name), h('b', x.told ?? x.number)]))) }

export const createPage = host => {
  inZone(host)
  const it = createSecurity(host, { reactive }), { s } = it, may = () => host.can('security:edit'), ruler = () => host.can('security:rules'), full = () => host.can('security:address')
  const loads = { all: it.load, sources: it.loadList, allow: it.loadAllow, rules: it.loadRules, bans: () => it.loadBans(), auto: it.loadAuto }
  const go = (k, tab) => { it.close(); Object.assign(k.s, { tab, edit: null, picked: [] }); s.tried = null; k.s.ready = false; return k.look() }
  const open = (k, tag) => k.run(async () => { k.s.note = ''; await it.open(tag) })
  const row = k => x => h('li', { key: x.tag }, [
    h('div', { class: 'ek-what' }, [h('button', { type: 'button', class: 'ek-name', disabled: k.s.busy, onClick: () => open(k, x.tag) }, name(x)),
      h('small', [`可疑访问 ${x.hits} 次，最近 ${ago(x.last)}`, x.trusted && `，在白名单中${x.recorded ? '（照常记录）' : ''}`, x.ban && `，${banned(x.ban)}`, x.handled && !x.ban && !x.trusted && `，已处理${x.by && `（${x.by}）`}`, x.waiting && '，自称搜索引擎，正在核实'])]),
    badge(x)])

  const told = got => got.enforced ? '已封禁' : '已记录封禁，当前为仅记录模式，未执行'
  const range = k => k.field('试算范围', { value: s.days, onChange: e => { s.days = Number(e.target.value); s.tried = null } }, 'select', [7, 14, 30].map(n => h('option', { value: n }, `近 ${n} 天`)))
  /** 表单的提交按钮，提交后先问一句。填得不对时浏览器会先拦下来 */
  const ask = (k, id, text, why, what) => k.s.ask === id ? k.sure(id, text, why, text, what) : h('div', { class: 'ek-acts' }, h('button', { class: 'ek-main', disabled: k.s.busy }, text))

  const all = k => {
    const b = s.box, total = b.days.reduce((n, d) => n + d.hits, 0), today = b.days.at(-1)
    if (!b.on && !total) return k.none(OFF)
    return [
      h('div', { class: 'ek-board' }, [
        h('p', { class: 'ek-count' }, [[today.hits, '次可疑访问'], [today.sources, '个访问来源']].map(([n, text]) => h('span', { key: text }, [h('b', n), ` ${text}`]))), h('p', { class: 'ek-told' }, `今天，${change(b.days)}`),
        chart(k, b.days)]),
      h('p', { class: 'ek-none ek-mode' }, `${b.enforce ? '手动封禁为执行。' : '手动封禁为仅记录，不会真正拦截，可在设置中更改。'}自动封禁${b.auto ? `为${b.auto_enforce ? '执行' : '仅记录'}${autoToday(b.auto_today)}` : '已停用'}。封禁只拦截后台接口，网页不受影响。`),
      b.lost > 0 && k.none(`今天的可疑访问过多，有 ${b.lost} 次只计入总数，未保存详情`),
      part('levels', '风险等级', h('div', { class: 'ek-levels' }, Object.entries(LEVELS).map(([key, text]) => h('button', { type: 'button', key, onClick: () => { s.level = key; go(k, 'sources') } }, [h('span', { class: ['ek-level', `ek-${key}`] }, `${text}风险`), h('b', b.levels[key])])))),
      b.top.length > 0 && part('top', '风险最高的访问来源', h('ul', b.top.map(row(k)))),
      b.kinds.length > 0 && part('kinds', '近 30 天命中的规则', bars(b.kinds.map(x => ({ name: KINDS[x.kind], number: x.number })))),
      b.engines > 0 && k.none(`近 30 天另有 ${b.engines} 次来自已核实的搜索引擎，不计分`),
      h('details', { key: 'table' }, [h('summary', '每日数据'), h('table', [h('thead', h('tr', ['日期', '可疑访问', '访问来源'].map(t => h('th', { scope: 'col' }, t)))), h('tbody', [...b.days].reverse().filter(d => d.day >= b.since).map(d => h('tr', { key: d.day }, [d.day, d.hits, d.sources].map(t => h('td', t)))))])])]
  }

  const sources = k => [
    full() && h('form', { class: 'ek-find', onSubmit: e => { e.preventDefault(); if (k.s.find.trim()) k.run(() => it.find(k.s.find.trim())) } }, [
      h('input', { value: k.s.find, 'aria-label': 'IP 地址', placeholder: '输入 IP 地址', autocomplete: 'off', spellcheck: false, onInput: e => { k.s.find = e.target.value } }), h('button', { disabled: k.s.busy }, '搜索')]),
    k.tabs(s.level, [['', '全部'], ...Object.entries(LEVELS)], level => k.soon(() => it.pick(level))),
    s.list.length ? h('ul', s.list.map(row(k))) : k.none('暂无可疑的访问来源'),
    s.more && h('p', k.act('加载更多', it.next))]

  const one = k => {
    const x = s.one, m = k.s.make, free = !x.trusted && (!x.ban || !x.ban.enforced && s.box?.enforce)
    return [
      h('p', k.button('返回', () => { it.close(); return k.soon(loads[k.s.tab]) })),
      h('h3', { class: 'ek-who' }, [name(x), badge(x)]),
      h('p', `可疑访问 ${x.hits} 次，首次 ${stamp(x.first)}，最近 ${stamp(x.last)}`),
      x.waiting && k.none('自称搜索引擎，正在核实。核实后将删除这些记录'), x.trusted && h('p', x.recorded ? '在白名单中，照常记录和计分，但不会被封禁' : '在白名单中，不记录，也不会被封禁'), x.ban && h('p', `${banned(x.ban)}。原因：${x.ban.reason}`),
      may() && h('div', { class: 'ek-acts' }, [
        x.ban && k.sure('lift', '解除封禁', x.ban.range ? `将解除整个 IP 段 ${x.ban.range} 的封禁` : '解除后此来源可以访问后台接口', '解除封禁', async () => { await it.lift(x.tag, x.ban.id); k.say('已解除封禁') }),
        !x.trusted && x.address && k.sure('trust', '加入白名单', '加入后不再记录和封禁此来源，已有封禁一并解除。需要照常记录时，可在白名单中更改', '加入白名单', async () => { await it.trust(x.tag); k.say('已加入白名单') }),
        !x.trusted && !x.handled && k.act('标为已处理', async () => { await it.handled(x.tag); k.say('已标为已处理，有新的可疑访问时会再次告警') })]),
      may() && free && h('details', { key: 'ban' }, [h('summary', '封禁此来源'), h('form', { onSubmit: e => { e.preventDefault(); k.s.ask = 'ban' } }, [
        h('div', { class: 'ek-grid' }, [...picker(k, m), k.field('原因（可选）', { value: m.reason, maxlength: 100, placeholder: '手动封禁', onInput: e => { m.reason = e.target.value } })]),
        ask(k, 'ban', '封禁', `${others(x.others)}${s.box?.enforce === false ? '当前为仅记录模式，只记录封禁，不会真正拦截。' : '同一网络的其他人，包括其他管理员，也无法访问后台。'}时长：${spell(m)}`, async () => { const got = await it.ban(x.tag, { ...length(m), reason: m.reason, sure: x.others > 0 }); m.reason = ''; k.say(told(got)) })])]),
      x.parts.length > 0 && (!x.trusted || x.recorded) && [h('h3', '风险分构成'), bars(x.parts.map(p => ({ name: `${KINDS[p.kind]}，${p.number} 条记录`, number: p.score, told: `${p.score} 分` })))],
      h('h3', '可疑访问记录'),
      h('ul', { class: 'ek-log' }, x.items.map(v => h('li', { key: v.id }, [
        h('div', { class: 'ek-what' }, [h('b', v.kinds.map(n => KINDS[n] || n).join('、')), v.kinds[0] === 'fast' ? h('small', `1 分钟内达到 ${v.number} 次请求`) : h('code', `${v.method} ${v.path}`), v.kinds[0] === 'missing' && h('small', `10 分钟内第 ${v.number} 次 404`), v.agent && h('small', v.agent), v.log && s.box?.logs > 1 && h('small', `来自日志 ${v.log}`)]),
        h('small', { class: 'ek-when' }, [stamp(v.at), v.status > 0 && h('br'), v.status > 0 && `状态 ${v.status}`])]))),
      x.more && h('p', k.act('加载更多', it.older))]
  }

  const bans = k => {
    const m = k.s.make, n = count(m.address), all = s.bans.map(b => b.id), edit = k.s.edit
    const who = b => name({ address: b.address || '来源', tag: b.who }) + (b.address ? '' : ` ${b.who}`), picked = k.s.picked.filter(id => all.includes(id))
    return [
      k.none(`${s.enforce ? '' : '手动封禁为仅记录，不会真正拦截，可在设置中更改。'}封禁只拦截后台接口，网页不受影响。白名单中的地址不会被封禁。`),
      may() && full() && h('details', { key: 'new' }, [h('summary', '添加封禁'), h('form', { onSubmit: e => { e.preventDefault(); k.run(async () => { k.s.seen = await it.check(m.address.trim()); k.s.ask = 'new' }) } }, [
        h('div', { class: 'ek-grid' }, [
          k.field('IP 地址或 IP 段', { value: m.address, required: true, maxlength: 60, placeholder: '203.0.113.0/24', autocomplete: 'off', spellcheck: false, onInput: e => { m.address = e.target.value; if (k.s.ask === 'new') k.s.ask = '' } }),
          ...picker(k, m), k.field('原因（可选）', { value: m.reason, maxlength: 100, placeholder: '手动封禁', onInput: e => { m.reason = e.target.value } })]),
        ask(k, 'new', '封禁', `${others(k.s.seen?.others)}将封禁 ${m.address.trim()}${n > 1 ? `，共 ${n} 个地址，其中的正常用户也无法访问后台` : ''}。时长：${spell(m)}`, async () => {
          const got = await it.banAt({ address: m.address.trim(), ...length(m), reason: m.reason, sure: true }); Object.assign(m, { address: '', reason: '' }); k.say(told(got)) })])]),
      full() && h('form', { class: 'ek-find', onSubmit: e => { e.preventDefault(); s.asked = k.s.look.trim(); k.run(() => it.loadBans()) } }, [
        h('input', { value: k.s.look, 'aria-label': '查找封禁的 IP 地址', placeholder: '输入 IP 地址', autocomplete: 'off', spellcheck: false, onInput: e => { k.s.look = e.target.value } }), h('button', { disabled: k.s.busy }, '搜索'),
        s.asked && k.button('清除', () => { k.s.look = s.asked = ''; return k.soon(() => it.loadBans()) })]),
      !s.asked && k.tabs(s.forever, [[false, '全部'], [true, '永久']], forever => { s.forever = forever; return k.soon(() => it.loadBans()) }),
      may() && all.length > 1 && h('div', { class: 'ek-acts ek-pick' }, [
        h('label', [h('input', { type: 'checkbox', checked: picked.length === all.length, onChange: e => { k.s.picked = e.target.checked ? all : [] } }), ' 全选']),
        picked.length > 0 && k.sure('many', `解除 ${picked.length} 条`, `将解除 ${picked.length} 条封禁，这些地址可以访问后台接口`, '解除封禁', async () => {
          let done = 0; for (let i = 0; i < picked.length; i += 200) done += await it.liftMany(picked.slice(i, i + 200)); k.s.picked = []; k.say(`已解除 ${done} 条封禁`) })]),
      s.bans.length ? h('ul', s.bans.map(b => h('li', { key: b.id }, [
        may() && h('input', { type: 'checkbox', 'aria-label': `选择 ${who(b)}`, checked: picked.includes(b.id), onChange: e => { k.s.picked = e.target.checked ? [...picked, b.id] : picked.filter(id => id !== b.id) } }),
        h('div', { class: 'ek-what' }, [b.source ? h('button', { type: 'button', class: 'ek-name', disabled: k.s.busy, onClick: () => open(k, b.source) }, who(b)) : h('b', who(b)), b.size > 1 && h('small', `IP 段，${b.size} 个地址`),
          h('small', `原因：${b.reason}`), h('small', `${b.by && `${b.by} 于 `}${stamp(b.created)} 封禁${b.forever ? '' : `，至 ${stamp(b.until)}`}${b.enforced ? '' : '，仅记录，未执行'}`)]),
        b.forever && h('span', { class: 'ek-level ek-severe' }, '永久'),
        may() && edit?.id !== b.id && h('div', { class: 'ek-acts' }, [
          !b.enforced && s.enforce && k.act('执行封禁', async () => { await it.change(b, { enforce: true }); k.say('已执行封禁') }),
          k.button('编辑', () => { k.s.edit = { id: b.id, mark: b.mark, reason: b.reason, old: b.reason, how: 'keep', own: LONG.own, unit: LONG.unit } }),
          k.sure(b.id, '解除', b.size > 1 ? `将解除整个 IP 段，共 ${b.size} 个地址` : '解除后此地址可以访问后台接口', '解除封禁', async () => { await it.liftMany([b.id]); k.say('已解除封禁') })]),
        may() && edit?.id === b.id && h('form', { class: 'ek-edit', onSubmit: e => { e.preventDefault(); k.run(async () => { await it.change(edit, { ...edit.reason === edit.old ? {} : { reason: edit.reason }, ...edit.how === 'keep' ? {} : length(edit) }); k.s.edit = null; k.say('已保存') }) } }, [
          h('div', { class: 'ek-grid' }, [
            k.field('封禁时长（从现在算起）', { value: edit.how, onChange: e => { edit.how = Number(e.target.value) || e.target.value } }, 'select', [['keep', '不修改'], ...QUICK].map(([value, text]) => h('option', { value }, text))),
            edit.how === 'own' && picker(k, edit)[1], k.field('原因', { value: edit.reason, maxlength: 100, required: true, onInput: e => { edit.reason = e.target.value } })]),
          h('div', { class: 'ek-acts' }, [h('button', { class: 'ek-main', disabled: k.s.busy }, '保存'), k.button('取消', () => { k.s.edit = null })])])]))) : k.none(s.asked ? '此地址未封禁' : '暂无封禁'),
      s.moreBans && h('p', k.act('加载更多', () => it.loadBans(s.bans.length)))]
  }

  /** 自动封禁现在是哪一档，和换成别的 */
  const way = k => {
    const now = !s.on ? '' : s.real ? 'enforce' : 'watch', put = (mode, said) => async () => { await it.setAuto(mode); k.say(said) }, held = s.on && !s.follow
    return h('div', { class: 'ek-way' }, [
      h('p', [h('b', `自动封禁：${{ '': '停用', watch: '仅记录', enforce: '执行' }[now]}`), h('small', { '': '以下规则不会执行', watch: '达到规则的来源只留下记录，不会真正封禁', enforce: '达到规则的来源会被封禁，无法访问后台接口' }[now]),
        s.on && s.follow && h('small', '沿用升级前的方式，随安全防护的“可疑来源处理方式”改变。选择下面任意一种后，单独生效')]),
      host.saveSetting && ruler() && h('div', { class: 'ek-acts' }, [
        !(held && now === 'watch') && k.act('仅记录', put('watch', '自动封禁已改为仅记录')),
        !(held && now === 'enforce') && k.sure('way', '执行封禁', '近期已达到规则的来源会立即封禁。建议先仅记录一段时间并试算，确认没有误判', '执行封禁', put('enforce', '自动封禁已改为执行')),
        s.on && k.act('停用', put('', '已停用自动封禁'))])])
  }
  const does = a => `${when(a)}，封禁${a.forever ? '：永久' : ` ${long(a.seconds)}`}${a.grow && !a.forever ? `，再次触犯时时长翻倍，最长 ${long(a.most)}` : ''}`

  const auto = k => {
    const x = k.s.edit, set = (key, value) => { x[key] = value; s.tried = null }, some = s.autos
    const body = () => ({ ...Object.fromEntries([...Object.keys(RULE), 'version'].map(key => [key, x[key]])), kinds: x.times > 0 ? [...x.kinds] : [], times: Number(x.times), hours: Number(x.hours), ...length(x) })
    const save = rule => it.saveAuto({ ...Object.fromEntries([...Object.keys(RULE), 'version'].map(key => [key, rule[key]])), ...rule.forever ? { forever: true } : { seconds: rule.seconds } })
    return [
      k.none('达到任意一条已启用的规则时自动封禁，同时达到多条时按时长最久的执行。请求过快不作为依据，以免误伤共用网络的用户。'),
      way(k),
      !x && (some.length ? h('ul', some.map(a => k.row(a.id, a.name, [does(a), !a.enabled && '已停用', a.by && `最近由 ${a.by} 修改`], ruler() ? [
        k.act(a.enabled ? '停用' : '启用', async () => { await save({ ...a, enabled: !a.enabled }); k.say(a.enabled ? '已停用规则' : '已启用规则') }),
        k.button('编辑', () => { s.tried = null; k.s.edit = { ...a, kinds: [...a.kinds], ...split(a.seconds) } }),
        k.sure(a.id, '删除', '删除后不再按此规则封禁，已有封禁不变', '删除', async () => { await it.dropAuto(a.id); k.say('已删除规则') })] : []))) : k.none('暂无规则')),
      !x && ruler() && h('p', k.main('添加规则', async () => { k.s.edit = { ...RULE, version: 0, kinds: [], ...LONG } })),
      !x && ruler() && s.suggested.length > 0 && h('details', { key: 'more' }, [h('summary', `推荐规则 ${s.suggested.length} 条`), h('ul', s.suggested.map(a => k.row(a.name, a.name, [does(a)]))),
        h('p', k.act('添加推荐规则', async () => { const n = await it.addSuggested(); k.say(`已添加 ${n} 条规则，均未启用。请先试算，再逐条启用`) }))]),
      x && h('form', { onSubmit: e => { e.preventDefault(); k.run(async () => { await it.saveAuto(body()); k.s.edit = null; k.say('已保存规则') }) } }, [
        h('h3', x.id ? '编辑规则' : '添加规则'),
        h('div', { class: 'ek-grid' }, [
          k.field('规则名称', { value: x.name, required: true, maxlength: 40, onInput: e => { x.name = e.target.value } }),
          k.field('风险等级', { value: x.level, onChange: e => set('level', e.target.value) }, 'select', [['', '不限'], ['middle', '中风险及以上'], ['high', '高风险及以上'], ['severe', '严重风险']].map(([value, text]) => h('option', { value }, text))),
          k.field('累计次数（0 为不限）', { type: 'number', inputmode: 'numeric', required: true, min: x.level ? 0 : 1, max: 50, step: 1, value: x.times, onInput: e => set('times', Number(e.target.value)) }),
          x.times > 0 && k.field('统计时间（小时）', { type: 'number', inputmode: 'numeric', required: true, min: 1, max: 720, step: 1, value: x.hours, onInput: e => set('hours', Number(e.target.value)) })]),
        x.times > 0 && h('fieldset', [h('legend', '累计哪些规则，不选则任意一种都计入'), h('div', { class: 'ek-acts' }, Object.entries(KINDS).filter(([key]) => key !== 'fast').map(([key, text]) => h('label', { key }, [
          h('input', { type: 'checkbox', checked: x.kinds.includes(key), onChange: e => set('kinds', e.target.checked ? [...x.kinds, key] : x.kinds.filter(n => n !== key)) }), ` ${text}`])))]),
        h('div', { class: 'ek-grid' }, [...picker(k, x), range(k)]),
        x.how !== 'forever' && h('label', { class: 'ek-check' }, [h('input', { type: 'checkbox', checked: x.grow, onChange: e => { x.grow = e.target.checked } }), ' 再次触犯时，时长翻倍']),
        x.how !== 'forever' && x.grow && h('div', { class: 'ek-grid' }, k.field('翻倍后最长（天）', { type: 'number', inputmode: 'numeric', required: true, min: Math.max(1, Math.ceil((length(x).seconds || 0) / 86400)), max: 3650, step: 1, value: Math.ceil(x.most / 86400), onInput: e => { x.most = Number(e.target.value) * 86400 } })),
        h('div', { class: 'ek-acts' }, [h('button', { class: 'ek-main', disabled: k.s.busy }, '保存'), k.act('试算', () => it.tryAuto(body()), { disabled: !x.level && !(x.times > 0) }), k.button('取消', () => { k.s.edit = null; s.tried = null })])]),
      x && result(k)]
  }

  const allow = k => {
    const m = k.s.trust, n = count(m.address)
    const add = async () => { await it.permit(m.address.trim(), m.note, { record: m.record, sure: n > 256 }); Object.assign(m, { address: '', note: '', record: false }); k.say('已加入白名单') }
    return [
      k.none('白名单中的地址不会被封禁，默认也不记录，保留到移除为止。同一地址有多条时，按范围最小的一条决定是否记录。'),
      may() && full() && h('form', { onSubmit: e => { e.preventDefault(); if (n > 256) k.s.ask = 'allow'; else k.run(add) } }, [
        h('div', { class: 'ek-grid' }, [
          k.field('IP 地址或 IP 段', { value: m.address, required: true, maxlength: 60, placeholder: '203.0.113.0/24', autocomplete: 'off', spellcheck: false, onInput: e => { m.address = e.target.value; if (k.s.ask === 'allow') k.s.ask = '' } }),
          k.field('备注（可选）', { value: m.note, maxlength: 100, onInput: e => { m.note = e.target.value } })]),
        h('label', { class: 'ek-check' }, [h('input', { type: 'checkbox', checked: m.record, onChange: e => { m.record = e.target.checked } }), ' 照常记录，但不封禁']),
        ask(k, 'allow', '保存', `将加入 ${m.address.trim()}，共 ${n} 个地址，其中的可疑来源也不会被封禁`, add)]),
      s.allow.length ? h('ul', s.allow.map(x => k.row(x.tag, name(x), [x.size > 1 && `IP 段，${x.size} 个地址`, x.record ? '照常记录，但不封禁' : '不记录，不封禁', x.note && `备注：${x.note}`, `${x.by && `${x.by} `}添加于 ${stamp(x.created)}`], may() ? [
        k.act(x.record ? '停止记录' : '照常记录', async () => { await it.record(x.tag, !x.record); k.say(x.record ? '已停止记录' : '已改为照常记录') }),
        k.sure(x.tag, '移除', '移除后将照常记录，也可能被封禁', '移除', async () => { await it.forbid(x.tag); k.say('已移出白名单') })] : []))) : k.none('暂无白名单')]
  }

  const rules = k => {
    const diff = Object.keys(it.changed()).length
    const change = (key, value) => { s.draft[key] = value; s.tried = null }
    return [
      k.none('修改后先试算，查看近期会多封禁或少封禁哪些来源。试算不保存，也不发送告警。'),
      h('form', { onSubmit: e => { e.preventDefault(); k.run(it.trial) } }, [
        h('div', { class: 'ek-grid' }, s.rules.map(x => k.field(`${x.name}（${x.unit}）`, { type: 'number', inputmode: 'numeric', required: true, step: 1, min: x.least, max: x.most, value: s.draft[x.key], onInput: e => change(x.key, e.target.value === '' ? '' : Number(e.target.value)) }))),
        h('div', { class: 'ek-grid' }, [range(k)]),
        h('div', { class: 'ek-acts' }, [h('button', { class: 'ek-main', disabled: k.s.busy }, '试算'),
          host.saveSetting && diff > 0 && k.sure('save', '保存', `将保存 ${diff} 项设置，立即生效`, '保存', async () => { await it.save(); k.say('已保存') }), diff > 0 && k.button('恢复', () => k.soon(it.loadRules))])]),
      !host.saveSetting && diff > 0 && k.none('试算满意后，请在设置中修改这些值'),
      result(k)]
  }

  const result = k => {
    const t = s.tried, ban = x => x ? `${x.name}，${long(x.seconds)}` : '不封禁'
    if (!t) return null
    const some = (title, total, items) => h('div', [h('h3', `${title} ${total} 个`), total ? h('ul', items.map(x => h('li', { key: x.tag }, [h('div', { class: 'ek-what' }, [h('b', name(x)), h('small', x.was === x.now ? `最高风险分 ${x.now}` : `最高风险分 ${x.was} → ${x.now}`), h('small', `${ban(x.was_ban)} → ${ban(x.now_ban)}`)]), h('span', { class: ['ek-level', `ek-${x.level}`] }, `${LEVELS[x.level]}风险`)]))) : k.none('暂无变化'), total > items.length && k.none(`仅显示前 ${items.length} 个`)])
    return h('div', { class: 'ek-tried' }, [
      h('p', t.sources ? `近 ${t.days} 天共 ${t.sources} 个访问来源。按自动封禁已开启计算，当前会封禁 ${t.bans_before} 个，修改后会封禁 ${t.bans_after} 个。` : '所选时间内暂无可疑访问'),
      t.sources > 0 && h('table', [h('thead', h('tr', ['最高风险等级', '当前', '修改后'].map(n => h('th', { scope: 'col' }, n)))), h('tbody', Object.entries(LEVELS).map(([key, text]) => h('tr', { key }, [text, t.before[key], t.after[key]].map(n => h('td', n)))))]),
      t.sources > 0 && h('div', { class: 'ek-two' }, [some('多封禁', t.more_total, t.more), some('少封禁', t.fewer_total, t.fewer), t.other_total > 0 && some('时长变化', t.other_total, t.other)])])
  }

  return page('security', '安全中心', {
    state: { tab: 'all', at: -1, find: '', look: '', trust: { address: '', note: '', record: false }, make: { ...LONG, address: '', reason: '' }, edit: null, picked: [] }, load: k => Promise.all([loads[k.s.tab](), s.one && it.open(s.one.tag), !s.box && k.s.tab !== 'all' && it.load()]), fresh: true,
    view: k => [
      s.box?.wrong && h('p', { class: 'ek-bad', role: 'alert' }, s.box.wrong),
      !s.one && k.tabs(k.s.tab, [['all', '概况'], ['sources', '访问来源'], ['bans', '封禁'], ['auto', '自动封禁'], ['allow', '白名单'], ['rules', '风险规则']], tab => go(k, tab)),
      s.one ? one(k) : { all, sources, bans, auto, allow, rules }[k.s.tab](k)]
  })
}

/** 今天的可疑访问，放在首页、侧边栏这些地方 */
export const createToday = host => {
  const it = createSecurity(host, { reactive }), { s } = it
  return page('security', '安全中心', {
    small: true, load: it.load, fresh: true,
    view: k => {
      if (!s.box.on) return k.none(OFF)
      const today = s.box.days.at(-1), high = s.box.levels.high + s.box.levels.severe
      return [s.box.wrong && h('p', { class: 'ek-bad' }, s.box.wrong), h('p', { class: 'ek-count' }, h('span', [h('b', today.hits), ' 次可疑访问'])), h('p', { class: 'ek-told' }, `今天，${change(s.box.days)}`),
        high > 0 && h('p', `高风险及以上的访问来源 ${high} 个`), host.go && h('div', { class: 'ek-acts' }, k.button('查看全部', () => { k.shut(); host.go('/security') }))]
    }
  })
}

export default host => securityPlugin({
  blocks: [
    { id: 'all', path: '/security', title: '安全中心', component: createPage(host), fits: ['page'], perm: 'security:read' },
    { id: 'today', title: '安全中心', component: createToday(host), fits: ['home', 'side', 'dialog'], at: ['home'], perm: 'security:read', order: 65 }
  ]
})

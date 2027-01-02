// 现成的安全中心页，在后台安装时由插件管理加载。站点也可以不用它，照 index.js 自己写
// 路径和浏览器标识是别人写的，只用 h() 的文字子节点显示，不用 innerHTML，也不做成链接
import { h, reactive } from 'vue'
import { change, count, createSecurity, kinds, levels, longIn, roof, securityPlugin, units } from './index.js'
import { ago, inZone, page, stamp, t } from './parts.js'
import { words } from './text.js'

const QUICK = [3600, 86400, 604800, 2592000], yes = x => x ? 'yes' : 'no', lasts = seconds => longIn(seconds, t), list = some => some.filter(Boolean).join(t('sep'))
const quick = () => [...QUICK.map(n => [n, lasts(n)]), ['forever', t('forever')], ['own', t('own')]]
const kind = n => kinds(t)[n] || n
const date = d => { const [, m, n] = d.split('-').map(Number); return t('date', { m, d: n }) }, short = d => d.split('-').slice(1).map(Number).join('/')
// 打了码的地址会重样，后面带上来源编号才分得清
const name = x => x.address.includes('*') && x.tag ? t('name', { address: x.address, tag: x.tag.slice(0, 6) }) : x.address || t('sealed'), badge = x => h('span', { class: ['ek-level', `ek-${x.level}`] }, t('risk.score', { level: x.level, score: x.score }))
const banned = b => t('banned', { real: yes(b.enforced), range: b.range || 'none', forever: yes(b.forever), at: stamp(b.until) })
// 封多久：how 是选的哪一项，own 和 unit 是自己填的
const LONG = { how: 604800, own: 3, unit: 86400 }
const length = x => x.how === 'forever' ? { forever: true } : { seconds: x.how === 'own' ? Math.round(Number(x.own) * x.unit) : Number(x.how) }
const spell = x => x.how === 'forever' ? t('forever') : lasts(length(x).seconds)
const split = seconds => {
  if (!seconds) return { ...LONG, how: 'forever' }
  if (QUICK.includes(seconds)) return { ...LONG, how: seconds }
  const unit = [86400, 3600, 60].find(n => seconds % n === 0) || 60
  return { how: 'own', own: Math.max(1, Math.round(seconds / unit)), unit }
}
const picker = (k, x) => [
  k.field(t('field.long'), { value: x.how, onChange: e => { x.how = Number(e.target.value) || e.target.value } }, 'select', quick().map(([value, text]) => h('option', { value }, text))),
  x.how === 'own' && h('div', { class: 'ek-pair' }, [
    k.field(t('field.own'), { type: 'number', inputmode: 'numeric', required: true, min: 1, max: Math.floor(315360000 / x.unit), step: 1, value: x.own, onInput: e => { x.own = e.target.value } }),
    k.field(t('field.unit'), { value: x.unit, onChange: e => { x.unit = Number(e.target.value) } }, 'select', Object.entries(units(t)).map(([value, text]) => h('option', { value }, text)))])]
const RULE = { id: 0, name: '', enabled: true, level: 'severe', kinds: [], times: 0, hours: 24, grow: false, most: 2592000 }
const when = x => [x.level && t('when.level', { level: x.level }), x.times > 0 && t('when.times', { hours: x.hours, what: x.kinds.length ? x.kinds.map(kind) : t('when.any'), times: x.times })].filter(Boolean).join(t('when.and'))

const chart = (k, days) => {
  const top = roof(Math.max(...days.map(d => d.hits))), last = days.length - 1, now = k.s.at < 0 ? last : k.s.at, keys = { ArrowLeft: now - 1, ArrowRight: now + 1, Home: 0, End: last }
  const where = e => { const r = e.currentTarget.getBoundingClientRect(); return Math.min(last, Math.max(0, Math.floor((e.clientX - r.left) / r.width * days.length))) }, pin = n => { k.s.at = Math.min(last, Math.max(0, n)) }
  const d = days[now]
  return h('div', { class: 'ek-chart' }, [
    h('p', { class: 'ek-told', 'aria-live': 'polite' }, k.s.at < 0 ? t('chart.hint') : t('chart.day', { day: date(d.day), n: d.hits, sources: d.sources })),
    h('div', { class: 'ek-days', role: 'slider', tabindex: 0, 'aria-label': t('chart.pick'), 'aria-valuemin': 0, 'aria-valuemax': last, 'aria-valuenow': now, 'aria-valuetext': t('chart.at', { day: date(d.day), n: d.hits, sources: d.sources }),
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
      h('small', list([t('row.hits', { n: x.hits, ago: ago(x.last) }), x.trusted && t('row.trusted', { kept: yes(x.recorded) }), x.ban && banned(x.ban), x.handled && !x.ban && !x.trusted && t('row.handled', { named: yes(x.by), by: x.by }), x.waiting && t('row.engine')]))]),
    badge(x)])

  const told = got => got.enforced ? t('said.banned') : t('said.watched')
  const range = k => k.field(t('range'), { value: s.days, onChange: e => { s.days = Number(e.target.value); s.tried = null } }, 'select', [7, 14, 30].map(n => h('option', { value: n }, t('range.days', { n }))))
  /** 表单的提交按钮，提交后先问一句。填得不对时浏览器会先拦下来 */
  const ask = (k, id, text, why, what) => k.s.ask === id ? k.sure(id, text, why, text, what) : h('div', { class: 'ek-acts' }, h('button', { class: 'ek-main', disabled: k.s.busy }, text))

  const all = k => {
    const b = s.box, total = b.days.reduce((n, d) => n + d.hits, 0), today = b.days.at(-1)
    if (!b.on && !total) return k.none(t('off'))
    return [
      h('div', { class: 'ek-board' }, [
        h('p', { class: 'ek-count' }, [[today.hits, t('count.hits', { n: today.hits })], [today.sources, t('count.sources', { n: today.sources })]].map(([n, text]) => h('span', { key: text }, [h('b', n), ` ${text}`]))), h('p', { class: 'ek-told' }, t('today', { gap: change(b.days, t) })),
        chart(k, b.days)]),
      h('p', { class: 'ek-none ek-mode' }, t('mode', { hand: yes(b.enforce), auto: !b.auto ? 'off' : b.auto_enforce ? 'enforce' : 'watch', ban: b.auto && b.auto_today.ban || 0, watch: b.auto && b.auto_today.watch || 0 })),
      b.lost > 0 && k.none(t('lost', { n: b.lost })),
      part('levels', t('part.levels'), h('div', { class: 'ek-levels' }, Object.keys(levels()).map(key => h('button', { type: 'button', key, onClick: () => { s.level = key; go(k, 'sources') } }, [h('span', { class: ['ek-level', `ek-${key}`] }, t('risk', { level: key })), h('b', b.levels[key])])))),
      b.top.length > 0 && part('top', t('part.top'), h('ul', b.top.map(row(k)))),
      b.kinds.length > 0 && part('kinds', t('part.kinds'), bars(b.kinds.map(x => ({ name: kind(x.kind), number: x.number })))),
      b.engines > 0 && k.none(t('engines', { n: b.engines })),
      h('details', { key: 'table' }, [h('summary', t('table')), h('table', [h('thead', h('tr', [t('th.day'), t('th.hits'), t('th.sources')].map(text => h('th', { scope: 'col' }, text)))), h('tbody', [...b.days].reverse().filter(d => d.day >= b.since).map(d => h('tr', { key: d.day }, [d.day, d.hits, d.sources].map(text => h('td', text)))))])])]
  }

  const sources = k => [
    full() && h('form', { class: 'ek-find', onSubmit: e => { e.preventDefault(); if (k.s.find.trim()) k.run(() => it.find(k.s.find.trim())) } }, [
      h('input', { value: k.s.find, 'aria-label': t('ip'), placeholder: t('ip.fill'), autocomplete: 'off', spellcheck: false, onInput: e => { k.s.find = e.target.value } }), h('button', { disabled: k.s.busy }, t('search'))]),
    k.tabs(s.level, [['', t('all')], ...Object.entries(levels(t))], level => k.soon(() => it.pick(level))),
    s.list.length ? h('ul', s.list.map(row(k))) : k.none(t('none.sources')),
    s.more && h('p', k.act(t('more'), it.next))]

  const one = k => {
    const x = s.one, m = k.s.make, free = !x.trusted && (!x.ban || !x.ban.enforced && s.box?.enforce)
    return [
      h('p', k.button(t('back'), () => { it.close(); return k.soon(loads[k.s.tab]) })),
      h('h3', { class: 'ek-who' }, [name(x), badge(x)]),
      h('p', t('one.hits', { n: x.hits, first: stamp(x.first), last: stamp(x.last) })),
      x.waiting && k.none(t('one.engine')), x.trusted && h('p', x.recorded ? t('one.kept') : t('one.trusted')), x.ban && h('p', t('one.ban', { what: banned(x.ban), reason: x.ban.reason })),
      may() && h('div', { class: 'ek-acts' }, [
        x.ban && k.sure('lift', t('lift'), x.ban.range ? t('lift.range', { range: x.ban.range }) : t('lift.one'), t('lift'), async () => { await it.lift(x.tag, x.ban.id); k.say(t('lifted')) }),
        !x.trusted && x.address && k.sure('trust', t('trust'), t('trust.why'), t('trust'), async () => { await it.trust(x.tag); k.say(t('trusted')) }),
        !x.trusted && !x.handled && k.act(t('handle'), async () => { await it.handled(x.tag); k.say(t('handled')) })]),
      may() && free && h('details', { key: 'ban' }, [h('summary', t('ban.this')), h('form', { onSubmit: e => { e.preventDefault(); k.s.ask = 'ban' } }, [
        h('div', { class: 'ek-grid' }, [...picker(k, m), k.field(t('field.reason'), { value: m.reason, maxlength: 100, placeholder: t('reason.hand'), onInput: e => { m.reason = e.target.value } })]),
        ask(k, 'ban', t('ban'), t('ask.ban', { others: x.others || 0, real: yes(s.box?.enforce !== false), long: spell(m) }), async () => { const got = await it.ban(x.tag, { ...length(m), reason: m.reason, sure: x.others > 0 }); m.reason = ''; k.say(told(got)) })])]),
      x.parts.length > 0 && (!x.trusted || x.recorded) && [h('h3', t('score.title')), bars(x.parts.map(p => ({ name: t('score.of', { kind: kind(p.kind), n: p.number }), number: p.score, told: t('points', { n: p.score }) })))],
      h('h3', t('log.title')),
      h('ul', { class: 'ek-log' }, x.items.map(v => h('li', { key: v.id }, [
        h('div', { class: 'ek-what' }, [h('b', t('list', { of: v.kinds.map(kind) })), v.kinds[0] === 'fast' ? h('small', t('log.fast', { n: v.number })) : h('code', `${v.method} ${v.path}`), v.kinds[0] === 'missing' && h('small', t('log.missing', { n: v.number })), v.agent && h('small', v.agent), v.log && s.box?.logs > 1 && h('small', t('log.from', { log: v.log }))]),
        h('small', { class: 'ek-when' }, [stamp(v.at), v.status > 0 && h('br'), v.status > 0 && t('log.status', { n: v.status })])]))),
      x.more && h('p', k.act(t('more'), it.older))]
  }

  const bans = k => {
    const m = k.s.make, n = count(m.address), all = s.bans.map(b => b.id), edit = k.s.edit
    const who = b => b.address ? name({ address: b.address, tag: b.who }) : t('who.unknown', { who: b.who }), picked = k.s.picked.filter(id => all.includes(id))
    return [
      k.none(t('bans.note', { real: yes(s.enforce) })),
      may() && full() && h('details', { key: 'new' }, [h('summary', t('bans.add')), h('form', { onSubmit: e => { e.preventDefault(); k.run(async () => { k.s.seen = await it.check(m.address.trim()); k.s.ask = 'new' }) } }, [
        h('div', { class: 'ek-grid' }, [
          k.field(t('field.ip'), { value: m.address, required: true, maxlength: 60, placeholder: '203.0.113.0/24', autocomplete: 'off', spellcheck: false, onInput: e => { m.address = e.target.value; if (k.s.ask === 'new') k.s.ask = '' } }),
          ...picker(k, m), k.field(t('field.reason'), { value: m.reason, maxlength: 100, placeholder: t('reason.hand'), onInput: e => { m.reason = e.target.value } })]),
        ask(k, 'new', t('ban'), t('ask.new', { others: k.s.seen?.others || 0, address: m.address.trim(), n, long: spell(m) }), async () => {
          const got = await it.banAt({ address: m.address.trim(), ...length(m), reason: m.reason, sure: true }); Object.assign(m, { address: '', reason: '' }); k.say(told(got)) })])]),
      full() && h('form', { class: 'ek-find', onSubmit: e => { e.preventDefault(); s.asked = k.s.look.trim(); k.run(() => it.loadBans()) } }, [
        h('input', { value: k.s.look, 'aria-label': t('bans.find'), placeholder: t('ip.fill'), autocomplete: 'off', spellcheck: false, onInput: e => { k.s.look = e.target.value } }), h('button', { disabled: k.s.busy }, t('search')),
        s.asked && k.button(t('clear'), () => { k.s.look = s.asked = ''; return k.soon(() => it.loadBans()) })]),
      !s.asked && k.tabs(s.forever, [[false, t('all')], [true, t('forever')]], forever => { s.forever = forever; return k.soon(() => it.loadBans()) }),
      may() && all.length > 1 && h('div', { class: 'ek-acts ek-pick' }, [
        h('label', [h('input', { type: 'checkbox', checked: picked.length === all.length, onChange: e => { k.s.picked = e.target.checked ? all : [] } }), ` ${t('pick.all')}`]),
        picked.length > 0 && k.sure('many', t('lift.many', { n: picked.length }), t('lift.many.why', { n: picked.length }), t('lift'), async () => {
          let done = 0; for (let i = 0; i < picked.length; i += 200) done += await it.liftMany(picked.slice(i, i + 200)); k.s.picked = []; k.say(t('lifted.many', { n: done })) })]),
      s.bans.length ? h('ul', s.bans.map(b => h('li', { key: b.id }, [
        may() && h('input', { type: 'checkbox', 'aria-label': t('pick.one', { who: who(b) }), checked: picked.includes(b.id), onChange: e => { k.s.picked = e.target.checked ? [...picked, b.id] : picked.filter(id => id !== b.id) } }),
        h('div', { class: 'ek-what' }, [b.source ? h('button', { type: 'button', class: 'ek-name', disabled: k.s.busy, onClick: () => open(k, b.source) }, who(b)) : h('b', who(b)), b.size > 1 && h('small', t('size', { n: b.size })),
          h('small', t('reason', { reason: b.reason })), h('small', t('bans.made', { named: yes(b.by), by: b.by, at: stamp(b.created), forever: yes(b.forever), until: stamp(b.until), real: yes(b.enforced) }))]),
        b.forever && h('span', { class: 'ek-level ek-severe' }, t('forever')),
        may() && edit?.id !== b.id && h('div', { class: 'ek-acts' }, [
          !b.enforced && s.enforce && k.act(t('enforce'), async () => { await it.change(b, { enforce: true }); k.say(t('enforced')) }),
          k.button(t('edit'), () => { k.s.edit = { id: b.id, mark: b.mark, reason: b.reason, old: b.reason, how: 'keep', own: LONG.own, unit: LONG.unit } }),
          k.sure(b.id, t('undo'), b.size > 1 ? t('undo.range', { n: b.size }) : t('undo.one'), t('lift'), async () => { await it.liftMany([b.id]); k.say(t('lifted')) })]),
        may() && edit?.id === b.id && h('form', { class: 'ek-edit', onSubmit: e => { e.preventDefault(); k.run(async () => { await it.change(edit, { ...edit.reason === edit.old ? {} : { reason: edit.reason }, ...edit.how === 'keep' ? {} : length(edit) }); k.s.edit = null; k.say(t('saved')) }) } }, [
          h('div', { class: 'ek-grid' }, [
            k.field(t('field.long.now'), { value: edit.how, onChange: e => { edit.how = Number(e.target.value) || e.target.value } }, 'select', [['keep', t('keep')], ...quick()].map(([value, text]) => h('option', { value }, text))),
            edit.how === 'own' && picker(k, edit)[1], k.field(t('field.why'), { value: edit.reason, maxlength: 100, required: true, onInput: e => { edit.reason = e.target.value } })]),
          h('div', { class: 'ek-acts' }, [h('button', { class: 'ek-main', disabled: k.s.busy }, t('save')), k.button(t('cancel'), () => { k.s.edit = null })])])]))) : k.none(s.asked ? t('none.asked') : t('none.bans')),
      s.moreBans && h('p', k.act(t('more'), () => it.loadBans(s.bans.length)))]
  }

  /** 自动封禁现在是哪一档，和换成别的 */
  const way = k => {
    const now = !s.on ? 'off' : s.real ? 'enforce' : 'watch', put = (mode, said) => async () => { await it.setAuto(mode); k.say(said) }, held = s.on && !s.follow
    return h('div', { class: 'ek-way' }, [
      h('p', [h('b', t('way', { now })), h('small', t('way.told', { now })),
        s.on && s.follow && h('small', t('way.old'))]),
      host.saveSetting && ruler() && h('div', { class: 'ek-acts' }, [
        !(held && now === 'watch') && k.act(t('watch'), put('watch', t('watch.on'))),
        !(held && now === 'enforce') && k.sure('way', t('enforce'), t('way.why'), t('enforce'), put('enforce', t('enforce.on'))),
        s.on && k.act(t('stop'), put('', t('stop.on')))])])
  }
  const does = a => a.forever ? t('does.forever', { when: when(a) }) : t('does.long', { when: when(a), long: lasts(a.seconds), grow: yes(a.grow), most: lasts(a.most) })

  const auto = k => {
    const x = k.s.edit, set = (key, value) => { x[key] = value; s.tried = null }, some = s.autos
    const body = () => ({ ...Object.fromEntries([...Object.keys(RULE), 'version'].map(key => [key, x[key]])), kinds: x.times > 0 ? [...x.kinds] : [], times: Number(x.times), hours: Number(x.hours), ...length(x) })
    const save = rule => it.saveAuto({ ...Object.fromEntries([...Object.keys(RULE), 'version'].map(key => [key, rule[key]])), ...rule.forever ? { forever: true } : { seconds: rule.seconds } })
    return [
      k.none(t('auto.note')),
      way(k),
      !x && (some.length ? h('ul', some.map(a => k.row(a.id, a.name, [does(a), !a.enabled && t('disabled'), a.by && t('changed.by', { by: a.by })], ruler() ? [
        k.act(a.enabled ? t('stop') : t('start'), async () => { await save({ ...a, enabled: !a.enabled }); k.say(a.enabled ? t('rule.stopped') : t('rule.started')) }),
        k.button(t('edit'), () => { s.tried = null; k.s.edit = { ...a, kinds: [...a.kinds], ...split(a.seconds) } }),
        k.sure(a.id, t('delete'), t('rule.delete.why'), t('delete'), async () => { await it.dropAuto(a.id); k.say(t('rule.deleted')) })] : []))) : k.none(t('none.rules'))),
      !x && ruler() && h('p', k.main(t('rule.add'), async () => { k.s.edit = { ...RULE, version: 0, kinds: [], ...LONG } })),
      !x && ruler() && s.suggested.length > 0 && h('details', { key: 'more' }, [h('summary', t('good', { n: s.suggested.length })), h('ul', s.suggested.map(a => k.row(a.name, a.name, [does(a)]))),
        h('p', k.act(t('good.add'), async () => { const n = await it.addSuggested(); k.say(t('good.added', { n })) }))]),
      x && h('form', { onSubmit: e => { e.preventDefault(); k.run(async () => { await it.saveAuto(body()); k.s.edit = null; k.say(t('rule.saved')) }) } }, [
        h('h3', x.id ? t('rule.edit') : t('rule.add')),
        h('div', { class: 'ek-grid' }, [
          k.field(t('rule.name'), { value: x.name, required: true, maxlength: 40, onInput: e => { x.name = e.target.value } }),
          k.field(t('field.level'), { value: x.level, onChange: e => set('level', e.target.value) }, 'select', [['', t('any')], ['middle', t('level.up', { level: 'middle' })], ['high', t('level.up', { level: 'high' })], ['severe', t('risk', { level: 'severe' })]].map(([value, text]) => h('option', { value }, text))),
          k.field(t('rule.times'), { type: 'number', inputmode: 'numeric', required: true, min: x.level ? 0 : 1, max: 50, step: 1, value: x.times, onInput: e => set('times', Number(e.target.value)) }),
          x.times > 0 && k.field(t('rule.hours'), { type: 'number', inputmode: 'numeric', required: true, min: 1, max: 720, step: 1, value: x.hours, onInput: e => set('hours', Number(e.target.value)) })]),
        x.times > 0 && h('fieldset', [h('legend', t('rule.kinds')), h('div', { class: 'ek-acts' }, Object.entries(kinds(t)).filter(([key]) => key !== 'fast').map(([key, text]) => h('label', { key }, [
          h('input', { type: 'checkbox', checked: x.kinds.includes(key), onChange: e => set('kinds', e.target.checked ? [...x.kinds, key] : x.kinds.filter(n => n !== key)) }), ` ${text}`])))]),
        h('div', { class: 'ek-grid' }, [...picker(k, x), range(k)]),
        x.how !== 'forever' && h('label', { class: 'ek-check' }, [h('input', { type: 'checkbox', checked: x.grow, onChange: e => { x.grow = e.target.checked } }), ` ${t('rule.grow')}`]),
        x.how !== 'forever' && x.grow && h('div', { class: 'ek-grid' }, k.field(t('rule.most'), { type: 'number', inputmode: 'numeric', required: true, min: Math.max(1, Math.ceil((length(x).seconds || 0) / 86400)), max: 3650, step: 1, value: Math.ceil(x.most / 86400), onInput: e => { x.most = Number(e.target.value) * 86400 } })),
        h('div', { class: 'ek-acts' }, [h('button', { class: 'ek-main', disabled: k.s.busy }, t('save')), k.act(t('try'), () => it.tryAuto(body()), { disabled: !x.level && !(x.times > 0) }), k.button(t('cancel'), () => { k.s.edit = null; s.tried = null })])]),
      x && result(k)]
  }

  const allow = k => {
    const m = k.s.trust, n = count(m.address)
    const add = async () => { await it.permit(m.address.trim(), m.note, { record: m.record, sure: n > 256 }); Object.assign(m, { address: '', note: '', record: false }); k.say(t('trusted')) }
    return [
      k.none(t('allow.note')),
      may() && full() && h('form', { onSubmit: e => { e.preventDefault(); if (n > 256) k.s.ask = 'allow'; else k.run(add) } }, [
        h('div', { class: 'ek-grid' }, [
          k.field(t('field.ip'), { value: m.address, required: true, maxlength: 60, placeholder: '203.0.113.0/24', autocomplete: 'off', spellcheck: false, onInput: e => { m.address = e.target.value; if (k.s.ask === 'allow') k.s.ask = '' } }),
          k.field(t('field.note'), { value: m.note, maxlength: 100, onInput: e => { m.note = e.target.value } })]),
        h('label', { class: 'ek-check' }, [h('input', { type: 'checkbox', checked: m.record, onChange: e => { m.record = e.target.checked } }), ` ${t('allow.record')}`]),
        ask(k, 'allow', t('save'), t('ask.allow', { address: m.address.trim(), n }), add)]),
      s.allow.length ? h('ul', s.allow.map(x => k.row(x.tag, name(x), [x.size > 1 && t('size', { n: x.size }), x.record ? t('allow.record') : t('allow.quiet'), x.note && t('note', { note: x.note }), t('added', { named: yes(x.by), by: x.by, at: stamp(x.created) })], may() ? [
        k.act(x.record ? t('record.off') : t('record.on'), async () => { await it.record(x.tag, !x.record); k.say(x.record ? t('record.stopped') : t('record.kept')) }),
        k.sure(x.tag, t('remove'), t('remove.why'), t('remove'), async () => { await it.forbid(x.tag); k.say(t('removed')) })] : []))) : k.none(t('none.allow'))]
  }

  const rules = k => {
    const diff = Object.keys(it.changed()).length
    const put = (key, value) => { s.draft[key] = value; s.tried = null }
    return [
      k.none(t('rules.note')),
      h('form', { onSubmit: e => { e.preventDefault(); k.run(it.trial) } }, [
        h('div', { class: 'ek-grid' }, s.rules.map(x => k.field(t('unit.of', { name: x.name, unit: x.unit }), { type: 'number', inputmode: 'numeric', required: true, step: 1, min: x.least, max: x.most, value: s.draft[x.key], onInput: e => put(x.key, e.target.value === '' ? '' : Number(e.target.value)) }))),
        h('div', { class: 'ek-grid' }, [range(k)]),
        h('div', { class: 'ek-acts' }, [h('button', { class: 'ek-main', disabled: k.s.busy }, t('try')),
          host.saveSetting && diff > 0 && k.sure('save', t('save'), t('save.why', { n: diff }), t('save'), async () => { await it.save(); k.say(t('saved')) }), diff > 0 && k.button(t('reset'), () => k.soon(it.loadRules))])]),
      !host.saveSetting && diff > 0 && k.none(t('rules.manual')),
      result(k)]
  }

  const result = k => {
    const got = s.tried, ban = x => x ? t('ban.brief', { name: x.name, long: lasts(x.seconds) }) : t('ban.none')
    if (!got) return null
    const some = (title, total, items) => h('div', [h('h3', title), total ? h('ul', items.map(x => h('li', { key: x.tag }, [h('div', { class: 'ek-what' }, [h('b', name(x)), h('small', x.was === x.now ? t('peak', { score: x.now }) : t('peaks', { was: x.was, now: x.now })), h('small', `${ban(x.was_ban)} → ${ban(x.now_ban)}`)]), h('span', { class: ['ek-level', `ek-${x.level}`] }, t('risk', { level: x.level }))]))) : k.none(t('none.change')), total > items.length && k.none(t('first', { n: items.length }))])
    return h('div', { class: 'ek-tried' }, [
      h('p', got.sources ? t('tried', { days: got.days, n: got.sources, was: got.bans_before, now: got.bans_after }) : t('tried.none')),
      got.sources > 0 && h('table', [h('thead', h('tr', [t('th.peak'), t('th.was'), t('th.now')].map(n => h('th', { scope: 'col' }, n)))), h('tbody', Object.entries(levels(t)).map(([key, text]) => h('tr', { key }, [text, got.before[key], got.after[key]].map(n => h('td', n)))))]),
      got.sources > 0 && h('div', { class: 'ek-two' }, [some(t('some.more', { n: got.more_total }), got.more_total, got.more), some(t('some.fewer', { n: got.fewer_total }), got.fewer_total, got.fewer), got.other_total > 0 && some(t('some.other', { n: got.other_total }), got.other_total, got.other)])])
  }

  return page('security', () => t('page.title'), {
    state: { tab: 'all', at: -1, find: '', look: '', trust: { address: '', note: '', record: false }, make: { ...LONG, address: '', reason: '' }, edit: null, picked: [] }, load: k => Promise.all([loads[k.s.tab](), s.one && it.open(s.one.tag), !s.box && k.s.tab !== 'all' && it.load()]), fresh: true,
    view: k => [
      s.box?.wrong && h('p', { class: 'ek-bad', role: 'alert' }, s.box.wrong),
      !s.one && k.tabs(k.s.tab, [['all', t('tab.all')], ['sources', t('tab.sources')], ['bans', t('tab.bans')], ['auto', t('tab.auto')], ['allow', t('tab.allow')], ['rules', t('tab.rules')]], tab => go(k, tab)),
      s.one ? one(k) : { all, sources, bans, auto, allow, rules }[k.s.tab](k)]
  })
}

/** 今天的可疑访问，放在首页、侧边栏这些地方 */
export const createToday = host => {
  inZone(host)
  const it = createSecurity(host, { reactive }), { s } = it
  return page('security', () => t('page.title'), {
    small: true, load: it.load, fresh: true,
    view: k => {
      if (!s.box.on) return k.none(t('off'))
      const today = s.box.days.at(-1), high = s.box.levels.high + s.box.levels.severe
      return [s.box.wrong && h('p', { class: 'ek-bad' }, s.box.wrong), h('p', { class: 'ek-count' }, h('span', [h('b', today.hits), ` ${t('count.hits', { n: today.hits })}`])), h('p', { class: 'ek-told' }, t('today', { gap: change(s.box.days, t) })),
        high > 0 && h('p', t('high', { n: high })), host.go && h('div', { class: 'ek-acts' }, k.button(t('view.all'), () => { k.shut(); host.go('/security') }))]
    }
  })
}

export default host => securityPlugin({
  blocks: [
    { id: 'all', path: '/security', title: '安全中心', label: () => words(host)('page.title'), component: createPage(host), fits: ['page'], perm: 'security:read' }, // i18n: 旧版框架只认 title
    { id: 'today', title: '安全中心', label: () => words(host)('page.title'), component: createToday(host), fits: ['home', 'side', 'dialog'], at: ['home'], perm: 'security:read', order: 65 } // i18n: 旧版框架只认 title
  ]
})

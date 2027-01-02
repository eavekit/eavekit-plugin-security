import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { execFileSync } from 'node:child_process'
import { readdirSync } from 'node:fs'
import { register } from 'node:module'
import { test } from 'node:test'

// 检查时不装 eavekit-web，给最小的替身。认不认得由框架那边拿真的再查一遍
const stub = 'data:text/javascript,' + encodeURIComponent('export const definePlugin = x => x')
// 取文字的那份用 vendor 里真的
const vendor = new URL('../vendor/', import.meta.url), file = readdirSync(vendor).filter(x => x.startsWith('eavekit-web-')).sort().at(-1)
const i18n = 'data:text/javascript,' + encodeURIComponent(execFileSync('tar', ['-xzOf', file, 'package/i18n.js'], { cwd: vendor, encoding: 'utf8' }))
const fake = JSON.stringify({ 'eavekit-web': stub, 'eavekit-web/i18n.js': i18n })
register('data:text/javascript,' + encodeURIComponent(`const fake = ${fake}; export const resolve = (name, at, next) => fake[name] ? { url: fake[name], shortCircuit: true } : next(name, at)`))
const { change, count, createSecurity, long, roof, securityPlugin } = await import('./index.js')
const later = () => { let done; const wait = new Promise(ok => { done = ok }); return { wait, done } }

test('报名字、版本和菜单', () => {
  assert.deepEqual(securityPlugin({ blocks: [{ path: '/security' }] }), { name: 'security', protocol: '0.1', blocks: [{ path: '/security' }] })
})
test('地址放在请求体里，不进网址', async () => {
  const sent = [], it = createSecurity({ api: { get: async p => (sent.push(p), { items: [] }), post: async (p, body) => (sent.push(p, body), { tag: 'x' }) } })
  await it.find('203.0.113.7'); await it.permit('203.0.113.7', '家')
  assert.ok(sent.every(x => typeof x !== 'string' || !x.includes('203')))
  assert.deepEqual(sent.filter(x => typeof x === 'object'), [{ address: '203.0.113.7' }, { address: '203.0.113.7', note: '家' }])
})
test('先点的后回来，不盖掉后点的；返回以后回来的也不再打开', async () => {
  const a = later(), b = later(), it = createSecurity({ api: { get: p => (p.endsWith('/a') ? a : b).wait } })
  const one = it.open('a'), two = it.open('b')
  b.done({ tag: 'b' }); await two; a.done({ tag: 'a' }); await one
  assert.equal(it.s.one.tag, 'b')
  const c = later(), other = createSecurity({ api: { get: () => c.wait } }), three = other.open('c')
  other.close(); c.done({ tag: 'c' }); await three
  assert.equal(other.s.one, null)
})
test('换了等级，先前的结果不要', async () => {
  const a = later(), it = createSecurity({ api: { get: async (_, q) => q.level === 'high' ? a.wait : { items: [{ tag: 'low' }], more: false } } })
  const one = it.pick('high'); await it.pick('low'); a.done({ items: [{ tag: 'high' }], more: true }); await one
  assert.deepEqual([it.s.list[0].tag, it.s.more], ['low', false])
})
const RULES = { items: [{ key: 'p', name: '分数', value: 5 }, { key: 'q', name: '线', value: 9 }] }
test('试算和保存只带改过的', async () => {
  const saved = [], sent = [], it = createSecurity({ api: { get: async () => structuredClone(RULES), post: async (_, body) => (sent.push(body), {}) }, saveSetting: async (...x) => { saved.push(x) } })
  await it.loadRules(); it.s.draft.p = 6; await it.trial(); await it.save()
  assert.deepEqual([sent, saved], [[{ values: { p: 6 }, days: 7 }], [['p', 6]]])
})
test('存到一半没成，说清哪几项没存，改过的还在', async () => {
  const it = createSecurity({ api: { get: async () => structuredClone(RULES) }, saveSetting: async key => { if (key === 'q') throw new Error('没有权限') } })
  await it.loadRules(); Object.assign(it.s.draft, { p: 6, q: 8 })
  await assert.rejects(it.save(), /没有权限。未保存：线$/)
  assert.equal(it.s.draft.q, 8)
})
test('和昨天比，坐标取整', () => {
  const d = (...n) => n.map(hits => ({ hits }))
  assert.deepEqual([change(d(5, 8)), change(d(8, 5)), change(d(5, 5))], ['较昨日全天增加 3 次', '较昨日全天减少 3 次', '与昨日全天持平'])
  assert.deepEqual([0, 5, 31, 301].map(n => roof(n)), [4, 6, 40, 400])
})
test('时长和一段里的地址数', () => {
  assert.deepEqual([0, 60, 5400, 86400, 172800].map(long), ['永久', '1 分钟', '90 分钟', '1 天', '2 天'])
  assert.deepEqual(['203.0.113.7', '203.0.113.0/24', '2001:db8::1', '2001:db8::/56', '1.2.3.4/99', '1.2.3.4/x'].map(count), [1, 256, 1, 256, 0, 0])
})
test('试算自动封禁：换上正在改的那条，按启用算', async () => {
  const sent = [], it = createSecurity({ api: { get: async () => ({ on: false, items: [{ id: 1, name: 'a' }, { id: 2, name: 'b' }].map(x => ({ ...x, by: '张三' })) }), post: async (_, body) => (sent.push(body), {}) } })
  await it.loadAuto(); await it.tryAuto({ id: 2, name: 'c', enabled: false })
  assert.deepEqual(sent, [{ values: {}, days: 7, rules: [{ id: 1, name: 'a' }, { id: 2, name: 'c', enabled: true }] }])
})
test('找封禁时换了条件，先前的结果不要', async () => {
  const a = later(), it = createSecurity({ api: { get: async (_, q) => q.forever ? a.wait : { items: [{ id: 'all' }], more: false } } })
  it.s.forever = true; const one = it.loadBans(); it.s.forever = false; await it.loadBans(); a.done({ items: [{ id: 'old' }], more: true }); await one
  assert.deepEqual([it.s.bans[0].id, it.s.moreBans], ['all', false])
})
test('别人写的内容只当文字显示：页面里没有会执行内容的写法', async () => {
  for (const file of ['page.js', 'parts.js', 'index.js']) assert.doesNotMatch((await readFile(new URL(file, import.meta.url), 'utf8')).replace(/^\s*\/\/.*$/gm, ''), /innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function|v-html|href: v|href: x/)
})
test('解除按封禁编号，别人先解除过就说出来', async () => {
  const sent = [], it = createSecurity({ api: { get: async () => ({ items: [], more: false }), post: async (...x) => (sent.push(x), { lifted: 0 }) } })
  await assert.rejects(it.lift('ab', 'n1'), /封禁已解除或已到期/)
  assert.deepEqual(sent, [['/security/bans/lift', { ids: ['n1'] }]])
})
test('按来源加白名单不用地址，看不到完整 IP 的人也能用', async () => {
  const sent = [], it = createSecurity({ api: { get: async () => ({ items: [], more: false }), post: async (...x) => (sent.push(x), {}) } })
  await it.trust('ab')
  assert.deepEqual(sent, [['/security/sources/ab/allow', {}]])
})
test('换自动封禁的方式：先定方式再启用，停用时不动方式', async () => {
  const saved = []; let on = false
  const it = createSecurity({ api: { get: async () => ({ items: [], on, follow: false, enforce: false, suggested: [] }) }, saveSetting: async (key, value) => { saved.push([key, value]); if (key === 'security_auto') on = value } })
  await it.loadAuto(); await it.setAuto('watch'); await it.setAuto('enforce'); await it.setAuto('')
  assert.deepEqual(saved, [['security_auto_mode', 'watch'], ['security_auto', true], ['security_auto_mode', 'enforce'], ['security_auto', false]])
})
test('白名单：一段地址和照常记录', async () => {
  const sent = [], it = createSecurity({ api: { get: async () => ({ items: [], more: false }), post: async (...x) => (sent.push(x), { tag: 'ab' }) } })
  await it.permit('203.0.112.0/23', '', { record: true, sure: true }); await it.record('ab', false)
  assert.deepEqual(sent, [['/security/allow', { address: '203.0.112.0/23', note: '', record: true, sure: true }], ['/security/allow/ab', { record: false }]])
})

/**
 * 端点选择器语义单测：costOf / noteSuccess / noteFailure / pickNext / hedgeWidthFor / poolFor
 *
 * 这里锁的是「为什么这样选」的行为契约，都是线上踩过坑才定下来的规则：
 *   · 名额必须覆盖整个候选池（旧版 ceil(pool/3) 会漏掉能用的 IP）
 *   · 首选不能无条件下钉住（会被钉在 489ms 的机器上，而池里有 200ms 的）
 *   · 连续失败 2 次才驱逐，驱逐时长 10s 起翻倍、封顶 60s
 *   · 成功必须解除驱逐（否则好 IP 被一次坏窗口永久拉黑）
 * 状态是模块级 Map，每个用例前清空。
 */
import test, { beforeEach } from 'node:test'
import assert from 'node:assert/strict'

import {
  pickNext, poolFor, hedgeWidthFor, costOf, noteSuccess, noteFailure,
  getStat, isEjected, stats, preferred, throughput, SEED_IPS, knownGoodIps,
} from '../pool.mjs'

beforeEach(() => {
  stats.clear()
  preferred.clear()
  throughput.clear()
})

/** 定序 PRNG：让 p2c 的两次随机抽样变成可断言的行为 */
function withRandom(values, fn) {
  const saved = Math.random
  const seq = [...values]
  Math.random = () => (seq.length ? seq.shift() : 0)
  try { return fn() } finally { Math.random = saved }
}

test('hedgeWidthFor：名额覆盖整个候选池，只保留 3 下限与 16 上限', () => {
  assert.equal(hedgeWidthFor(0), 3, '空池也至少给 3（调用方另有兜底）')
  assert.equal(hedgeWidthFor(1), 3)
  assert.equal(hedgeWidthFor(3), 3)
  assert.equal(hedgeWidthFor(2), 3)
  assert.equal(hedgeWidthFor(8), 8, '8 个候选就必须能试到第 8 个')
  assert.equal(hedgeWidthFor(12), 12)
  assert.equal(hedgeWidthFor(16), 16)
  assert.equal(hedgeWidthFor(17), 16, '超过上限只截断，防爆')
  assert.equal(hedgeWidthFor(200), 16)
})

test('costOf：没测过的端点给中间值 400，保留被抽中的探索机会', () => {
  assert.equal(costOf('h', '1.1.1.1'), 400)
})

test('costOf / noteSuccess：首个样本直接当 EWMA，之后按 0.7/0.3 混合', () => {
  noteSuccess('h', '1.1.1.1', 100)
  assert.equal(costOf('h', '1.1.1.1'), 100)
  noteSuccess('h', '1.1.1.1', 300)
  assert.equal(Math.round(costOf('h', '1.1.1.1')), 160, '0.7*100 + 0.3*300')
})

test('costOf：在途连接数线性抬价（p2c 的背压，避免全压一个 IP）', () => {
  noteSuccess('h', '1.1.1.1', 100)
  getStat('h', '1.1.1.1').pending = 3
  assert.equal(costOf('h', '1.1.1.1'), 400, '100 × (1+3)')
})

test('noteFailure：第 1 次不驱逐，第 2 次起驱逐 10s、20s、40s、封顶 60s', () => {
  noteFailure('h', '1.1.1.1')
  assert.equal(isEjected('h', '1.1.1.1'), false, '单次失败可能是抖动，不驱逐')
  noteFailure('h', '1.1.1.1')
  let left = getStat('h', '1.1.1.1').ejectedUntil - Date.now()
  assert.ok(left > 9000 && left <= 10_000, `第 2 次应驱逐约 10s，实际 ${left}ms`)
  assert.equal(isEjected('h', '1.1.1.1'), true)

  noteFailure('h', '1.1.1.1')
  left = getStat('h', '1.1.1.1').ejectedUntil - Date.now()
  assert.ok(left > 19_000 && left <= 20_000, `第 3 次应翻倍到 20s，实际 ${left}ms`)

  noteFailure('h', '1.1.1.1') // 40s
  noteFailure('h', '1.1.1.1') // 80s → 封顶 60s
  left = getStat('h', '1.1.1.1').ejectedUntil - Date.now()
  assert.ok(left <= 60_000 && left > 59_000, `驱逐上限 60s，实际 ${left}ms`)
})

test('noteSuccess：清零失败计数并解除驱逐（好 IP 不能被一次坏窗口永久拉黑）', () => {
  noteFailure('h', '1.1.1.1')
  noteFailure('h', '1.1.1.1')
  assert.equal(isEjected('h', '1.1.1.1'), true)
  noteSuccess('h', '1.1.1.1', 80)
  assert.equal(getStat('h', '1.1.1.1').fails, 0)
  assert.equal(getStat('h', '1.1.1.1').ejectedUntil, 0)
  assert.equal(isEjected('h', '1.1.1.1'), false)
})

test('noteFailure：被清掉的端点不能继续当首选', () => {
  noteSuccess('h', '1.1.1.1', 100)
  assert.equal(preferred.get('h').ip, '1.1.1.1')
  noteFailure('h', '1.1.1.1')
  assert.equal(preferred.get('h'), undefined, '首选应被删除，换别的 IP 试')
})

test('pickNext：跳过已试过的候选', () => {
  assert.equal(pickNext('h', ['1.1.1.1', '2.2.2.2'], new Set(['1.1.1.1'])), '2.2.2.2')
})

test('pickNext：全都试过时返回 null（调用方据此判死，不要死循环）', () => {
  assert.equal(pickNext('h', ['1.1.1.1'], new Set(['1.1.1.1'])), null)
  assert.equal(pickNext('h', [], new Set()), null)
})

test('pickNext：优先跳过被驱逐的端点', () => {
  noteFailure('h', '1.1.1.1')
  noteFailure('h', '1.1.1.1')
  // 只剩一个好端点时也必须能选中它（不能因为驱逐逻辑把池子挑空）
  assert.equal(pickNext('h', ['1.1.1.1', '2.2.2.2'], new Set()), '2.2.2.2')
})

test('pickNext：上次成功的端点不比最快候选慢 30% 以上时走快路径（省掉抽签抖动）', () => {
  noteSuccess('h', '1.1.1.1', 100)
  assert.equal(pickNext('h', ['1.1.1.1', '2.2.2.2'], new Set()), '1.1.1.1')
})

test('pickNext：首选慢 30% 以上时**不再钉住**，改用 p2c 挑更快的', () => {
  noteSuccess('h', '1.1.1.1', 500)          // 会被记成首选
  const fast = getStat('h', '2.2.2.2')
  fast.ewma = 100; fast.samples = 1          // 池里有明显更快的
  const picked = withRandom([0, 0.99], () => pickNext('h', ['1.1.1.1', '2.2.2.2'], new Set()))
  assert.equal(picked, '2.2.2.2', '应选 100ms 那个，而不是钉在 500ms 的首选上')
})

test('pickNext：p2c 在两个样子里挑成本低的', () => {
  noteSuccess('h', '1.1.1.1', 50)
  noteSuccess('h', '2.2.2.2', 400)
  preferred.clear()                          // 关掉快路径，只看 p2c
  const picked = withRandom([0, 0.99], () => pickNext('h', ['1.1.1.1', '2.2.2.2'], new Set()))
  assert.equal(picked, '1.1.1.1')
})

test('costOf：吞吐惩罚——首字节快但传不动的端点被抬价', () => {
  noteSuccess('h', '1.1.1.1', 100)
  const base = costOf('h', '1.1.1.1')
  throughput.set('h|1.1.1.1', { bps: 30_000, at: Date.now() })   // 30KB/s
  const penalized = costOf('h', '1.1.1.1')
  assert.ok(penalized > base * 10, `3MB/s 基准下 30KB/s 应被大幅抬价：${base} → ${penalized}`)

  // 超过 30 分钟的旧样本不再参与（链路情况会变）
  throughput.set('h|1.1.1.1', { bps: 30_000, at: Date.now() - 31 * 60_000 })
  assert.equal(costOf('h', '1.1.1.1'), base)
})

test('poolFor：种子永远在池里，与校验结果/扫描结果去重合并', () => {
  const seeds = SEED_IPS['github.com']
  const pool = poolFor('github.com', ['9.9.9.9'])
  for (const ip of seeds) assert.ok(pool.includes(ip), `种子 ${ip} 必须在池里`)
  assert.ok(pool.includes('9.9.9.9'), '校验通过的候选也要在')
  assert.equal(new Set(pool).size, pool.length, '不得有重复')
  // 池子 = 种子 ∪ 校验结果 ∪ 曾经成功过的端点（relay-known.json 里的，跨重启保留）
  // 断言的是「不放大、不重复」这个不变量，而不是写死长度 —— 后者会被本机缓存文件带偏
  const expected = new Set([...seeds, ...knownGoodIps('github.com')])
  assert.equal(poolFor('github.com', seeds).length, expected.size, '重复灌种子不应放大池子')
})

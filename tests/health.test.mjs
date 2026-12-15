/**
 * health.mjs 打分逻辑单测（纯函数，不碰网络）
 *
 * 要钉住的行为：
 *   1. 好坏要能分开，而且「最近测过的」比「很久没测的」分高（新鲜度衰减）
 *   2. 段分要能外溢：同 /24 内两个端点都很健康时，第三个没测过的也应该被抬起来
 *      （这正是「按段维护分数」的立论——单 IP 样本太稀，段样本才堆得起来）
 *   3. 时段因子在样本不足时必须退化成 1，不能拿 3 个样本去拍一个小时的权重
 *   4. 探索要真的把「低分且很久没测」的端点顶到前面，否则分数会自我固化
 */
import test from 'node:test'
import assert from 'node:assert/strict'

import {
  recordOutcome, scoreOf, rankCandidates, hourFactor, freshness, resetHealth,
  segOf, TOD_MIN_SAMPLES, classify,
} from '../health.mjs'

const T0 = Date.parse('2026-12-14T10:00:00+08:00')

function fresh() { resetHealth() }

test('segOf：取 /24 前三段，非法输入原样返回', () => {
  assert.equal(segOf('20.27.177.113'), '20.27.177')
  assert.equal(segOf('1.2.3.4'), '1.2.3')
  assert.equal(segOf('nonsense'), 'nonsense')
})

test('打分：连续成功的端点明显高于连续失败的端点', () => {
  fresh()
  const host = 'health-a.test'
  for (let i = 0; i < 5; i += 1) recordOutcome(host, '10.0.0.1', true, T0 + i * 1000, 200)
  for (let i = 0; i < 5; i += 1) recordOutcome(host, '10.9.0.1', false, T0 + i * 1000)

  const good = scoreOf(host, '10.0.0.1', T0 + 6000)
  const bad = scoreOf(host, '10.9.0.1', T0 + 6000)
  assert.ok(good.score > bad.score * 2, `好端点应显著更高：${good.score} vs ${bad.score}`)
})

test('新鲜度：同一端点，刚测过的分高于很久没测的分', () => {
  fresh()
  const host = 'health-b.test'
  recordOutcome(host, '10.1.0.1', true, T0, 200)

  const justNow = scoreOf(host, '10.1.0.1', T0 + 1000).score
  const tenMin = scoreOf(host, '10.1.0.1', T0 + 10 * 60_000).score
  const oneHour = scoreOf(host, '10.1.0.1', T0 + 60 * 60_000).score

  assert.ok(justNow > tenMin, `1s 应高于 10min：${justNow} vs ${tenMin}`)
  assert.ok(tenMin > oneHour, `10min 应高于 1h：${tenMin} vs ${oneHour}`)
  assert.ok(freshness(host, '10.1.0.1', T0 + 60 * 60_000) < 0.4, '一小时没测应掉到 0.4 以下')
})

test('段分外溢：同 /24 两个端点健康，会把第三个没测过的抬起来', () => {
  fresh()
  const host = 'health-c.test'
  for (let i = 0; i < 6; i += 1) recordOutcome(host, '20.27.177.3', true, T0 + i, 200)
  for (let i = 0; i < 6; i += 1) recordOutcome(host, '20.27.177.4', true, T0 + i, 200)
  // 对照组：另一个段全是失败
  for (let i = 0; i < 6; i += 1) recordOutcome(host, '140.82.112.3', false, T0 + i)

  const sibling = scoreOf(host, '20.27.177.99', T0 + 10)     // 同段、从没测过
  const stranger = scoreOf(host, '140.82.112.99', T0 + 10)   // 坏段、从没测过

  assert.ok(sibling.seg > 0.85, `好段的段分应接近 1，实得 ${sibling.seg}`)
  assert.ok(stranger.seg < 0.2, `坏段的段分应接近 0，实得 ${stranger.seg}`)
  assert.ok(sibling.score > stranger.score, '同段未测端点应排在坏段未测端点前面')
})

test('时段因子：样本不足时必须退化成 1', () => {
  fresh()
  const host = 'health-d.test'
  for (let i = 0; i < TOD_MIN_SAMPLES - 1; i += 1) recordOutcome(host, '10.2.0.1', true, T0)
  assert.equal(hourFactor(T0), 1, `${TOD_MIN_SAMPLES - 1} 个样本不足以启用时段因子`)

  for (let i = 0; i < 200; i += 1) recordOutcome(host, '10.2.0.1', false, T0)
  assert.ok(Math.abs(hourFactor(T0) - 1) > 0.01, '样本够了就应该算出不等于 1 的因子')
})

test('时段因子：整点好坏差异会被放大，但钳在 [0.5, 1.5] 内', () => {
  fresh()
  const host = 'health-e.test'
  const at10 = Date.parse('2026-12-14T10:00:00+08:00')
  const at20 = Date.parse('2026-12-14T20:00:00+08:00')
  for (let i = 0; i < 40; i += 1) recordOutcome(host, '10.3.0.1', true, at10)
  for (let i = 0; i < 40; i += 1) recordOutcome(host, '10.3.0.1', false, at20)

  assert.ok(hourFactor(at10) > 1, '10 点这一档应被抬高')
  assert.ok(hourFactor(at20) < 1, '20 点这一档应被压低')
  for (const h of [at10, at20]) {
    const f = hourFactor(h)
    assert.ok(f >= 0.5 && f <= 1.5, `因子必须钳在 [0.5,1.5]，实得 ${f}`)
  }
})

test('排序：按分从高到低，坏段的端点掉到最后', () => {
  fresh()
  const host = 'health-f.test'
  for (let i = 0; i < 6; i += 1) recordOutcome(host, '20.27.177.3', true, T0 + i, 100)
  for (let i = 0; i < 6; i += 1) recordOutcome(host, '140.82.112.3', false, T0 + i)

  const pool = ['140.82.112.3', '20.27.177.3', '140.82.112.9', '20.27.177.9']
  const { ordered } = rankCandidates(host, pool, { now: T0 + 20, exploreRate: 0, random: () => 0.99 })
  assert.equal(ordered[0], '20.27.177.3', '实测健康的应该排第一')
  assert.ok(ordered.indexOf('20.27.177.9') < ordered.indexOf('140.82.112.9'), '好段的未测端点应排在坏段未测端点前')
})

test('探索：会把「低分且很久没测」的端点顶到第一位', () => {
  fresh()
  const host = 'health-g.test'
  // .1 一直好，.9 从没测过（正是需要探索的那一类）
  for (let i = 0; i < 8; i += 1) recordOutcome(host, '20.27.177.1', true, T0 + i, 100)

  const pool = ['20.27.177.1', '20.27.177.9']
  const noExplore = rankCandidates(host, pool, { now: T0 + 10, exploreRate: 0, random: () => 0.99 })
  assert.equal(noExplore.ordered[0], '20.27.177.1', '不开探索时应选实测过的那台')

  const explored = rankCandidates(host, pool, { now: T0 + 10, exploreRate: 1, random: () => 0.99 })
  assert.equal(explored.ordered[0], '20.27.177.9', '开探索时必须把这个没测过的顶上来')
  assert.equal(explored.explored, '20.27.177.9')
})

test('排序：同分时按实测延迟排，没测过的排在同分组的最后', () => {
  fresh()
  const host = 'health-f2.test'
  // 两台都健康、同段同 IP 占比，只有延迟不同
  for (let i = 0; i < 4; i += 1) recordOutcome(host, '20.27.177.3', true, T0 + i, 600)
  for (let i = 0; i < 4; i += 1) recordOutcome(host, '20.27.177.4', true, T0 + i, 120)
  // 第三台没测过，分数和它们接近（同段已健康 → fresh=0.6）
  const pool = ['20.27.177.9', '20.27.177.3', '20.27.177.4']
  const { ordered } = rankCandidates(host, pool, { now: T0 + 5, exploreRate: 0, random: () => 0.99 })
  assert.equal(ordered[0], '20.27.177.4', `同分时应该选延迟低的，实得 ${ordered.join(',')}`)
  assert.ok(ordered.indexOf('20.27.177.3') < ordered.indexOf('20.27.177.9'), '测过的 600ms 也该排在没测过的前面')
})

test('区分度：两台都 100% 健康时，靠速度把分差拉开（这才是排序不退化到池顺序的原因）', () => {
  fresh()
  const host = 'health-i.test'
  for (let i = 0; i < 6; i += 1) recordOutcome(host, '20.27.177.3', true, T0 + i, 120)
  for (let i = 0; i < 6; i += 1) recordOutcome(host, '20.27.177.4', true, T0 + i, 600)

  const fast = scoreOf(host, '20.27.177.3', T0 + 10)
  const slow = scoreOf(host, '20.27.177.4', T0 + 10)

  assert.ok(fast.seg > 0.95 && slow.seg > 0.95, `两台健康度应几乎相同：${fast.seg} / ${slow.seg}`)
  assert.ok(fast.score >= slow.score * 1.9, `仅健康度会差不到 5%，必须靠速度拉开：${fast.score.toFixed(3)} vs ${slow.score.toFixed(3)}`)

  const { ordered } = rankCandidates(host, ['20.27.177.4', '20.27.177.3'], { now: T0 + 10, exploreRate: 0, random: () => 0.99 })
  assert.equal(ordered[0], '20.27.177.3', '同为健康时应该选快的那台')
})

test('classify：按成功率和数据新鲜度分档，给探针调度用', () => {
  fresh()
  const host = 'health-h.test'
  for (let i = 0; i < 6; i += 1) recordOutcome(host, '20.27.177.1', true, T0 + i, 100)
  for (let i = 0; i < 6; i += 1) recordOutcome(host, '20.27.177.2', false, T0 + i)

  assert.equal(classify(host, '20.27.177.1', T0 + 1000), 'good')
  assert.equal(classify(host, '20.27.177.2', T0 + 1000), 'bad')
  assert.equal(classify(host, '20.27.177.99', T0), 'unknown')
  assert.equal(classify(host, '20.27.177.1', T0 + 5 * 60_000), 'stale')
})

/**
 * MITM 决策与抢连规划的单元测试。
 *
 * 这里的纯函数决定了两件在生产上很贵的事：
 *   1) 什么时候把 github.com 切成 MITM（切早了白白放弃 h2 和端到端 TLS，切晚了页面打不开）；
 *   2) IP × SNI 的尝试顺序（顺序错了就先拿 3 秒去撞必然失败的组合）。
 */

import test from 'node:test'
import assert from 'node:assert/strict'

import { shouldMitm, planPairs, MITM_ALIAS, MITM_ALWAYS, MITM_RACE_WIDTH, cellScore, noteCell, resetCells, rankPairs } from '../mitm.mjs'

test('shouldMitm：raw.githubusercontent.com 永远 MITM', () => {
  assert.equal(shouldMitm('raw.githubusercontent.com', false), true)
  assert.equal(shouldMitm('RAW.GitHubUserContent.com', false), true, '域名比较要大小写无关')
  assert.equal(MITM_ALWAYS.has('raw.githubusercontent.com'), true)
})

test('shouldMitm：github.com 只在真名被判阻断时 MITM', () => {
  assert.equal(shouldMitm('github.com', false), false, '真名能用就别解密，保留 h2 与端到端 TLS')
  assert.equal(shouldMitm('github.com', true), true)
})

test('shouldMitm：没有别名表的域名一律不碰', () => {
  assert.equal(shouldMitm('example.com', true), false)
  assert.equal(shouldMitm('api.github.com', true), false, 'api 还没进别名表，别偷偷 MITM 它')
})

test('planPairs：IP × SNI 全覆盖、无重复、靠前的别名先试', () => {
  const ips = ['1.1.1.1', '2.2.2.2', '3.3.3.3']
  const snis = MITM_ALIAS['github.com']
  const pairs = planPairs(snis, ips)

  assert.equal(pairs.length, ips.length * snis.length)
  assert.equal(new Set(pairs.map(p => `${p.ip}|${p.sni}`)).size, pairs.length, '不能有重复组合')

  // 第一个候选必须用首选别名（实测成功率最高的那个），而不是被封锁的真名
  assert.equal(pairs[0].sni, snis[0])
  assert.equal(pairs[0].ip, ips[0])
  assert.notEqual(snis[0], 'github.com', '真名不该排在第一位')
  assert.equal(snis[snis.length - 1], 'github.com', '真名作为最后一档兜底')

  // 每个 IP 都要被所有别名覆盖到
  for (const ip of ips) {
    assert.equal(pairs.filter(p => p.ip === ip).length, snis.length)
  }
})

test('cellScore：没测过给中间分，成功升、失败降，久不测又回到中间', () => {
  resetCells()
  const t0 = 1_700_000_000_000
  const ip = '1.2.3.4'
  const sni = 'codeload.github.com'

  assert.equal(cellScore(ip, sni, t0), 0.5, '没测过的组合应该是中间分（既不迷信也不放弃探索）')

  noteCell(ip, sni, true, t0)
  const afterOk = cellScore(ip, sni, t0)
  assert.ok(afterOk > 0.5, `成功一次后应高于 0.5，实得 ${afterOk}`)

  noteCell(ip, sni, false, t0)
  assert.ok(cellScore(ip, sni, t0) < afterOk, '失败一次后分数要降')

  // 冷却：放很久没人测，分数衰减回 0.5（鼓励回头再试，而不是永久拉黑）
  // 先把它喂成明显偏好的组合（Beta 均值 0.75），再验证会衰减回去
  noteCell(ip, sni, true, t0)
  noteCell(ip, sni, true, t0)
  // Beta(1,1) 平滑后：(3 成功 + 1) / (3 成功 + 1 失败 + 2) = 0.667
  assert.ok(cellScore(ip, sni, t0) > 0.6, '三次成功一次失败后应明显高于 0.5')
  const later = cellScore(ip, sni, t0 + 30 * 60_000)
  assert.ok(later > 0.5 && later < 0.51, `30 分钟后应几乎回到 0.5，实得 ${later}`)
})

test('rankPairs：把历史能通的「IP × SNI 组合」排到前面', () => {
  resetCells()
  const t0 = 1_700_000_000_000
  const snis = ['codeload.github.com', 'api.github.com']
  const ips = ['1.1.1.1', '2.2.2.2']

  // 冷启动：全部 0.5，顺序就是别名表的原始优先级（稳定排序）
  const cold = rankPairs(snis, ips, t0)
  assert.equal(cold[0].sni, 'codeload.github.com')
  assert.equal(cold[0].ip, '1.1.1.1')
  assert.equal(cold.length, 4)

  // 让排在最后的那个组合（2.2.2.2 + api）连续成功
  for (let i = 0; i < 3; i += 1) noteCell('2.2.2.2', 'api.github.com', true, t0 + i)
  const warm = rankPairs(snis, ips, t0 + 10)
  assert.equal(warm[0].ip, '2.2.2.2', '学到的组合要排第一')
  assert.equal(warm[0].sni, 'api.github.com')
  assert.ok(warm[0].score > warm[warm.length - 1].score, '分数要有区分度')
})

test('noteCell：失败不会把分数打到 0 以下（Beta 平滑）', () => {
  resetCells()
  const t0 = 1_700_000_000_000
  for (let i = 0; i < 20; i += 1) noteCell('9.9.9.9', 'api.github.com', false, t0 + i)
  const score = cellScore('9.9.9.9', 'api.github.com', t0 + 20)
  assert.ok(score > 0 && score < 0.1, `连败 20 次应接近但不等于 0，实得 ${score}`)
})

test('MITM 抢连宽度与别名表自洽', () => {
  assert.ok(MITM_RACE_WIDTH >= 2 && MITM_RACE_WIDTH <= 8, `抢连宽度应是个小并发，实得 ${MITM_RACE_WIDTH}`)
  // 别名列表里不能出现空值，否则会拿空 servername 去连
  for (const [host, snis] of Object.entries(MITM_ALIAS)) {
    assert.ok(Array.isArray(snis) && snis.length > 0, `${host} 的别名表不能为空`)
    for (const sni of snis) assert.match(sni, /^[a-z0-9.-]+$/, `${host} 的别名 ${sni} 不像域名`)
  }
})

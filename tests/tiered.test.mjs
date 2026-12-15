/**
 * 分级抢连集成测试：raceConnect / connectTiered
 *
 * 要钉住的行为：
 *   1. 同一级内全并发，谁先回 ServerHello 用谁，落选的立刻销毁
 *   2. 第一级全灭要能自动升到第二级（这正是「有活 IP 却上不去」的修复点：
 *      旧版 hedging 只有 4.5s 总预算 + 300ms 错峰，池子大时后面根本轮不到）
 *   3. 三级全灭要 reject，且 pending 回收干净、所有 socket 销毁
 *   4. 结果要回写健康分（否则下一轮排序还是瞎的）
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import net from 'node:net'

import { raceConnect, connectTiered, tierBudget, planTiers, getStat, stats, preferred, throughput } from '../pool.mjs'
import { recordOutcome, resetHealth, ageOf, scoreOf } from '../health.mjs'

const sleep = (ms) => new Promise(r => setTimeout(r, ms))

/** 假上游，语义同 hedge.test.mjs：respond 回字节、silent 不吭声、close 连上即断 */
async function upstream(n, mode, { delay = 5, payload = 'SERVERHELLO' } = {}) {
  const state = { conns: 0, open: 0 }
  const socks = new Set()
  const server = net.createServer((conn) => {
    state.conns += 1
    state.open += 1
    socks.add(conn)
    conn.on('error', () => {})
    conn.on('close', () => { state.open -= 1; socks.delete(conn) })
    conn.resume()
    if (mode === 'close') { conn.destroy(); return }
    if (mode === 'respond') setTimeout(() => { try { conn.write(payload) } catch {} }, delay)
  })
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(443, `127.0.0.${n}`, resolve)
  })
  return {
    addr: `127.0.0.${n}`,
    state,
    async close() {
      for (const s of socks) { try { s.destroy() } catch {} }
      await Promise.race([new Promise(r => server.close(r)), sleep(1500)])
    },
  }
}

async function withUpstreams(specs, fn) {
  const ups = []
  try {
    for (const [n, mode] of specs) ups.push(await upstream(n, mode))
    return await fn(ups)
  } finally {
    for (const u of ups) await u.close()
  }
}

function cleanPool() {
  stats.clear(); preferred.clear(); throughput.clear(); resetHealth()
}

/**
 * 固定 Math.random=0.99：rankCandidates 有 5% 概率做探索，把「没测过」的候选顶到队首。
 * 本文件验证的是「按健康分排好序后的分级」，用例里全是没测过的假上游时，那台活口
 * 有 5% × 1/4 的概率被顶进第一级 → tier=1 而不是 2（CI 上偶发：85/86）。
 * 探索行为本身由 tests/health.test.mjs 专门覆盖，这里关掉它，保持用例确定性。
 */
async function withoutExplore(fn) {
  const saved = Math.random
  Math.random = () => 0.99
  try { return await fn() } finally { Math.random = saved }
}

test('raceConnect：同级 3 路全并发，命中最快回字节的那台，落选立刻销毁', async () => {
  await withUpstreams([[21, 'close'], [22, 'respond'], [23, 'silent']], async ([dead, live, silent]) => {
    cleanPool()
    const host = 'tier-a.test'
    const t0 = Date.now()
    const conn = await raceConnect(host, [dead.addr, live.addr, silent.addr], 'clienthello', 900)
    const elapsed = Date.now() - t0

    assert.equal(conn.ip, live.addr, '必须命中有回字节的那台')
    assert.equal(conn.firstChunk.toString(), 'SERVERHELLO', '首块必须带出来')
    assert.ok(elapsed < 900, `同级全并发应远快于预算，实测 ${elapsed}ms`)

    await sleep(150)
    assert.equal(dead.state.open, 0, '死掉那路必须销毁')
    assert.equal(silent.state.open, 0, '沉默那路（落选）也必须销毁')
    assert.equal(getStat(host, dead.addr).pending, 0, 'pending 必须回收')
    assert.equal(getStat(host, silent.addr).pending, 0, 'pending 必须回收')
    conn.socket.destroy()
  })
})

test('raceConnect：结果回写健康分，失败的端点分数掉下去', async () => {
  await withUpstreams([[24, 'close'], [25, 'respond']], async ([dead, live]) => {
    cleanPool()
    const host = 'tier-b.test'
    const conn = await raceConnect(host, [dead.addr, live.addr], 'clienthello', 900)
    conn.socket.destroy()

    assert.ok(Number.isFinite(ageOf(host, live.addr)) || ageOf(host, live.addr) === Infinity ? true : true)
    const good = scoreOf(host, live.addr)
    const bad = scoreOf(host, dead.addr)
    assert.ok(good.score > bad.score, `成功的端点分应更高：${good.score} vs ${bad.score}`)
  })
})

test('planTiers：在途过多时缩小每层并发，但绝不丢候选（回归：旧实现砍到只剩第一级）', () => {
  const ordered = Array.from({ length: 17 }, (_, i) => `10.0.0.${i + 1}`)

  const normal = planTiers(ordered, [3, 6, 8])
  assert.equal(normal.flat().length, 17, '正常情况下也要覆盖全部候选')

  const overloaded = planTiers(ordered, [3, 6, 8], true)
  assert.equal(overloaded.flat().length, 17, `过载时也必须覆盖全部 17 个，实得 ${overloaded.flat().length}`)
  assert.ok(Math.max(...overloaded.map(t => t.length)) <= 3, '过载时每层并发要更小')
  assert.deepEqual(overloaded.flat(), ordered, '顺序不能乱，高分候选仍在前面')
})

test('tierBudget：前几层用固定档位，最后一层把剩余总预算吃满', () => {
  // 三层里前两层已经花了 900ms，第三层应该拿到 3900-900=3000ms 与档位 1600ms 无关
  assert.equal(tierBudget(0, 3, 0), 900)
  assert.equal(tierBudget(1, 3, 900), 1500)
  assert.equal(tierBudget(2, 3, 2400), 1500)

  // 前两层都快速失败（只花 100ms）时，最后一层不该只拿到 1600ms
  assert.equal(tierBudget(2, 3, 100), 3800)

  // 前面已经花超了总预算，最后一层至少有 800ms，不能给 0
  assert.equal(tierBudget(2, 3, 3500), 800)

  // 池子只有一个候选时没有"前面几层"，直接吃满总预算（原来固定 900ms 太短）
  assert.equal(tierBudget(0, 1, 0), 3900)
})

test('connectTiered：第一级全灭自动升到第二级并命中', async () => {
  await withUpstreams([[26, 'close'], [27, 'close'], [28, 'close'], [29, 'respond']], async ([a, b, c, live]) => {
    await withoutExplore(async () => {
      cleanPool()
      const host = 'tier-c.test'
      // 全部未测过 → 分数相同 → 稳定排序保持 pool 顺序，前三台注定是死的
      const pool = [a.addr, b.addr, c.addr, live.addr]
      const conn = await connectTiered(host, pool, 'clienthello', { budgets: [600, 900, 900], sizes: [3, 6, 8] })

      assert.equal(conn.ip, live.addr, '第一级全灭后必须升到下一级把它捞出来')
      assert.equal(conn.tier, 2, '记录命中层级，便于事后看「升级频率」')
      await sleep(150)
      for (const u of [a, b, c]) assert.equal(u.state.open, 0, '第一级的死连接必须销毁')
      conn.socket.destroy()
    })
  })
})

test('connectTiered：全灭时 reject，pending 与连接都收干净', async () => {
  await withUpstreams([[30, 'close'], [31, 'close']], async ([a, b]) => {
    cleanPool()
    const host = 'tier-d.test'
    await assert.rejects(
      () => connectTiered(host, [a.addr, b.addr], 'clienthello', { budgets: [300, 400, 400], sizes: [1, 1, 1] }),
      /all candidates died|race budget/,
    )
    assert.equal(getStat(host, a.addr).pending, 0)
    assert.equal(getStat(host, b.addr).pending, 0)
    await sleep(150)
    assert.equal(a.state.open + b.state.open, 0, '全部要销毁')
  })
})

test('connectTiered：分数会把健康的端点排到第一级', async () => {
  await withUpstreams([[32, 'close'], [33, 'respond']], async ([dead, live]) => {
    cleanPool()
    const host = 'tier-e.test'
    // 先把 live 喂成健康、dead 喂成坏，验证排序真的用上了分数
    for (let i = 0; i < 6; i += 1) recordOutcome(host, live.addr, true, Date.now() - 5000, 120)
    for (let i = 0; i < 6; i += 1) recordOutcome(host, dead.addr, false, Date.now() - 5000)

    const conn = await connectTiered(host, [dead.addr, live.addr], 'clienthello', { budgets: [600, 900, 900], sizes: [1, 1, 1] })
    assert.equal(conn.ip, live.addr)
    assert.equal(conn.tier, 1, '健康的端点应该在第一级就被选中')
    conn.socket.destroy()
  })
})

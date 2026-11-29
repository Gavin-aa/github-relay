/**
 * hedgedConnect 集成测试：用本地假上游（127.0.0.x:443）验证真实的 TCP 行为
 *
 * 为什么用 127.0.0.x 而不是 127.0.0.1：hedgedConnect 连的是硬编码的上游 443 端口，
 * 而线上中继正占着 127.0.0.1:443。127.0.0.0/8 整段都是本机回环，绑 127.0.0.2:443
 * 既不需要管理员权限，也不会碰到正在跑的服务（旧的 _selftest_hedge.mjs 就是因为
 * 抢 127.0.0.1:443 而无法在服务运行时回归）。
 *
 * 验证四件事：
 *   1. 收敛：坏端点（连上即断 / 连上不吭声）在场时，仍能在预算内锁定唯一可用的那台
 *   2. pending 回收：胜负已分后，所有在途尝试的 pending 必须归零，落选 socket 必须销毁
 *   3. 驱逐联动：反复失败的端点会被标记驱逐，后续选择不再考虑它
 *   4. 全灭语义：预算耗尽或被瞬间拒绝时，reject 的措辞与 pending 状态必须可预期
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import net from 'node:net'

import { hedgedConnect, getStat, isEjected, stats, preferred, throughput } from '../pool.mjs'

const sleep = (ms) => new Promise(r => setTimeout(r, ms))

/** 定序 PRNG：把 p2c 的随机抽样变成可断言的顺序（异步版，等待期间保持生效） */
async function withRandom(values, fn) {
  const saved = Math.random
  const seq = [...values]
  Math.random = () => (seq.length ? seq.shift() : 0)
  try { return await fn() } finally { Math.random = saved }
}

/**
 * 起一个假上游。
 *   mode = 'respond' 连上后 delay 毫秒回一段 ServerHello
 *          'silent'  接受连接后一个字节都不发（典型"TCP 通、握手不回"的坏端点）
 *          'close'   接受连接后立刻断开（典型"连上就被 RST"的坏端点）
 *
 * 注意 conn.resume()：假上游不读数据的话，客户端写进来的字节会留在缓冲里，
 * 对端 FIN 排在其后不被处理，'close' 事件永不触发 —— server.close() 就会一直等，
 * 表现是整个测试挂死。net.Server 没有 http.Server 的 closeAllConnections()，
 * 所以这里自己记 socket，关闭时逐个 destroy。
 */
async function upstream(n, mode, { delay = 5, payload = 'SERVERHELLO' } = {}) {
  const state = { conns: 0, open: 0 }
  const socks = new Set()
  const server = net.createServer((conn) => {
    state.conns += 1
    state.open += 1
    socks.add(conn)
    conn.on('error', () => {})
    conn.on('close', () => { state.open -= 1; socks.delete(conn) })
    conn.resume() // 丢弃上行字节，但保证 FIN/close 能被观察到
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
      await Promise.race([
        new Promise(r => server.close(r)),
        sleep(2000), // 兜底：任何残留句柄都不该让整个测试套挂死
      ])
    },
  }
}

/** 起一批假上游，跑完保证全部关掉（否则测试进程不会退出） */
async function withUpstreams(specs, fn) {
  const ups = []
  try {
    for (const [n, mode, opts] of specs) ups.push(await upstream(n, mode, opts))
    return await fn(ups)
  } finally {
    for (const u of ups) await u.close()
  }
}

/** 把某个端点调成"看起来便宜"，用于确定性地控制先试谁 */
function makeCheap(host, ip, ms) {
  const entry = getStat(host, ip)
  entry.ewma = ms
  entry.samples = 1
}

test('收敛：坏端点在场也能锁定唯一可用上游，且落选连接被销毁、pending 归零', async () => {
  // .11 连上不吭声，.12 正常回 ServerHello
  await withUpstreams([[11, 'silent'], [12, 'respond']], async ([slow, fast]) => {
    stats.clear(); preferred.clear(); throughput.clear()
    const host = 'hedge-a.test'
    makeCheap(host, slow.addr, 1)    // 让 p2c 先抽到慢的这台
    makeCheap(host, fast.addr, 100)

    const t0 = Date.now()
    const res = await withRandom([0, 0.99], () => hedgedConnect(host, [slow.addr, fast.addr], 'clienthello'))
    const elapsed = Date.now() - t0

    assert.equal(res.ip, fast.addr, '必须收敛到真正会回字节的那台')
    assert.equal(res.firstChunk.toString(), 'SERVERHELLO', '首块数据必须带出来（不能丢 ServerHello）')
    assert.ok(elapsed >= 250 && elapsed < 2000, `应先放 1 路、300ms 后再加一路，实测 ${elapsed}ms`)

    assert.equal(getStat(host, slow.addr).pending, 0, '输家的 pending 必须回收')
    assert.equal(getStat(host, fast.addr).pending, 0, '赢家的 pending 也必须回收（tunnel 之后不再算在途）')

    await sleep(150)
    assert.equal(slow.state.open, 0, '落选连接必须被销毁')
    assert.equal(slow.state.conns, 1, '慢端点只该被试一次')
    assert.equal(fast.state.open, 1, '赢家连接保持打开交给上层转发')
    res.socket.destroy()
  })
})

test('驱逐：同一个坏端点连续失败后进入驱逐，后续不再被选中', async () => {
  await withUpstreams([[5, 'close'], [6, 'respond']], async ([bad, good]) => {
    stats.clear(); preferred.clear(); throughput.clear()
    const host = 'hedge-b.test'
    makeCheap(host, bad.addr, 1)     // 坏端点看起来"最快"，保证每轮先试它
    makeCheap(host, good.addr, 100)

    // 第 1 轮：先试 bad（连上即断）→ 立刻补一路 good
    const r1 = await withRandom([0, 0.99], () => hedgedConnect(host, [bad.addr, good.addr], 'x'))
    assert.equal(r1.ip, good.addr)
    assert.equal(getStat(host, bad.addr).fails, 1)
    r1.socket.destroy()

    // 第 2 轮：bad 再失败一次 → 累计 2 次，触发驱逐
    const r2 = await withRandom([0, 0.99], () => hedgedConnect(host, [bad.addr, good.addr], 'x'))
    assert.equal(r2.ip, good.addr)
    assert.equal(getStat(host, bad.addr).fails, 2)
    assert.equal(isEjected(host, bad.addr), true, '连续 2 次失败应驱逐')
    r2.socket.destroy()

    // 第 3 轮：坏端点已被驱逐，一次都不该再连它
    const connsBefore = bad.state.conns
    const r3 = await hedgedConnect(host, [bad.addr, good.addr], 'x')
    assert.equal(r3.ip, good.addr)
    assert.equal(bad.state.conns, connsBefore, '被驱逐的端点不应再收到连接')
    r3.socket.destroy()
  })
})

test('全灭（瞬时拒绝）：reject 语义明确，pending 全回收', async () => {
  await withUpstreams([[7, 'close'], [8, 'close']], async ([a, b]) => {
    stats.clear(); preferred.clear(); throughput.clear()
    const host = 'hedge-c.test'
    const t0 = Date.now()
    await assert.rejects(
      () => hedgedConnect(host, [a.addr, b.addr], 'x'),
      /all upstream attempts failed \(2 tried of 2\)/,
    )
    const elapsed = Date.now() - t0
    assert.ok(elapsed < 3000, `瞬时拒绝不该拖到预算（4500ms），实测 ${elapsed}ms`)
    assert.equal(getStat(host, a.addr).pending, 0)
    assert.equal(getStat(host, b.addr).pending, 0)
    // 整池都试过 → 失败计数各减一（设计如此：整池全灭更像链路级封锁，不该把好 IP 长期关门外）
    assert.equal(getStat(host, a.addr).fails, 0)
    assert.equal(getStat(host, b.addr).fails, 0)
    assert.equal(a.state.conns + b.state.conns, 2, '两个候选各被试一次')
  })
})

test('全灭（连上不吭声）：4.5s 预算耗尽后失败，而不是无限等', async () => {
  await withUpstreams([[9, 'silent']], async ([dead]) => {
    stats.clear(); preferred.clear(); throughput.clear()
    const host = 'hedge-d.test'
    const t0 = Date.now()
    await assert.rejects(
      () => hedgedConnect(host, [dead.addr], 'x'),
      /all upstream attempts failed \(1 tried of 1\)/,
    )
    const elapsed = Date.now() - t0
    assert.ok(elapsed >= 4300 && elapsed < 6000, `应卡在 HEDGE_BUDGET_MS=4500 附近，实测 ${elapsed}ms`)
    assert.equal(getStat(host, dead.addr).pending, 0, '预算耗尽也要回收 pending')
    await sleep(100) // close 事件是异步的：等服务端观察到 FIN/RST 再断言
    assert.equal(dead.state.open, 0, '卡住的连接必须被销毁')
  })
})

test('错峰：池里只有一个候选且它能通时，只放 1 路，不额外加压', async () => {
  await withUpstreams([[10, 'respond']], async ([only]) => {
    stats.clear(); preferred.clear(); throughput.clear()
    const host = 'hedge-e.test'
    const res = await hedgedConnect(host, [only.addr], 'x')
    assert.equal(res.ip, only.addr)
    await sleep(700)
    assert.equal(only.state.conns, 1, '赢了之后不该再补路')
    res.socket.destroy()
  })
})

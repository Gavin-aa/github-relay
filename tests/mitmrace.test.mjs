/**
 * raceUpstream 的「多波推进」回归测试。
 *
 * 要钉住的行为（修之前都不成立）：
 *   1. 一波 6 组全被拒（ECONNREFUSED）→ 立刻换下一波，不干等预算
 *   2. 一波 6 组全卡死（不回字节）→ 单波封顶后仍能试到第二波的活口
 *   3. 全灭时报错写清「已试 N/M 组」，不再把只试了 6 组说成「全部失败」
 *
 * 之前 waveBudget = 剩余全部预算 且 一批全挂不提前收尾 → 第一波耗光 3 秒 → 后面 99 组永远轮不到。
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import net from 'node:net'
import tls from 'node:tls'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { raceUpstream, resetCells, MITM_RACE_WIDTH } from '../mitm.mjs'
import { SEED_IPS, poolFor } from '../pool.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
// 测试专用的一次性自签证书（tests/fixtures/upstream-test.pfx，口令写死为 testonly）。
// 不复用本机 certs/mitm.pfx：那张由本机 CA 签发、被 .gitignore 排除，CI 上没有。
// 别名 SNI 那一档 raceUpstream 本来就不校验证书（rejectUnauthorized:false），自签即可。
const PFX = readFileSync(join(HERE, 'fixtures', 'upstream-test.pfx'))
const PASS = 'testonly'

const HOST = 'github.com'
const ALIAS = 'codeload.github.com' // 别名：rejectUnauthorized=false，自签证书也能过
const PAYLOAD = `GET / HTTP/1.1\r\nHost: ${HOST}\r\nConnection: close\r\n\r\n`
const sleep = (ms) => new Promise(r => setTimeout(r, ms))

/** 真 TLS 上游：拿到数据就回一段响应 */
async function tlsUpstream(ip) {
  const socks = new Set()
  const server = tls.createServer({ pfx: PFX, passphrase: PASS }, (sock) => {
    socks.add(sock)
    sock.on('error', () => {})
    sock.once('close', () => socks.delete(sock))
    sock.once('data', () => { try { sock.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok') } catch {} })
  })
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(443, ip, resolve) })
  return {
    async close() {
      for (const s of socks) { try { s.destroy() } catch {} }
      await Promise.race([new Promise(r => server.close(r)), sleep(1500)])
    },
  }
}

/** 卡死上游：TCP 接受连接，但永远不回 TLS 字节（模拟被静默丢包） */
async function hangUpstream(ip) {
  const socks = new Set()
  const server = net.createServer((sock) => {
    socks.add(sock)
    sock.on('error', () => {})
    sock.once('close', () => socks.delete(sock))
    sock.resume()
  })
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(443, ip, resolve) })
  return {
    async close() {
      for (const s of socks) { try { s.destroy() } catch {} }
      await Promise.race([new Promise(r => server.close(r)), sleep(1500)])
    },
  }
}

test('raceUpstream：第一波全被拒时立刻换下一波（不干等整笔预算）', async () => {
  resetCells()
  const dead = [121, 122, 123, 124, 125, 126].map(n => `127.0.0.${n}`)
  const good = '127.0.0.127'
  const up = await tlsUpstream(good)
  try {
    const t0 = Date.now()
    const win = await raceUpstream(HOST, [ALIAS], [...dead, good], PAYLOAD, 4000)
    const ms = Date.now() - t0
    assert.equal(win.ip, good, '应当命中第二波里的活口')
    assert.ok(ms < 1500, `拒绝是瞬时的，应很快换波，实际 ${ms}ms`)
    try { win.socket.destroy() } catch {}
  } finally { await up.close() }
})

test('raceUpstream：第一波卡死时，单波封顶后仍能试到第二波的活口', async () => {
  resetCells()
  const hang = [131, 132, 133, 134, 135, 136].map(n => `127.0.0.${n}`)
  const good = '127.0.0.137'
  const hangs = await Promise.all(hang.map(hangUpstream))
  const up = await tlsUpstream(good)
  try {
    const t0 = Date.now()
    const win = await raceUpstream(HOST, [ALIAS], [...hang, good], PAYLOAD, 3000)
    const ms = Date.now() - t0
    assert.equal(win.ip, good, '第二波的活口必须能被轮到')
    assert.ok(ms >= 1000, `第一波至少等一个封顶窗口，实际 ${ms}ms`)
    assert.ok(ms < 3000, `必须在总预算内获胜，实际 ${ms}ms`)
    try { win.socket.destroy() } catch {}
  } finally { await Promise.all([...hangs.map(h => h.close()), up.close()]) }
})

test('raceUpstream：全灭时报错如实写「已试 N/M 组」', async () => {
  resetCells()
  const dead = [141, 142, 143, 144, 145, 146, 147, 148].map(n => `127.0.0.${n}`)
  await assert.rejects(
    () => raceUpstream(HOST, [ALIAS], dead, PAYLOAD, 2000),
    (err) => {
      assert.match(err.message, /已试 8\/8 组/)
      assert.ok(!/全部失败/.test(err.message), '不得再谎称全部试过')
      return true
    }
  )
  assert.equal(MITM_RACE_WIDTH, 6)
})

test('raw.githubusercontent.com 有种子池：不再只有单个旧缓存 IP × 2 个别名', () => {
  const seeds = SEED_IPS['raw.githubusercontent.com'] ?? []
  assert.ok(seeds.length >= 4, `raw 种子 IP 太少：${seeds.length}`)
  const pool = poolFor('raw.githubusercontent.com', [])
  for (const ip of seeds) assert.ok(pool.includes(ip), `池子里缺种子 ${ip}`)
})

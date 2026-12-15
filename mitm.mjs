/**
 * mitm.mjs —— TLS 层
 *
 *   1) helloInfo()：从 ClientHello 里取出 SNI（顺带给出各字段偏移，便于调试）。
 *      纯函数、不碰网络，单测直接喂字节。
 *   2) MITM：对「SNI 被针对性阻断」的域名启用。
 *
 * 为什么必须 MITM：封锁是按 SNI 打的（实测同一 IP，SNI=github.com 6 秒超时、
 * 换成 codeload.github.com 547ms 就 200）。而 TLS 1.3 的 transcript 覆盖整个
 * ClientHello，在字节流里改 SNI 会让两侧 Finished 校验对不上，客户端直接
 * SEC_E_DECRYPT_FAILURE。所以只能在本地终止 TLS，再用自己的 SNI 重新连上游。
 *
 * 代价（明确写在这，别假装没有）：
 *   · 这些域名的 TLS 流量在本机解密一次（只在本机，不外传）；
 *   · 上游证书无法按真实域名校验（我们故意用别名 SNI），因此内容正确性靠
 *     Host 头 + 浏览器对本地 CA 的校验共同保证；
 *   · ALPN 只给 http/1.1，浏览器拿不到 h2 多路复用（换来的是一致性）。
 *
 * 依赖：log.mjs、pool.mjs（候选与统计）。不依赖 relay.mjs。
 */

import tls from 'node:tls'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

import { log, event, HERE } from './log.mjs'
import {
  pickNext, poolFor, cachedIps, rankPool, noteSuccess, noteFailure,
  SEED_IPS, UPSTREAM_PORT, IDLE_TIMEOUT_MS,
} from './pool.mjs'

/* ------------------------------------------------------------------ *
 * 从 TLS ClientHello 里取 SNI（顺带记下改写所需的各个偏移）
 * ------------------------------------------------------------------ */

function helloInfo(buf) {
  try {
    if (buf.length < 5) return { incomplete: true }
    if (buf[0] !== 0x16) return { error: 'not a TLS handshake' }
    const recLen = buf.readUInt16BE(3)
    const recEnd = 5 + recLen
    if (buf.length < recEnd) return { incomplete: true }
    if (buf[5] !== 0x01) return { error: 'not a ClientHello' }
    const hsLen = buf.readUIntBE(6, 3)
    const hsEnd = 9 + hsLen
    if (hsEnd > buf.length) return { incomplete: true }
    const end = Math.min(recEnd, hsEnd)

    let p = 9 + 2 + 32 // handshake 头 + version + random
    if (p + 1 > end) return { error: 'truncated ClientHello' }
    p += 1 + buf[p]                    // session id
    if (p + 2 > end) return { error: 'truncated ClientHello' }
    p += 2 + buf.readUInt16BE(p)       // cipher suites
    if (p + 1 > end) return { error: 'truncated ClientHello' }
    p += 1 + buf[p]                    // compression methods
    if (p + 2 > end) return { error: 'truncated ClientHello' }

    const extTotalOffset = p
    const extEnd = Math.min(end, p + 2 + buf.readUInt16BE(p))
    p += 2
    while (p + 4 <= extEnd) {
      const type = buf.readUInt16BE(p)
      const len = buf.readUInt16BE(p + 2)
      const body = p + 4
      if (type === 0 && body + 2 <= extEnd) {
        const nameLen = buf.readUInt16BE(body + 3)
        const nameStart = body + 5
        if (nameStart + nameLen <= extEnd) {
          return {
            host: buf.toString('ascii', nameStart, nameStart + nameLen),
            nameStart,
            nameLen,
            nameLenOffset: body + 3,
            listLenOffset: body,
            extLenOffset: p + 2,
            extTotalOffset,
            recordEnd: recEnd,
            handshakeEnd: hsEnd,
            singleRecord: hsEnd <= recEnd,
          }
        }
      }
      p = body + len
    }
    return { error: 'no SNI in ClientHello' }
  } catch {
    return { error: 'ClientHello parse error' }
  }
}

/* ------------------------------------------------------------------ *
 * MITM 层
 * ------------------------------------------------------------------ */

/**
 * 每个域名可用的上游 SNI 候选，按"成功率从高到低"排（实测数据来自 aliasSweep：
 * 17 个入口 × 5 个 SNI，codeload 5/17、api 5/17、githubassets 3/17、真名 2/17）。
 *
 * 顺序有意义：抢连时按这个顺序展开，靠前的先被尝试。
 * 真名放最后 —— 能走到 MITM 就说明真名这条路已经被判定不通了，留着当兜底即可。
 */
const MITM_ALIAS = {
  'raw.githubusercontent.com': ['objects.githubusercontent.com', 'raw.githubusercontent.com'],
  'github.com': ['codeload.github.com', 'api.github.com', 'github.githubassets.com', 'objects.githubusercontent.com', 'github.com'],
}

/** 这些域名无论真假先一律 MITM（真名长期被阻，别名稳定可用） */
const MITM_ALWAYS = new Set(['raw.githubusercontent.com'])

const MITM_HOSTS = new Set(Object.keys(MITM_ALIAS))
const MITM_PFX_PATH = join(HERE, 'certs', 'mitm.pfx')
const MITM_PFX_PASS = process.env.GH_ACCEL_CA_PASS ?? 'dshrelay'

/** 一轮抢连同时开几路上游 */
const MITM_RACE_WIDTH = 6
/** 抢上游的总预算 */
const MITM_UPSTREAM_BUDGET_MS = Number(process.env.RELAY_MITM_BUDGET_MS ?? 3000)
/** 单轮最少给多久，低于这个值就别开新一波了 */
const MITM_MIN_ATTEMPT_MS = 600
/**
 * 单波最多等多久。以前 waveBudget 直接取「剩余预算」，第一波 6 组若卡死不回字节，
 * 3 秒一到整轮就结束 —— 105 组里永远只试了前 6 组（报错却写「全部失败」）。
 * 健康组合实测 300~800ms 就回字节（偶有 1003ms），1200ms 封顶后剩下的时间还能继续试。
 */
const MITM_WAVE_BUDGET_MS = Number(process.env.RELAY_MITM_WAVE_MS ?? 1200)
/** 等客户端发出第一段请求字节的耐心（浏览器握完手立刻发，正常在几十毫秒内） */
const MITM_CLIENT_WAIT_MS = 4000

let mitmServer = null

/* ------------------------------------------------------------------ *
 * 单元健康分：决定 MITM 能不能成的真正因素是「IP × SNI 这个组合」。
 *
 * 实测（17 个 IP × 4 个 SNI，同一时刻）：命中散落在不同组合上，一共只有 5/20 可用，
 * 而且此时这个 SNI 通、彼时那个 SNI 通 —— 只按 IP 记分或只按 SNI 记分都会选错。
 * 一连接能等的预算只有 3 秒，一波 6 路，最多试十几组；不学习就只能盲试，
 * 现场就是「95 组 IP×SNI 全部失败」，而独立探测同时刻明明有 5/20 可用。
 * ------------------------------------------------------------------ */

const CELL_HALF_LIFE_MS = 3 * 60_000
/** 没测过的组合给中间分：既不迷信，也不放弃探索 */
const CELL_UNSEEN = 0.5
/** 每个组合的最多尝试窗口：连续失败几次就别一直撞了，等冷却自己衰减回 0.5 */
const cellState = new Map() // `${ip}|${sni}` -> { ok, fail, at }

function cellKey(ip, sni) { return `${ip}|${sni}` }

/** 这个组合有多大概率能通：Beta(1,1) 平滑后的成功率，再按新鲜度向"没测过"衰减 */
function cellScore(ip, sni, now = Date.now()) {
  const rec = cellState.get(cellKey(ip, sni))
  if (!rec) return CELL_UNSEEN
  const weight = 2 ** (-Math.max(0, now - rec.at) / CELL_HALF_LIFE_MS)
  const rate = (rec.ok + 1) / (rec.ok + rec.fail + 2)
  return CELL_UNSEEN + (rate - CELL_UNSEEN) * weight
}

function noteCell(ip, sni, ok, now = Date.now()) {
  const key = cellKey(ip, sni)
  const rec = cellState.get(key) ?? { ok: 0, fail: 0, at: now }
  if (ok) rec.ok += 1
  else rec.fail += 1
  rec.at = now
  cellState.set(key, rec)
}

function resetCells() { cellState.clear() }

/** 按单元分数排序（同分保持别名表原始优先级；JS 排序稳定） */
function rankPairs(snis, ips, now = Date.now()) {
  return planPairs(snis, ips)
    .map(p => ({ ...p, score: cellScore(p.ip, p.sni, now) }))
    .sort((a, b) => b.score - a.score)
}

/* ---- 后台探单元：只在 MITM 真被用到的时候跑，60 秒没人用就自己停 ---- */

const CELL_PROBE_TICK_MS = 1000
const CELL_PROBE_BATCH = 4
let cellProbeTimer = null
let cellProbeLastUse = 0

/** relay 每次决定走 MITM 时调用：保活探针 */
function touchCellProbes(now = Date.now()) {
  cellProbeLastUse = now
  if (cellProbeTimer) return
  cellProbeTimer = setInterval(() => {
    if (Date.now() - cellProbeLastUse > 60_000) {
      clearInterval(cellProbeTimer)
      cellProbeTimer = null
      return
    }
    void cellProbeTick()
  }, CELL_PROBE_TICK_MS)
  if (typeof cellProbeTimer.unref === 'function') cellProbeTimer.unref()
}

function probeCell(host, ip, sni, timeoutMs = 3200) {
  return new Promise((resolve) => {
    let done = false
    const startedAt = Date.now()
    const finish = (ok) => {
      if (done) return
      done = true
      clearTimeout(timer)
      noteCell(ip, sni, ok, startedAt)
      try { socket.destroy() } catch {}
      resolve(ok)
    }
    const socket = tls.connect({
      host: ip, port: UPSTREAM_PORT, servername: sni,
      ALPNProtocols: ['http/1.1'], rejectUnauthorized: sni === host, timeout: timeoutMs,
    }, () => {
      // 用 HEAD：只取响应头就够判断这条路通不通，不下载整页
      try { socket.write(`HEAD / HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: github-relay-probe\r\nConnection: close\r\n\r\n`) } catch {}
    })
    const timer = setTimeout(() => finish(false), timeoutMs + 200)
    if (typeof timer.unref === 'function') timer.unref()
    socket.once('data', () => finish(true))
    socket.once('error', () => finish(false))
    socket.once('timeout', () => finish(false))
  })
}

/** 一轮：挑最久没测过的单元（从没测过的最优先），并发探几个 */
async function cellProbeTick(now = Date.now()) {
  const host = 'github.com'
  const snis = MITM_ALIAS[host]
  if (!snis) return
  const pool = poolFor(host, cachedIps(host) ?? (SEED_IPS[host] ?? []))
  if (pool.length < 2) return
  const cells = []
  for (const sni of snis) for (const ip of pool) {
    const rec = cellState.get(cellKey(ip, sni))
    cells.push({ ip, sni, age: rec ? now - rec.at : Number.POSITIVE_INFINITY })
  }
  cells.sort((a, b) => b.age - a.age)
  await Promise.all(cells.slice(0, CELL_PROBE_BATCH).map(c => probeCell(host, c.ip, c.sni)))
}

/**
 * 这条连接该不该走 MITM？
 *
 * github.com 不是"永远 MITM"：真名通的时候走原有的字节透传更好（保留 h2 多路复用、
 * 不本地解密）。只有当真实 SNI 被判定阻断（探针实测全线失败）才切过来，开窗后
 * 探针恢复又能自动切回去 —— 这就是我们要的迟滞。
 */
function shouldMitm(host, sniBlocked = false) {
  const key = String(host).toLowerCase()
  if (!MITM_ALIAS[key]) return false
  return MITM_ALWAYS.has(key) || sniBlocked === true
}

/** IP × SNI 的全部组合（纯函数，便于单测） */
function planPairs(snis, ips) {
  const pairs = []
  for (const sni of snis) for (const ip of ips) pairs.push({ ip, sni })
  return pairs
}

function ensureMitmServer() {
  if (mitmServer) return mitmServer
  let pfx
  try {
    pfx = readFileSync(MITM_PFX_PATH)
  } catch (error) {
    log(`MITM 不可用（缺证书 ${MITM_PFX_PATH}）：${error.message}`)
    return null
  }
  mitmServer = tls.createServer({ pfx, passphrase: MITM_PFX_PASS, ALPNProtocols: ['http/1.1'] }, (client) => {
    client.on('error', () => {})
    const host = String(client.servername ?? '').toLowerCase()
    const snis = MITM_ALIAS[host]
    if (!snis) { try { client.destroy() } catch {} ; return }
    void mitmTunnel(client, host, snis)
  })
  mitmServer.on('tlsClientError', () => {})
  log('MITM 服务已就绪（ALPN 只给 http/1.1，避免 h2 解析负担）')
  return mitmServer
}

/** 等客户端的第一段请求字节（TLS 握手完成后浏览器立刻发） */
function firstClientBytes(client, timeoutMs) {
  return new Promise((resolve) => {
    let done = false
    const finish = (chunk) => {
      if (done) return
      done = true
      clearTimeout(timer)
      client.removeListener('data', onData)
      client.removeListener('close', onClose)
      resolve(chunk)
    }
    const onData = (chunk) => finish(chunk)
    const onClose = () => finish(null)
    const timer = setTimeout(() => finish(null), timeoutMs)
    if (typeof timer.unref === 'function') timer.unref()
    client.on('data', onData)
    client.once('close', onClose)
  })
}

/**
 * 抢上游：候选是 IP × SNI 的笛卡尔积，分批并发，谁先把请求发出去并拿回第一段响应字节谁赢。
 *
 * 判据必须是"收到响应字节"，不是"TLS 握手完成" —— 实测被阻断的入口能完成握手，
 * 然后在收到请求后立刻 RST（CLOSED 不带数据），只看握手会挑到这种假活的。
 */
async function raceUpstream(host, snis, ips, payload, budgetMs = MITM_UPSTREAM_BUDGET_MS) {
  // 按「IP × SNI 组合」的历史成功率排序，而不是按 IP 或按 SNI 单独排
  const pairs = rankPairs(snis, ips)
  const deadline = Date.now() + budgetMs
  let cursor = 0
  let tried = 0
  let lastError = 'no candidate'

  while (cursor < pairs.length) {
    const left = deadline - Date.now()
    if (left < MITM_MIN_ATTEMPT_MS) break
    const wave = pairs.slice(cursor, cursor + MITM_RACE_WIDTH)
    cursor += wave.length
    tried += wave.length
    // 每波封顶 MITM_WAVE_BUDGET_MS：一波卡死的连接不能吃掉整笔预算，否则后面的组合永远轮不到
    const waveBudget = Math.min(left, MITM_WAVE_BUDGET_MS)

    const winner = await new Promise((resolve) => {
      let settled = false
      const sockets = []
      const alive = new Set()
      let guard = null
      const finish = (value) => {
        if (settled) return
        settled = true
        if (guard) clearTimeout(guard)
        for (const sock of sockets) {
          if (value && sock === value.socket) continue
          try { sock.destroy() } catch {}
        }
        resolve(value)
      }
      guard = setTimeout(() => finish(null), waveBudget)
      if (typeof guard.unref === 'function') guard.unref()

      for (const pair of wave) {
        const startedAt = Date.now()
        let socket
        try {
          socket = tls.connect({
            host: pair.ip,
            port: UPSTREAM_PORT,
            servername: pair.sni,
            ALPNProtocols: ['http/1.1'],
            // 用别名 SNI 时上游证书名必然对不上真实域名，只能放弃校验；
            // 真名那一档照旧校验，别把唯一的可信路径也关掉。
            rejectUnauthorized: pair.sni === host,
            timeout: waveBudget,
          }, () => { try { socket.write(payload) } catch {} })
        } catch (error) {
          lastError = error.message
          continue
        }
        sockets.push(socket)
        alive.add(socket)
        // 这一路彻底没了（被拒 / RST / 超时 / 关闭）就从存活集合里去掉；
        // 一整波都死光时立刻收尾去试下一波，不必干等到 waveBudget。
        const onDead = () => {
          if (!alive.delete(socket)) return
          if (!settled && alive.size === 0) finish(null)
        }
        socket.once('close', onDead)
        socket.once('data', (chunk) => {
          try { socket.pause() } catch {}
          if (!settled) noteCell(pair.ip, pair.sni, true)
          finish({ socket, first: chunk, ip: pair.ip, sni: pair.sni, ms: Date.now() - startedAt })
        })
        socket.once('error', (error) => {
          lastError = error.code ?? error.message
          if (!settled) noteCell(pair.ip, pair.sni, false)
          try { socket.destroy() } catch {}
          onDead()
        })
        socket.once('timeout', () => {
          lastError = 'timeout'
          if (!settled) noteCell(pair.ip, pair.sni, false)
          try { socket.destroy() } catch {}
          onDead()
        })
      }
      if (alive.size === 0) finish(null)
    })

    if (winner) return winner
  }
  throw new Error(`上游全不可达（已试 ${tried}/${pairs.length} 组 IP×SNI，最后错误：${lastError}）`)
}

/** 单个域名：连到某个候选（旧接口，保留给测试与兼容） */
async function connectTlsToParallel(host, snis = MITM_ALIAS[host] ?? [host], count = 3) {
  const pool = rankPool(host, poolFor(host, cachedIps(host) ?? (SEED_IPS[host] ?? [])))
  const tried = new Set()
  let lastError = 'no candidate'
  for (let attempt = 0; attempt < count; attempt += 1) {
    const ip = pickNext(host, pool, tried)
    if (!ip) break
    tried.add(ip)
    for (const sni of snis) {
      const result = await new Promise((resolve) => {
        let settled = false
        const started = Date.now()
        const socket = tls.connect({
          host: ip, port: UPSTREAM_PORT, servername: sni,
          ALPNProtocols: ['http/1.1'], rejectUnauthorized: sni === host, timeout: 4000,
        }, () => {
          if (settled) return
          settled = true
          noteSuccess(sni, ip, Date.now() - started)
          resolve({ socket, ip, sni })
        })
        socket.once('error', (error) => {
          if (settled) return
          settled = true
          noteFailure(sni, ip)
          lastError = error.code ?? error.message
          try { socket.destroy() } catch {}
          resolve(null)
        })
        socket.once('timeout', () => {
          if (settled) return
          settled = true
          noteFailure(sni, ip)
          lastError = 'timeout'
          try { socket.destroy() } catch {}
          resolve(null)
        })
      })
      if (result) return result
    }
  }
  throw new Error(`上游不可达：${lastError}`)
}

async function mitmTunnel(client, host, snis) {
  const first = await firstClientBytes(client, MITM_CLIENT_WAIT_MS)
  if (!first) {
    log(`mitm ${host}：客户端 ${MITM_CLIENT_WAIT_MS}ms 内没发请求，放弃`)
    try { client.destroy() } catch {}
    return
  }

  const pool = rankPool(host, poolFor(host, cachedIps(host) ?? (SEED_IPS[host] ?? [])))
  if (!pool.length) {
    log(`mitm ${host}：没有候选 IP`)
    try { client.destroy() } catch {}
    return
  }

  let conn
  try {
    conn = await raceUpstream(host, snis, pool, first)
  } catch (error) {
    log(`mitm ${host} 失败：${error.message}`)
    event('mitm', { host, ok: false, reason: error.message })
    try { client.destroy() } catch {}
    return
  }

  // 注意：成功记在别名名下（sni），不要记到 host 上 ——
  // 否则健康分会被"MITM 成功"喂成"真名可用"，sniLooksBlocked 就永远不会触发，
  // 也没法在开窗后自动切回字节透传。
  noteSuccess(conn.sni, conn.ip, conn.ms)
  log(`mitm ${host} -> ${conn.ip}（SNI ${conn.sni}，${conn.ms}ms）`)
  event('mitm', { host, ip: conn.ip, ok: true, reason: `sni ${conn.sni}` })

  client.setTimeout(IDLE_TIMEOUT_MS)
  conn.socket.setTimeout(IDLE_TIMEOUT_MS)
  const kill = () => {
    try { client.destroy() } catch {}
    try { conn.socket.destroy() } catch {}
  }
  client.on('error', kill)
  client.on('timeout', kill)
  conn.socket.on('error', kill)
  conn.socket.on('timeout', kill)

  try { client.write(conn.first) } catch {}
  conn.socket.pipe(client)
  client.pipe(conn.socket)
  conn.socket.resume()
}

export {
  helloInfo, MITM_ALIAS, MITM_HOSTS, MITM_ALWAYS, MITM_PFX_PATH, MITM_PFX_PASS,
  MITM_RACE_WIDTH, MITM_UPSTREAM_BUDGET_MS, MITM_WAVE_BUDGET_MS,
  shouldMitm, planPairs, ensureMitmServer, mitmTunnel, raceUpstream, connectTlsToParallel,
  cellState, cellScore, noteCell, resetCells, rankPairs, probeCell, cellProbeTick, touchCellProbes,
}

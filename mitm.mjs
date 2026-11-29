/**
 * mitm.mjs —— TLS 层
 *
 *   1) helloInfo()：从 ClientHello 里取出 SNI（顺带给出各字段偏移，便于调试）。
 *      纯函数、不碰网络，单测直接喂字节。
 *   2) MITM：只对"SNI 被整条阻断、但同证书下还有可用别名"的域名启用
 *      （raw.githubusercontent.com → 借 objects.githubusercontent.com 的 SNI）。
 *      本地用本地 CA 签的证书终止 TLS，再以别名连上游，字节原样对接。
 *
 * 依赖：log.mjs、pool.mjs（选点与统计）。不依赖 relay.mjs。
 */

import tls from 'node:tls'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

import { log, event, HERE } from './log.mjs'
import {
  pickNext, poolFor, cachedIps, noteSuccess, noteFailure,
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
 * MITM 层：只对「SNI 被整条阻断、但同证书下还有可用别名」的域名启用。
 * 做法是本地终止 TLS（用我们自己的 CA 签的证书），再以别名的 SNI 连上游，
 * 然后把字节原样对接。raw.githubusercontent.com 借 objects.githubusercontent.com
 * 的 SNI —— 两者在同一张 Fastly 证书里，上游又按 Host 头选后端，所以内容是对的。
 * ------------------------------------------------------------------ */

const MITM_ALIAS = {
  'raw.githubusercontent.com': 'objects.githubusercontent.com',
}
const MITM_HOSTS = new Set(Object.keys(MITM_ALIAS))
const MITM_PFX_PATH = join(HERE, 'certs', 'mitm.pfx')
const MITM_PFX_PASS = process.env.GH_ACCEL_CA_PASS ?? 'dshrelay'
let mitmServer = null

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
    const sni = String(client.servername ?? '').toLowerCase()
    const alias = MITM_ALIAS[sni]
    if (!alias) { try { client.destroy() } catch {} ; return }
    void mitmTunnel(client, sni, alias)
  })
  mitmServer.on('tlsClientError', () => {})
  log('MITM 服务已就绪（ALPN 只给 http/1.1，避免 h2 解析负担）')
  return mitmServer
}

/** 连到别名的某个边缘（TLS 握手完成为准），失败换下一个 */
async function connectTlsToParallel(alias, count = 3) {
  const pool = poolFor(alias, cachedIps(alias) ?? (SEED_IPS[alias] ?? []))
  const tried = new Set()
  let lastError = 'no candidate'
  for (let attempt = 0; attempt < count; attempt += 1) {
    const ip = pickNext(alias, pool, tried)
    if (!ip) break
    tried.add(ip)
    const result = await new Promise((resolve) => {
      let settled = false
      const started = Date.now()
      const socket = tls.connect({ host: ip, port: UPSTREAM_PORT, servername: alias, ALPNProtocols: ['http/1.1'], timeout: 4000 }, () => {
        if (settled) return
        settled = true
        noteSuccess(alias, ip, Date.now() - started)
        resolve({ socket, ip })
      })
      socket.once('error', (error) => {
        if (settled) return
        settled = true
        noteFailure(alias, ip)
        lastError = error.code ?? error.message
        try { socket.destroy() } catch {}
        resolve(null)
      })
      socket.once('timeout', () => {
        if (settled) return
        settled = true
        noteFailure(alias, ip)
        lastError = 'timeout'
        try { socket.destroy() } catch {}
        resolve(null)
      })
    })
    if (result) return result
  }
  throw new Error(`alias ${alias} unreachable: ${lastError}`)
}

async function mitmTunnel(client, sni, alias) {
  let upstream
  try {
    const conn = await connectTlsToParallel(alias)
    upstream = conn.socket
    log(`mitm ${sni} -> ${conn.ip} (sni ${alias})`)
    event('mitm', { host: sni, ip: conn.ip, ok: true, reason: `sni ${alias}` })
  } catch (error) {
    log(`mitm ${sni} 失败：${error.message}`)
    event('mitm', { host: sni, ok: false, reason: error.message })
    try { client.destroy() } catch {}
    return
  }

  client.setTimeout(IDLE_TIMEOUT_MS)
  upstream.setTimeout(IDLE_TIMEOUT_MS)
  client.on('timeout', () => { try { client.destroy() } catch {} ; try { upstream.destroy() } catch {} })
  upstream.on('timeout', () => { try { upstream.destroy() } catch {} ; try { client.destroy() } catch {} })
  upstream.on('error', () => { try { upstream.destroy() } catch {} ; try { client.destroy() } catch {} })
  client.on('error', () => { try { upstream.destroy() } catch {} ; try { client.destroy() } catch {} })

  client.pipe(upstream)
  upstream.pipe(client)
}

export {
  helloInfo, MITM_ALIAS, MITM_HOSTS, MITM_PFX_PATH, MITM_PFX_PASS,
  ensureMitmServer, mitmTunnel, connectTlsToParallel,
}

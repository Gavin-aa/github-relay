/**
 * dns.mjs —— DNS 层
 *
 * 两个方向：
 *   1) 出站解析器：极简 A 记录查询（UDP 直连公共 DNS，绕开本机 hosts/系统 DNS），
 *      UDP 53 被拦时兜底到 DoH。resolveA() 带 5 分钟缓存。
 *   2) 入站服务器：本机 127.0.0.1:53，把 GitHub 域名一律回答 127.0.0.1（把连接送回中继，
 *      由中继按健康度选 IP）；MITM 域名同样回环；其它域名原样转发上游 DNS。
 *
 * 依赖：只有 log.mjs。不认识端点池、也不认识 MITM 实现 —— MITM 域名集合由 entry 注入。
 */

import dgram from 'node:dgram'

import { log } from './log.mjs'

/** 解析用的公共 DNS（直连，不读 hosts）。 */
const DNS_SERVERS = ['223.5.5.5', '119.29.29.29']
/** 默认只接管这些域名（含后缀匹配）。 */
const GITHUB_SUFFIXES = [
  'github.com',
  'githubusercontent.com',
  'githubassets.com',
  'github.io',
  'github.com.cnpmjs.org',
  'githubapp.com',
  'github.dev',
  'githubcopilot.com',
  'ghcr.io',
]

const RELAY_ALL = process.argv.includes('--all')

function wanted(host) {
  if (RELAY_ALL) return true
  const h = host.toLowerCase()
  return GITHUB_SUFFIXES.some(s => h === s || h.endsWith('.' + s))
}

/* ------------------------------------------------------------------ *
 * 极简 DNS A 记录查询（UDP，无第三方依赖）
 * ------------------------------------------------------------------ */

function buildQuery(host, id) {
  const labels = host.split('.').filter(Boolean)
  const parts = []
  const header = Buffer.alloc(12)
  header.writeUInt16BE(id, 0)
  header.writeUInt16BE(0x0100, 2) // RD=1
  header.writeUInt16BE(1, 4)      // QDCOUNT
  parts.push(header)
  for (const label of labels) {
    const b = Buffer.from(label, 'ascii')
    parts.push(Buffer.from([b.length]), b)
  }
  parts.push(Buffer.from([0]))
  const tail = Buffer.alloc(4)
  tail.writeUInt16BE(1, 0) // QTYPE A
  tail.writeUInt16BE(1, 2) // QCLASS IN
  parts.push(tail)
  return Buffer.concat(parts)
}

function skipName(buf, offset) {
  while (offset < buf.length) {
    const len = buf[offset]
    if (len === 0) return offset + 1
    if ((len & 0xc0) === 0xc0) return offset + 2 // 压缩指针
    offset += 1 + len
  }
  return -1
}

function parseAnswers(buf) {
  if (buf.length < 12) return []
  const qd = buf.readUInt16BE(4)
  const an = buf.readUInt16BE(6)
  let p = 12
  for (let i = 0; i < qd; i++) {
    p = skipName(buf, p)
    if (p < 0) return []
    p += 4
  }
  const ips = []
  for (let i = 0; i < an && p > 0 && p + 10 <= buf.length; i++) {
    p = skipName(buf, p)
    if (p < 0) break
    const type = buf.readUInt16BE(p)
    const rdlen = buf.readUInt16BE(p + 8)
    const rdata = p + 10
    if (type === 1 && rdlen === 4 && rdata + 4 <= buf.length) {
      ips.push(`${buf[rdata]}.${buf[rdata + 1]}.${buf[rdata + 2]}.${buf[rdata + 3]}`)
    }
    p = rdata + rdlen
  }
  return ips
}

function queryOnce(host, server) {
  return new Promise((resolve) => {
    const id = Math.floor(Math.random() * 0xffff)
    const socket = dgram.createSocket('udp4')
    const timer = setTimeout(() => { try { socket.close() } catch {} resolve([]) }, 2500)
    const finish = (ips) => { clearTimeout(timer); try { socket.close() } catch {} resolve(ips) }
    socket.on('message', (msg) => finish(parseAnswers(msg)))
    socket.on('error', () => finish([]))
    socket.send(buildQuery(host, id), 53, server, (error) => { if (error) finish([]) })
  })
}

/** DoH 兜底：UDP 53 被拦时仍能拿到真实 IP。 */
async function queryDoh(host) {
  for (const base of ['https://dns.alidns.com/resolve', 'https://doh.pub/dns-query']) {
    try {
      const url = `${base}?name=${encodeURIComponent(host)}&type=A`
      const response = await fetch(url, { headers: { accept: 'application/dns-json' }, signal: AbortSignal.timeout(8000) })
      if (!response.ok) continue
      const data = await response.json()
      const ips = (data.Answer ?? []).filter(a => a.type === 1).map(a => a.data)
      if (ips.length) return ips
    } catch { /* 试下一个 */ }
  }
  return []
}

const dnsCache = new Map()

async function resolveA(host) {
  const key = host.toLowerCase()
  const hit = dnsCache.get(key)
  if (hit && Date.now() - hit.at < 300_000) return hit.ips
  for (const server of DNS_SERVERS) {
    const ips = await queryOnce(key, server)
    if (ips.length) {
      dnsCache.set(key, { ips, at: Date.now() })
      return ips
    }
  }
  const doh = await queryDoh(key)
  if (doh.length) {
    dnsCache.set(key, { ips: doh, at: Date.now() })
    return doh
  }
  return []
}

/* ------------------------------------------------------------------ *
 * 本地 DNS 层：把「现在哪个 IP 最好」交给 DNS 回答，替代 870 行静态 hosts。
 * 客户端拿到的是真实边缘 IP，直连（少一跳、最快）；只有 MITM 域名回 127.0.0.1。
 * 其它域名一律转发给上游 DNS，不干预。
 * ------------------------------------------------------------------ */

const DNS_LISTEN_PORT = 53
const DNS_FORWARD_TO = '223.5.5.5'
/** 参与 IP 优选的域名（MITM 域名不在此列，它们固定回环） */

function dnsParseQuestion(msg) {
  if (msg.length < 12) return null
  let p = 12
  const labels = []
  while (p < msg.length) {
    const len = msg[p]
    if (len === 0) { p += 1; break }
    if ((len & 0xc0) === 0xc0) return null
    labels.push(msg.toString('ascii', p + 1, p + 1 + len))
    p += 1 + len
  }
  if (p + 4 > msg.length) return null
  return { name: labels.join('.').toLowerCase(), type: msg.readUInt16BE(p), qEnd: p + 4 }
}

function dnsBuildResponse(query, question, ips) {
  const header = Buffer.alloc(12)
  query.copy(header, 0, 0, 2)      // 原样回 ID
  header[2] = 0x81                 // QR=1 RD=1
  header[3] = 0x80                 // RA=1
  header.writeUInt16BE(1, 4)       // QDCOUNT
  header.writeUInt16BE(ips.length, 6)
  const parts = [header, query.subarray(12, question.qEnd)]
  for (const ip of ips) {
    const rr = Buffer.alloc(16)
    rr.writeUInt16BE(0xC00C, 0)    // 名字指针指向问题段
    rr.writeUInt16BE(1, 2)         // TYPE A
    rr.writeUInt16BE(1, 4)         // CLASS IN
    rr.writeUInt32BE(30, 6)        // TTL 30s，跟随健康度滚得快一些
    rr.writeUInt16BE(4, 10)
    const octets = ip.split('.').map(Number)
    rr[12] = octets[0]; rr[13] = octets[1]; rr[14] = octets[2]; rr[15] = octets[3]
    parts.push(rr)
  }
  return Buffer.concat(parts)
}

/** 该域名当前最优的 1~3 个 IP（按成本排序后轮转，分散浏览器并发带来的集中压力） */
function startDnsServer({ mitmHosts = new Set() } = {}) {
  const udp = dgram.createSocket('udp4')
  udp.on('error', (error) => log(`DNS 监听失败：${error.code ?? error.message}（用 hosts 模式继续）`))
  udp.on('message', (msg, rinfo) => {
    const question = dnsParseQuestion(msg)
    if (!question) return
    const host = question.name

    if (mitmHosts.has(host) && question.type === 1) {
      const answer = dnsBuildResponse(msg, question, ['127.0.0.1'])
      try { udp.send(answer, rinfo.port, rinfo.address) } catch {}
      return
    }
    if (wanted(host) && host !== 'ssh.github.com') {
      if (question.type !== 1) {
        // AAAA 直接回空，让客户端老实走 A（IPv6 到 GitHub 这段实测应用层不通）
        const answer = dnsBuildResponse(msg, question, [])
        try { udp.send(answer, rinfo.port, rinfo.address) } catch {}
        return
      }
      // 实测对比：让客户端直连 DNS 选出的美国边缘 1.75s；把请求交回中继，由中继按健康度
      // 选 IP 并可在握手阶段换路，只要 0.7s。所以这里统一回环地址，IP 优选留在中继里。
      const answer = dnsBuildResponse(msg, question, ['127.0.0.1'])
      try { udp.send(answer, rinfo.port, rinfo.address) } catch {}
      return
    }

    // 其它域名：原样转发给上游 DNS
    const forwarder = dgram.createSocket('udp4')
    const finish = () => { try { forwarder.close() } catch {} }
    forwarder.on('message', (resp) => { try { udp.send(resp, rinfo.port, rinfo.address) } catch {} ; finish() })
    forwarder.on('error', finish)
    setTimeout(finish, 4000)
    try { forwarder.send(msg, 53, DNS_FORWARD_TO) } catch { finish() }
  })
  udp.bind(DNS_LISTEN_PORT, '127.0.0.1', () => log(`DNS 就绪：127.0.0.1:${DNS_LISTEN_PORT}（GitHub 域名回最优 IP，其它转发 ${DNS_FORWARD_TO}）`))
  return udp
}

export {
  DNS_SERVERS, RELAY_ALL, GITHUB_SUFFIXES, wanted,
  buildQuery, skipName, parseAnswers, queryOnce, queryDoh, resolveA,
  dnsParseQuestion, dnsBuildResponse, startDnsServer,
}

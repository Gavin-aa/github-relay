#!/usr/bin/env node
/**
 * relay.mjs —— 入口 / 转发编排层
 *
 * 监听 127.0.0.1:443，从 TLS ClientHello 取 SNI，查候选池，按 EWMA/p2c/驱逐选 IP，
 * 错峰对冲建连；拿到 ServerHello 后原样双向转发（不解密、不改字节）。
 *
 * 模块划分（依赖方向单向，无循环 import）：
 *   log.mjs    日志 + JSONL 事件旁路 + --stats 报表
 *   dns.mjs    DNS 编解码 / 解析器 + 本地 53 服务器
 *   pool.mjs   端点池：常量、校验、选点、驱逐、对冲建连、段扫描、吞吐探测
 *   mitm.mjs   ClientHello 解析 + 对阻断域名做本地 MITM
 *   relay.mjs  本文件：只管一条连接的编排（hello → 选池 → 建连 → 双向转发）
 *
 * 用法：
 *   node relay.mjs             前台运行
 *   node relay.mjs --selftest  只做 DNS 自检，不监听
 *   node relay.mjs --stats     读 relay.jsonl，出成功率/延迟分位/失败 TOP5
 *   node relay.mjs --all       连非 GitHub 域名也一起转发（只做直连）
 *
 * 2026-11-26 修的坑（当天"一直连不上"的原因）：
 *   1. 上游 IP 偶尔丢 SYN 黑洞。旧版按缓存顺序串行试，每个 IP 等 8s，
 *      一次浏览里几条连接就卡 8~9s，浏览器判定失败。现改为并发抢连 + 2.5s 预算，
 *      并对失败 IP 降权，坏 IP 自动沉到队尾。
 *   2. 上游连上后立刻被 RST（连接建立成功但握手被掐）。旧版直接把死连接留给客户端，
 *      浏览器只能干等。现改为「首个回包字节之前可重放」：换 IP 重发 ClientHello，
 *      客户端完全无感，直到真的通不了才放弃。
 *
 * 已知无法用本方案解决的（被按 SNI 整条阻断，换 IP / 拆包 / 改写 SNI 都无效，实测过）：
 *   gist.github.com（raw.githubusercontent.com 已由 MITM 缓解）
 */

import net from 'node:net'
import { appendFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

import { log, debug, event, LOG_FILE, enableEvents, printStats } from './log.mjs'
import { resolveA, wanted, startDnsServer, RELAY_ALL } from './dns.mjs'
import {
  BLOCKED_SNI, blockedConfirmed, WARMUP_HOSTS, IDLE_TIMEOUT_MS, MAX_HELLO_BYTES,
  LISTEN_HOST, LISTEN_PORT,
  resolveValidated, refreshEndpoints, poolFor, hedgedConnect, penalize, reward,
  discoverRanges, refreshCommunityIps, probeThroughputAll, scheduleThroughput,
} from './pool.mjs'
import { helloInfo, MITM_HOSTS, ensureMitmServer } from './mitm.mjs'

function handle(socket) {
  socket.setTimeout(IDLE_TIMEOUT_MS)

  /** 未提交前的全部客户端字节（用于换 IP 重放）。 */
  let pending = Buffer.alloc(0)
  let phase = 'hello' // hello -> resolving -> connecting -> pipe
  let upstream = null
  let done = false
  let committed = false
  let wireBuf = null      // 已改写 SNI、可直接发给上游的字节
  let currentHost = ''
  let currentRoute = ''   // 实际建连/校验用的域名（SNI 别名后的）

  const hardClose = () => {
    if (upstream) { try { upstream.destroy() } catch {} upstream = null }
    try { socket.destroy() } catch {}
  }

  const abort = (why) => {
    if (done) return
    done = true
    log(`drop ${socket.remotePort}: ${why}`)
    event('drop', { host: currentHost || null, ip: upstream?.__ip ?? null, ok: false, reason: why })
    hardClose()
  }

  const pushUpstream = (chunk) => {
    if (!upstream || upstream.destroyed) return
    if (!upstream.write(chunk)) {
      socket.pause()
      upstream.once('drain', () => { if (!done && upstream && !upstream.destroyed) socket.resume() })
    }
  }

  const onUpstreamData = (chunk) => {
    if (done) return
    if (!committed) {
      committed = true
      phase = 'pipe'
      pending = Buffer.alloc(0)
      reward(currentRoute, upstream.__ip ?? '')
      debug(`first upstream bytes: ${chunk.length} from ${upstream.__ip}`)
    }
    if (!socket.writable) return abort('client gone')
    if (!socket.write(chunk)) {
      upstream.pause()
      socket.once('drain', () => { if (!done && upstream && !upstream.destroyed) upstream.resume() })
    }
  }

  const onClientData = (chunk) => {
    if (done) return
    if (committed) { debug(`client -> upstream ${chunk.length} bytes`); return pushUpstream(chunk) }

    pending = Buffer.concat([pending, chunk])
    if (pending.length > MAX_HELLO_BYTES) return abort('handshake too large')
    if (phase !== 'hello') return

    const info = helloInfo(pending)
    debug(`client data +${chunk.length} => pending=${pending.length} phase=${phase} info=${info.host ?? info.error ?? 'incomplete'}`)
    if (info.incomplete) return
    if (info.error) return abort(info.error)

    phase = 'resolving'
    socket.pause()
    socket.removeListener('data', onClientData)
    void tunnel(info).catch(error => abort(`tunnel: ${error.message}`))
  }

  /**
   * 建立隧道。首个上行字节到达前，任何一次失败都可以换 IP 重放 ClientHello。
   */
  async function tunnel(info) {
    currentHost = info.host.toLowerCase()
    currentRoute = currentHost
    const isGithub = wanted(currentHost)

    // 一个字节都不能改：TLS 1.3 的 Finished 校验覆盖 ClientHello 本体，
    // 改了 SNI（哪怕只是换长度不同的同名域）客户端会直接 SEC_E_DECRYPT_FAILURE。
    wireBuf = pending

    // SNI 被阻断、但有可用别名的域名：交给 MITM 层（本地终止 TLS → 别名 SNI 连上游）
    if (MITM_HOSTS.has(currentHost)) {
      const server = ensureMitmServer()
      if (server) {
        try { socket.unshift(pending) } catch {}
        socket.pause()
        socket.removeAllListeners('data')
        socket.removeAllListeners('timeout')
        done = true
        server.emit('connection', socket)
        return
      }
    }

    if (blockedConfirmed.has(currentHost)) {
      return abort(`${currentHost} 被网络按 SNI 阻断，需要真正的代理才能访问`)
    }

    const baseIps = isGithub
      ? await resolveValidated(currentRoute, currentHost)
      : await resolveA(currentHost)

    if (!baseIps.length) {
      if (BLOCKED_SNI.has(currentHost)) {
        blockedConfirmed.add(currentHost)
        return abort(`${currentHost} 被网络按 SNI 阻断（换 IP / 拆包 / 改写 SNI 均实测无效），需要真正的代理才能访问`)
      }
      return abort(`no endpoint for ${currentHost}`)
    }

    const pool = isGithub ? poolFor(currentRoute, baseIps) : baseIps

    let conn
    try {
      conn = await hedgedConnect(currentRoute, pool, wireBuf)
    } catch (error) {
      refreshEndpoints(currentRoute, currentHost)
      return abort(`${currentHost}: ${error.message}（候选 ${pool.length} 个）`)
    }
    if (done) { try { conn.socket.destroy() } catch {} ; return }

    // 到这一步已经拿到 ServerHello，等同于「已提交」：
    // 把手上的首块数据交给客户端，之后进入双向转发。
    const up = conn.socket
    up.__ip = conn.ip
    up.setTimeout(IDLE_TIMEOUT_MS)
    upstream = up
    committed = true
    phase = 'pipe'
    pending = Buffer.alloc(0)
    log(`relay ${currentHost} -> ${conn.ip}${conn.ms ? ` (${conn.ms}ms)` : ''}`)
    event('relay', { host: currentHost, ip: conn.ip, ms: conn.ms, ok: true })

    up.on('data', (chunk) => { if (upstream === up) onUpstreamData(chunk) })
    up.on('error', (error) => {
      debug(`upstream error ${error.code ?? error.message} after commit`)
      // 握手后才被重置：多半是这个 IP 被中途掐，降权让下一条连接换 IP
      penalize(currentRoute, up.__ip)
      if (upstream === up) abort(`upstream error: ${error.code ?? error.message}`)
    })
    up.on('close', () => { if (upstream === up) abort('upstream closed') })
    up.on('timeout', () => { if (upstream === up) abort('upstream idle timeout') })

    // finishOk 里为了不丢字节而 pause 了赢家，这里监听挂好之后再放行
    try { up.resume() } catch {}
    debug(`pipe start ${currentHost} -> ${conn.ip} paused=${up.isPaused?.() ?? '?'} firstChunk=${conn.firstChunk?.length ?? 0}B`)
    if (conn.firstChunk?.length && socket.writable) socket.write(conn.firstChunk)
    socket.on('data', onClientData)
    socket.resume()
  }

  socket.on('data', onClientData)
  socket.on('timeout', () => abort('idle timeout'))
  socket.on('error', () => abort('client error'))
  socket.on('end', () => debug('client half closed (end)'))
  socket.on('close', () => {
    debug(`client close committed=${committed} read=${socket.bytesRead} written=${socket.bytesWritten}`)
    if (done) return
    done = true
    hardClose()
  })
}

/* 兼容层：旧自检脚本直接 import './relay.mjs' 取纯函数，这里原样再导出一遍，
   免得拆模块把 _selftest_*.mjs 的调用路径一起改掉。 */
export { helloInfo } from './mitm.mjs'
export {
  pickNext, poolFor, hedgeWidthFor, noteSuccess, noteFailure, getStat, stats, preferred, SEED_IPS,
  hedgedConnect, costOf, isEjected, throughput, validateEndpoint, VALIDATE_RULES, resolveValidated,
} from './pool.mjs'
export { dnsParseQuestion, dnsBuildResponse, buildQuery, parseAnswers, wanted, resolveA } from './dns.mjs'

/* ------------------------------------------------------------------ *
 * 入口（仅在被直接执行时启动；被 import 时只导出函数，便于单测）
 * ------------------------------------------------------------------ */

const runAsScript = Boolean(process.argv[1]) && pathToFileURL(process.argv[1]).href === import.meta.url

if (runAsScript && process.argv.includes('--stats')) {
  // 只读 relay.jsonl 出报表：不启监听、不留定时器，进程写完自然退出
  printStats()
} else if (runAsScript && process.argv.includes('--selftest')) {
  for (const host of ['github.com', 'api.github.com', 'codeload.github.com', 'raw.githubusercontent.com', 'gist.github.com']) {
    const ips = await resolveA(host)
    const note = BLOCKED_SNI.has(host) ? '（该域名被 SNI 阻断，仅诊断用）' : ''
    log(`${host} -> ${ips.length ? ips.join(', ') : 'DNS FAILED'}${note}`)
  }
  process.exit(0)
}

if (runAsScript && !process.argv.includes('--stats')) {
  // 结构化旁路只在本进程是服务时才落盘（被 import / 跑单测时不写，避免污染统计）
  enableEvents(true)
  // 中继是「浏览器能不能上网」的单点，任何未捕获异常都不该让进程退出
  process.on('uncaughtException', (error) => log(`uncaughtException: ${error?.stack ?? error}`))
  process.on('unhandledRejection', (reason) => log(`unhandledRejection: ${reason?.stack ?? reason}`))
  // 正常/主动退出要留痕，否则下次只能看到「进程不见了」却不知道为什么
  process.on('exit', (code) => {
    try { appendFileSync(LOG_FILE, `[${new Date().toISOString()}] process exit code=${code} pid=${process.pid}\n`) } catch {}
  })

  const server = net.createServer({ allowHalfOpen: false }, handle)

  server.on('error', (error) => {
    log(`listen ${LISTEN_HOST}:${LISTEN_PORT} failed: ${error.code ?? error.message}`)
    process.exit(1)
  })

  server.listen(LISTEN_PORT, LISTEN_HOST, () => {
    log(`listening on ${LISTEN_HOST}:${LISTEN_PORT} (relay all: ${RELAY_ALL})`)
    // 预热 + 定期刷新：让握手路径永远命中缓存，而不是每条新连接都等一遍校验
    for (const host of WARMUP_HOSTS) refreshEndpoints(host)
    setInterval(() => { for (const host of WARMUP_HOSTS) refreshEndpoints(host) }, 8 * 60_000)
    // 按段扩池：封锁是按 IP 段生效的，段扫描比堆 IP 更对得上故障模式。
    // 延后 45s 再扫，别和用户刚打开浏览器的那几秒抢带宽。
    setTimeout(() => { void discoverRanges() }, 45_000)
    setInterval(() => { void discoverRanges() }, 10 * 60_000)
    // 社区清单（含 ASN 里查不到的 Azure 前端）20 秒后抓一次，之后每 30 分钟刷新
    setTimeout(() => { void refreshCommunityIps() }, 20_000)
    setInterval(() => { void refreshCommunityIps() }, 30 * 60_000)
    // DNS 层：GitHub 域名统一回 127.0.0.1，替代那 870 行静态 hosts；IP 优选仍留在中继里做
    try { startDnsServer({ mitmHosts: MITM_HOSTS }) } catch (error) { log(`DNS 启动失败：${error.message}`) }
    // 吞吐量探测：clone/tarball 这类大流量按实测速度择优，而不是只看首字节
    // 吞吐探测：带抖动的自我调度，避免每轮所有 IP 同时被探（PCP 里"随机化探测时刻"）
    setTimeout(() => { void probeThroughputAll(); scheduleThroughput() }, 30_000)
  })

  for (const signal of ['SIGINT', 'SIGTERM']) {
    process.on(signal, () => { log(`${signal}: shutting down`); server.close(() => process.exit(0)) })
  }
}

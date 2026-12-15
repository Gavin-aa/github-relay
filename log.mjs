/**
 * log.mjs —— 日志层（被 dns/pool/mitm/relay 四个模块共同依赖，放最底层避免循环 import）
 *
 * 只做一件事：把一行人类可读文本写进 relay.log 并同时打到 stdout。
 * 格式与拆分前逐字节一致（`[ISO-8601] 内容`，文件首字节写 BOM 供记事本识别）。
 *
 * 为什么单独成文件：log() 被每一层调用，若放进 relay.mjs（entry）就会让
 * dns.mjs → relay.mjs → dns.mjs 形成循环 import；ESM 的循环依赖在初始化顺序上会踩 TDZ。
 *
 * 2026-11-28 工程化收尾：新增 relay.jsonl 结构化旁路与 --stats 报表。
 *   · relay.log 的格式与拆分前完全一致，一行都不改（控制台/relayctl.ps1 都在读它）
 *   · 事件旁路默认关闭，只有 entry 调用 enableEvents() 后才落盘，
 *     这样 tests/ 里 import 本模块不会污染线上统计文件
 */

import { appendFileSync, existsSync, readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const HERE = dirname(fileURLToPath(import.meta.url))
const LOG_FILE = join(HERE, 'relay.log')

/* 日志时间戳统一写北京时间（UTC+8）。
   toISOString() 永远是 UTC，所以文件和界面里看上去总比实际早 8 小时。
   这里不依赖机器时区：对 UTC 毫秒加 8 小时，再用 getUTC* 取各字段。 */
function stamp(d = new Date()) {
  const t = new Date(d.getTime() + 8 * 3600 * 1000)
  const p = (n, w = 2) => String(n).padStart(w, '0')
  return `${t.getUTCFullYear()}-${p(t.getUTCMonth() + 1)}-${p(t.getUTCDate())} ` +
    `${p(t.getUTCHours())}:${p(t.getUTCMinutes())}:${p(t.getUTCSeconds())}.${p(t.getUTCMilliseconds(), 3)}`
}

let LOG_BOM_READY = false
function log(line) {
  if (!LOG_BOM_READY) {
    LOG_BOM_READY = true
    try { if (!existsSync(LOG_FILE)) appendFileSync(LOG_FILE, '\uFEFF') } catch {}
  }
  const text = `[${stamp()}] ${line}`
  try { appendFileSync(LOG_FILE, text + '\n') } catch { /* 日志写失败不影响转发 */ }
  process.stdout.write(text + '\n')
}
const DEBUG = Boolean(process.env.RELAY_DEBUG)
function debug(line) { if (DEBUG) log(`debug: ${line}`) }

/* ------------------------------------------------------------------ *
 * 结构化旁路（JSONL）：relay.jsonl
 *   每行一个对象 {ts,kind,host,ip,ms,ok,reason}，与 relay.log 平行写入。
 *   写失败绝不影响转发（全部 try/catch 吞掉）。
 * ------------------------------------------------------------------ */

const JSONL_FILE = join(HERE, 'relay.jsonl')
let EVENTS_ENABLED = false

/** entry 启动时调用；被 import 时（单测）保持关闭，不污染线上统计。 */
function enableEvents(on = true) { EVENTS_ENABLED = on }

/**
 * 记一条结构化事件。字段齐全（缺的留 null），方便 --stats 直接按列聚合。
 * @param {'connect'|'relay'|'drop'|'mitm'|'validate'|'throughput'} kind
 */
function event(kind, fields = {}) {
  if (!EVENTS_ENABLED) return
  const row = {
    ts: new Date().toISOString(),
    kind,
    host: fields.host ?? null,
    ip: fields.ip ?? null,
    ms: Number.isFinite(fields.ms) ? Math.round(fields.ms) : null,
    ok: fields.ok === true,
    reason: fields.reason ?? null,
  }
  try { appendFileSync(JSONL_FILE, JSON.stringify(row) + '\n') } catch { /* 落盘失败不影响转发 */ }
}

/* ------------------------------------------------------------------ *
 * --stats：读 relay.jsonl 出报表（成功率 / 延迟分位 / 失败 TOP5）
 * ------------------------------------------------------------------ */

function percentile(sorted, p) {
  if (!sorted.length) return null
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1))
  return sorted[idx]
}

function topN(counts, n = 5) {
  return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, n)
}

function buildStats(file = JSONL_FILE) {
  let raw = ''
  try { raw = readFileSync(file, 'utf8') } catch { return { error: '读不到 ' + file } }
  const rows = []
  let bad = 0
  for (const line of raw.split(/\r?\n/)) {
    if (!line.trim()) continue
    try {
      const row = JSON.parse(line)
      if (row && typeof row.kind === 'string') rows.push(row)
      else bad += 1
    } catch { bad += 1 }
  }
  if (!rows.length) return { error: file + ' 里没有可用事件（' + bad + ' 行损坏）', rows: 0, bad }

  const span = { from: rows[0].ts, to: rows[rows.length - 1].ts }
  // 成功率按 kind 分组：connect = 每次 IP 建连尝试；relay = 每条客户端连接的最终结果
  const perKind = new Map()
  const failHost = new Map()
  const failIp = new Map()
  const latencies = []
  for (const row of rows) {
    const k = perKind.get(row.kind) ?? { ok: 0, fail: 0 }
    if (row.ok) k.ok += 1
    else {
      k.fail += 1
      if (row.host) failHost.set(row.host, (failHost.get(row.host) ?? 0) + 1)
      if (row.ip) failIp.set(row.ip, (failIp.get(row.ip) ?? 0) + 1)
    }
    perKind.set(row.kind, k)
    if (row.kind === 'connect' && row.ok && Number.isFinite(row.ms)) latencies.push(row.ms)
  }
  latencies.sort((a, b) => a - b)
  return {
    rows: rows.length, bad, span, perKind,
    lat: {
      n: latencies.length,
      p50: percentile(latencies, 50),
      p90: percentile(latencies, 90),
      max: latencies.length ? latencies[latencies.length - 1] : null,
      avg: latencies.length ? Math.round(latencies.reduce((a, b) => a + b, 0) / latencies.length) : null,
    },
    failHost: topN(failHost, 5),
    failIp: topN(failIp, 5),
  }
}

function printStats(file = JSONL_FILE) {
  const s = buildStats(file)
  if (s.error) { process.stdout.write('--stats: ' + s.error + '\n'); return s }
  const pct = (k) => {
    const total = k.ok + k.fail
    return total ? ((k.ok / total) * 100).toFixed(1) + '%（' + k.ok + '/' + total + '）' : '-'
  }
  const out = []
  out.push('relay.jsonl: ' + file)
  out.push('事件 ' + s.rows + ' 条' + (s.bad ? '（损坏 ' + s.bad + ' 行已跳过）' : '') +
    '   时间 ' + s.span.from + ' → ' + s.span.to)
  out.push('')
  out.push('成功率')
  for (const kind of ['relay', 'connect', 'mitm', 'drop', 'validate', 'throughput']) {
    const k = s.perKind.get(kind)
    if (k) out.push('  ' + kind.padEnd(10) + ' ' + pct(k))
  }
  out.push('')
  out.push('建连延迟（connect 成功样本 ' + s.lat.n + ' 条）')
  out.push('  p50 ' + (s.lat.p50 ?? '-') + 'ms   p90 ' + (s.lat.p90 ?? '-') + 'ms   avg ' +
    (s.lat.avg ?? '-') + 'ms   max ' + (s.lat.max ?? '-') + 'ms')
  out.push('')
  out.push('失败 TOP5 · 按域名')
  if (!s.failHost.length) out.push('  （无失败记录）')
  for (const [host, n] of s.failHost) out.push('  ' + String(n).padStart(5) + '  ' + host)
  out.push('失败 TOP5 · 按 IP')
  if (!s.failIp.length) out.push('  （无失败记录）')
  for (const [ip, n] of s.failIp) out.push('  ' + String(n).padStart(5) + '  ' + ip)
  process.stdout.write(out.join('\n') + '\n')
  return s
}

export { log, debug, stamp, HERE, LOG_FILE, JSONL_FILE, event, enableEvents, buildStats, printStats }

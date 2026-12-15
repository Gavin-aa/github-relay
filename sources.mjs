/**
 * sources.mjs —— 候选 IP 扩池：多解析器聚合、DoH 兜底、社区 hosts 清单合并
 *
 * 独立模块，不认识端点池、不读写任何文件、不启动定时器/套接字（全部发生在函数调用之后）。
 * 只做三件事：
 *   1) resolveAll()      并行问多个 UDP 解析器和 DoH，合并同一域名的 A 记录（最便宜的扩池步骤）
 *   2) loadCommunity()   并行抓取多个社区 hosts 清单，合并成 Map<hostname, ip[]>
 *   3) parseHostsText / parseCommunityJson / deriveRanges  纯函数，方便单测与复用
 *
 * 依赖：node:dgram、node:net、全局 fetch（Node >= 20），以及 dns.mjs 的 buildQuery / parseAnswers。
 * 不修改 dns.mjs，也不使用其中未导出的 queryOnce（这里自己管理 socket 与超时）。
 *
 * 超时约定：
 *   · resolveAll 的 timeoutMs 是整次调用的总预算；UDP 单源另有 2.5s 上限，避免一个不通的解析器拖满预算。
 *   · loadCommunity 的 timeoutMs 是每个源的独立预算；所有源并行，一个挂死不会挡住其它源的结果。
 *   · 每个源的结果都经过 Promise.race 式的兜底计时：即使注入的 fetch / 查询函数无视 AbortSignal，
 *     调用也会在预算到点后返回，不会无界等待。计时器在源结算后立即 clearTimeout。
 */

import dgram from 'node:dgram'
import { isIPv4 } from 'node:net'

import { buildQuery, parseAnswers } from './dns.mjs'

/** 默认的 UDP 解析器：国内多家 + 海外两家，不同递归/地域可能给出不同的 GitHub 边缘 IP。 */
const DEFAULT_RESOLVERS = Object.freeze([
  '223.5.5.5',       // 阿里公共 DNS
  '223.6.6.6',       // 阿里备用
  '119.29.29.29',    // DNSPod（腾讯）
  '114.114.114.114', // 114DNS
  '180.76.76.76',    // 百度 DNS
  '8.8.8.8',         // Google（海外）
  '9.9.9.9',         // Quad9（海外）
  '1.1.1.1',         // Cloudflare（海外）
])

/** 默认 DoH：阿里与 DNSPod 的 JSON API（带 accept: application/dns-json）。 */
const DEFAULT_DOH_ENDPOINTS = Object.freeze([
  'https://dns.alidns.com/resolve',
  'https://doh.pub/dns-query',
])

/** 社区清单源。format 决定用哪个解析器：json = hosts.json 二元组，hosts = hosts 文本。 */
const COMMUNITY_SOURCES = Object.freeze([
  Object.freeze({ url: 'https://raw.hellogithub.com/hosts.json', format: 'json' }),
  Object.freeze({ url: 'https://raw.hellogithub.com/hosts', format: 'hosts' }),
  Object.freeze({ url: 'https://gitlab.com/ineo6/hosts/-/raw/master/hosts', format: 'hosts' }),
])

/** UDP 单源默认最多等 2.5s（与 dns.mjs 的 queryOnce 对齐）；总预算更小时以总预算为准。 */
const UDP_ATTEMPT_TIMEOUT_MS = 2500
const DEFAULT_RESOLVE_TIMEOUT_MS = 6000
const DEFAULT_COMMUNITY_TIMEOUT_MS = 8000
const DEFAULT_RANGE_LIMIT = 32

/* ------------------------------------------------------------------ *
 * 通用小工具（纯函数）
 * ------------------------------------------------------------------ */

/** 把超时参数规整成 >=1 的有限毫秒数；非法/缺失时用默认值，Infinity 不允许（禁止无界等待）。 */
function normalizeTimeout(value, fallback) {
  return typeof value === 'number' && Number.isFinite(value) ? Math.max(1, Math.floor(value)) : fallback
}

/** 域名规整：去首尾空白、转小写、去末尾根点；不合法返回 null。 */
function normalizeHost(raw) {
  if (typeof raw !== 'string') return null
  let host = raw.trim().toLowerCase()
  if (host.endsWith('.')) host = host.slice(0, -1)
  if (!host || host.length > 253) return null
  for (const label of host.split('.')) {
    if (!label || label.length > 63) return null
    if (!/^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$/.test(label)) return null
  }
  return host
}

/** 是否与 GitHub 相关：只按题设做大小写无关的子串判断（host 应已规整为小写）。 */
function isGitHubHost(host) {
  return host.includes('github')
}

/** 只接受合法 IPv4 字符串，顺手去掉首尾空白。 */
function cleanIp(value) {
  if (typeof value !== 'string') return null
  const ip = value.trim()
  return isIPv4(ip) ? ip : null
}

/** 往 Map<host, ip[]> 追加 IP，源内/跨源都去重并保持首次出现顺序。 */
function addIp(map, host, ip) {
  const list = map.get(host)
  if (!list) { map.set(host, [ip]); return }
  if (!list.includes(ip)) list.push(ip)
}

/** 规整一个源的返回：只留合法 IPv4，按出现顺序源内去重。 */
function normalizeIps(list) {
  const out = []
  const seen = new Set()
  for (const value of list) {
    const ip = cleanIp(value)
    if (!ip || seen.has(ip)) continue
    seen.add(ip)
    out.push(ip)
  }
  return out
}

/** 把任意异常变成一句可写进 errors/error 的简体中文（超时统一措辞）。 */
function errorText(error, timeoutMs) {
  const name = error && typeof error === 'object' ? error.name : ''
  if (name === 'TimeoutError' || name === 'AbortError') return `超时（${timeoutMs}ms）`
  if (error instanceof Error) {
    const code = error.cause && typeof error.cause === 'object' ? error.cause.code : undefined
    const message = error.message || '未知错误'
    return code && !message.includes(String(code)) ? `${message}（${code}）` : message
  }
  const text = String(error ?? '').trim()
  return text || '未知错误'
}

/**
 * 给一个任务套上硬超时：任务永远以 { ok, value|error } 结算，绝不 reject。
 * 即便任务无视外部 signal 永不 settle，到点也会 resolve，且之后晚到的结果被忽略。
 */
function settleWithTimeout(task, timeoutMs) {
  return new Promise((resolve) => {
    let settled = false
    let timer = null
    const finish = (outcome) => {
      if (settled) return
      settled = true
      if (timer) clearTimeout(timer)
      resolve(outcome)
    }
    timer = setTimeout(() => finish({ ok: false, error: `超时（${timeoutMs}ms）` }), timeoutMs)
    let pending
    try {
      pending = Promise.resolve(task())
    } catch (error) {
      finish({ ok: false, error: errorText(error, timeoutMs) })
      return
    }
    pending.then(
      (value) => finish({ ok: true, value }),
      (error) => finish({ ok: false, error: errorText(error, timeoutMs) }),
    )
  })
}

/** 判断 fetch 响应是否成功；兼容只实现 ok/status 的最小假响应。 */
function isOkResponse(response) {
  if (!response || typeof response !== 'object') return false
  if (response.ok === true) return true
  if (response.ok === undefined && typeof response.status === 'number') {
    return response.status >= 200 && response.status < 300
  }
  return false
}

/* ------------------------------------------------------------------ *
 * 纯函数：社区清单解析与 /24 推导
 * ------------------------------------------------------------------ */

/**
 * 解析 hosts 文本 → Map<host, ip[]>。
 *   · 支持 # 开头的整行注释、行尾注释、空行、CRLF/LF/CR、一行多个域名（空白分隔）
 *   · 只留 IPv4 合法、域名合法且包含 github（大小写无关）的条目；域名统一小写
 *   · 非法行/非法域名跳过，不抛异常；同一 host 的 IP 按首次出现顺序去重
 */
function parseHostsText(text) {
  const map = new Map()
  if (typeof text !== 'string') return map
  for (const rawLine of text.split(/\r\n|\n|\r/)) {
    const hash = rawLine.indexOf('#')
    const line = (hash === -1 ? rawLine : rawLine.slice(0, hash)).trim()
    if (!line) continue
    const tokens = line.split(/\s+/)
    if (tokens.length < 2) continue
    const ip = cleanIp(tokens[0])
    if (!ip) continue // IP 非法则整行跳过，不把后续字段误当 IP
    for (const token of tokens.slice(1)) {
      const host = normalizeHost(token)
      if (!host || !isGitHubHost(host)) continue
      addIp(map, host, ip)
    }
  }
  return map
}

/** 把已解析的 hosts.json 值（二元组数组）收进 Map；畸形条目逐条跳过。 */
function collectCommunityTuples(entries) {
  const map = new Map()
  if (!Array.isArray(entries)) return map
  for (const entry of entries) {
    if (!Array.isArray(entry) || entry.length < 2) continue
    const ip = cleanIp(entry[0])
    const host = normalizeHost(entry[1])
    if (!ip || !host || !isGitHubHost(host)) continue
    addIp(map, host, ip)
  }
  return map
}

/**
 * 解析 hellogithub 的 hosts.json（形如 [["20.27.177.113","github.com"], ...]）→ Map<host, ip[]>。
 *   · 缺字段、字段类型不对、IP/域名非法、非 GitHub 域名的条目逐条跳过
 *   · 文本不是合法 JSON，或 JSON 顶层不是数组 → 空 Map；永不抛异常
 *   · 容错：也接受已经 JSON.parse 过的数组（调用方自己解析时可直接传入）
 */
function parseCommunityJson(text) {
  let data
  if (typeof text === 'string') {
    try {
      data = JSON.parse(text.replace(/^\uFEFF/, ''))
    } catch {
      return new Map()
    }
  } else if (Array.isArray(text)) {
    data = text
  } else {
    return new Map()
  }
  return collectCommunityTuples(data)
}

/**
 * 从一批 IP 推导值得扫描的 /24 段：纯函数。
 *   · 只认 IPv4；非法项跳过；同一 /24 只保留首次出现的那个
 *   · 输出形如 "20.27.177.0/24"；顺序 = 合法输入中网段首次出现的顺序
 *   · limit 为输出段数上限（默认 32）；<=0 返回空数组
 */
function deriveRanges(ips, options = {}) {
  const { limit = DEFAULT_RANGE_LIMIT } = options && typeof options === 'object' ? options : {}
  const cap = typeof limit === 'number' && !Number.isNaN(limit)
    ? (limit === Infinity ? Infinity : Math.max(0, Math.floor(limit)))
    : DEFAULT_RANGE_LIMIT
  const ranges = []
  if (!Array.isArray(ips) || cap <= 0) return ranges
  const seen = new Set()
  for (const ip of ips) {
    if (typeof ip !== 'string' || !isIPv4(ip)) continue
    const [a, b, c] = ip.split('.')
    const cidr = `${a}.${b}.${c}.0/24`
    if (seen.has(cidr)) continue
    seen.add(cidr)
    ranges.push(cidr)
    if (ranges.length >= cap) break
  }
  return ranges
}

/* ------------------------------------------------------------------ *
 * UDP / DoH 单源查询（只在函数被调用时创建 socket / 发请求）
 * ------------------------------------------------------------------ */

/** 向一个 UDP 解析器查 A 记录。成功 resolve(string[])，失败/超时 reject(Error)，并保证关闭 socket。 */
function queryUdpOnce(host, server, timeoutMs) {
  return new Promise((resolve, reject) => {
    const id = Math.floor(Math.random() * 0x10000)
    let query
    try {
      query = buildQuery(host, id)
    } catch (error) {
      reject(error)
      return
    }
    let socket
    try {
      socket = dgram.createSocket('udp4')
    } catch (error) {
      reject(error)
      return
    }
    let done = false
    let timer = null
    const finish = (error, ips) => {
      if (done) return
      done = true
      if (timer) clearTimeout(timer)
      try { socket.close() } catch { /* 已关闭则忽略 */ }
      if (error) reject(error)
      else resolve(ips)
    }
    timer = setTimeout(() => finish(new Error(`UDP 查询超时（${timeoutMs}ms）`)), timeoutMs)
    socket.on('error', (error) => finish(new Error(`UDP 套接字错误：${error.code ?? error.message}`)))
    socket.on('message', (msg) => {
      if (done || !Buffer.isBuffer(msg) || msg.length < 12) return
      if (msg.readUInt16BE(0) !== id) return // 事务 ID 不匹配：不是本次查询的响应，继续等
      const flags = msg.readUInt16BE(2)
      if ((flags & 0x8000) === 0) return // QR=0：是查询不是响应，丢弃
      const rcode = flags & 0x000f
      if (rcode !== 0) { finish(new Error(`DNS 响应码 ${rcode}`)); return }
      let ips
      try {
        ips = parseAnswers(msg)
      } catch (error) {
        finish(error)
        return
      }
      finish(null, ips)
    })
    try {
      socket.send(query, 53, server, (error) => {
        if (error) finish(new Error(`UDP 发送失败：${error.code ?? error.message}`))
      })
    } catch (error) {
      finish(error)
    }
  })
}

/** 向一个 DoH JSON 端点查 A 记录。成功 resolve(string[])，HTTP/解析/超时失败 reject(Error)。 */
async function queryDohOnce(host, endpoint, timeoutMs, fetcher) {
  if (typeof fetcher !== 'function') throw new Error('当前运行时没有可用的 fetch，请注入 fetcher')
  const sep = endpoint.includes('?') ? '&' : '?'
  const url = `${endpoint}${sep}name=${encodeURIComponent(host)}&type=A`
  const response = await fetcher(url, {
    headers: { accept: 'application/dns-json' },
    redirect: 'follow',
    signal: AbortSignal.timeout(timeoutMs),
  })
  if (!isOkResponse(response)) {
    const status = response && typeof response.status === 'number' ? response.status : null
    throw new Error(status ? `HTTP ${status}` : 'DoH 响应无效')
  }
  let data
  try {
    if (typeof response.json === 'function') data = await response.json()
    else if (typeof response.text === 'function') data = JSON.parse(await response.text())
    else throw new Error('DoH 响应不支持读取内容')
  } catch (error) {
    if (error && (error.name === 'TimeoutError' || error.name === 'AbortError')) throw error
    throw new Error('DoH 响应不是有效 JSON')
  }
  const answer = data && typeof data === 'object' ? data.Answer : undefined
  if (answer === undefined || answer === null) return []
  if (!Array.isArray(answer)) throw new Error('DoH Answer 字段不是数组')
  const ips = []
  for (const record of answer) {
    if (!record || record.type !== 1) continue // 只收 A 记录，CNAME/AAAA 等跳过
    const ip = cleanIp(record.data)
    if (ip) ips.push(ip)
  }
  return ips
}

/* ------------------------------------------------------------------ *
 * resolveAll：多解析器 + DoH 并行聚合
 * ------------------------------------------------------------------ */

/**
 * 并行向多个 UDP 解析器 + DoH 查询 A 记录，去重合并。
 *
 * @param {string} host 要解析的域名（大小写无关，末尾根点会被规整掉）
 * @param {object} [options]
 * @param {number} [options.timeoutMs=6000] 整次调用的总预算（毫秒）。UDP 单源最多再等 2.5s。
 * @param {string[]} [options.resolvers=DEFAULT_RESOLVERS] UDP 解析器 IPv4 列表
 * @param {string[]} [options.dohEndpoints=DEFAULT_DOH_ENDPOINTS] DoH JSON 端点列表
 * @param {typeof fetch} [options.fetcher=fetch] 可注入的 fetch（单测用假实现）
 * @param {(host:string, server:string, timeoutMs:number)=>Promise<string[]>} [options.queryUdp]
 *        可注入的 UDP 查询函数（默认走本文件的 queryUdpOnce；单测用假实现，绝不发包）
 * @returns {Promise<{ips: string[], perSource: Record<string, string[]>, errors: string[]}>}
 *   ips：按「resolvers 顺序 → dohEndpoints 顺序」拼接后去重，不按完成先后（并行完成顺序不确定）。
 *   perSource 的键：UDP 为 `udp:<解析器IP>`，DoH 为 `doh:<端点URL>`；失败/无答案的源对应 []。
 *   errors：仅真实失败（超时、网络错误、HTTP 非 2xx、DNS 非 0 响应码等），每条带源前缀。
 */
async function resolveAll(host, options = {}) {
  const opts = options && typeof options === 'object' ? options : {}
  const timeoutMs = normalizeTimeout(opts.timeoutMs, DEFAULT_RESOLVE_TIMEOUT_MS)
  const resolvers = opts.resolvers === undefined ? DEFAULT_RESOLVERS : opts.resolvers
  const dohEndpoints = opts.dohEndpoints === undefined ? DEFAULT_DOH_ENDPOINTS : opts.dohEndpoints
  const fetcher = opts.fetcher === undefined ? globalThis.fetch : opts.fetcher
  const queryUdp = opts.queryUdp === undefined ? queryUdpOnce : opts.queryUdp

  const perSource = {}
  const errors = []
  const name = normalizeHost(host)
  if (!name) return { ips: [], perSource, errors: [`无效域名：${String(host)}`] }

  const jobs = []
  const seenKeys = new Set()
  const addJob = (key, budget, run) => {
    if (seenKeys.has(key)) return // 配置里重复的源只查一次
    seenKeys.add(key)
    jobs.push({ key, budget, run })
  }

  if (Array.isArray(resolvers)) {
    for (const raw of resolvers) {
      if (typeof raw !== 'string') continue
      const server = raw.trim()
      if (!server) continue
      const budget = Math.min(timeoutMs, UDP_ATTEMPT_TIMEOUT_MS)
      addJob(`udp:${server}`, budget, () => queryUdp(name, server, budget))
    }
  }
  if (Array.isArray(dohEndpoints)) {
    for (const raw of dohEndpoints) {
      if (typeof raw !== 'string') continue
      const endpoint = raw.trim()
      if (!endpoint) continue
      addJob(`doh:${endpoint}`, timeoutMs, () => queryDohOnce(name, endpoint, timeoutMs, fetcher))
    }
  }

  const outcomes = await Promise.all(jobs.map((job) => settleWithTimeout(job.run, job.budget)))
  const ips = []
  const seenIps = new Set()
  for (let i = 0; i < jobs.length; i++) {
    const job = jobs[i]
    const outcome = outcomes[i]
    let list = []
    let error = null
    if (!outcome.ok) {
      error = outcome.error
    } else if (!Array.isArray(outcome.value)) {
      error = '查询函数返回值不是数组'
    } else {
      list = normalizeIps(outcome.value)
    }
    perSource[job.key] = list
    if (error) errors.push(`${job.key}: ${error}`)
    for (const ip of list) {
      if (seenIps.has(ip)) continue
      seenIps.add(ip)
      ips.push(ip)
    }
  }
  return { ips, perSource, errors }
}

/* ------------------------------------------------------------------ *
 * loadCommunity：社区 hosts 清单并行抓取 + 合并
 * ------------------------------------------------------------------ */

/** 把注入的 sources 规整成 [{url, format}]；字符串按扩展名推断格式，非法项忽略。 */
function normalizeCommunitySources(sources) {
  const defs = []
  if (!Array.isArray(sources)) return defs
  for (const item of sources) {
    if (typeof item === 'string') {
      const url = item.trim()
      if (!url) continue
      defs.push({ url, format: /\.json(?:$|[?#])/i.test(url) ? 'json' : 'hosts' })
      continue
    }
    if (!item || typeof item !== 'object' || typeof item.url !== 'string') continue
    const url = item.url.trim()
    if (!url) continue
    const format = item.format === undefined
      ? (/\.json(?:$|[?#])/i.test(url) ? 'json' : 'hosts')
      : (item.format === 'json' || item.format === 'hosts-json' ? 'json' : 'hosts')
    defs.push({ url, format })
  }
  return defs
}

/** 抓一个源并解析。返回 Map<host, ip[]>；任何失败都 throw，由外层记进 sources[].error。 */
async function fetchCommunitySource(def, fetcher, timeoutMs) {
  if (typeof fetcher !== 'function') throw new Error('当前运行时没有可用的 fetch，请注入 fetcher')
  const response = await fetcher(def.url, {
    headers: { accept: def.format === 'json' ? 'application/json, text/plain;q=0.9, */*;q=0.1' : 'text/plain, */*;q=0.1' },
    redirect: 'follow',
    signal: AbortSignal.timeout(timeoutMs),
  })
  if (!isOkResponse(response)) {
    const status = response && typeof response.status === 'number' ? response.status : null
    throw new Error(status ? `HTTP ${status}` : '响应无效')
  }
  let raw
  if (typeof response.text === 'function') raw = await response.text()
  else if (typeof response.json === 'function') raw = JSON.stringify(await response.json())
  else throw new Error('响应不支持读取内容')

  if (def.format === 'json') {
    let data
    try {
      data = JSON.parse(raw.replace(/^\uFEFF/, ''))
    } catch {
      throw new Error('JSON 解析失败')
    }
    if (!Array.isArray(data)) throw new Error('JSON 顶层不是数组')
    return collectCommunityTuples(data)
  }
  return parseHostsText(raw)
}

/**
 * 抓取并合并多个社区 IP 清单，返回 Map<hostname, string[]>。
 * 每个源独立超时（默认 8s）、独立失败、并行执行；整体永不 throw，也不写任何文件。
 *
 * @param {object} [options]
 * @param {number} [options.timeoutMs=8000] 每个源各自的超时预算（不是所有源之和）
 * @param {Array<string|{url:string, format?:'json'|'hosts'}>} [options.sources=COMMUNITY_SOURCES]
 * @param {typeof fetch} [options.fetcher=fetch] 可注入的 fetch（单测用假实现）
 * @returns {Promise<{map: Map<string, string[]>, sources: Array<{url: string, ok: boolean, count: number, error: string|null}>}>}
 *   map：只含域名内含 github 的 host（小写）；IP 合法、按源顺序合并并按首次出现去重。
 *   count：该源解析出的有效 host→IP 条数（源内去重，不扣其它源已出现的重复项）。
 *   ok：只表示「HTTP 成功、响应体格式可解析」。格式合法但没有一条有效 GitHub 条目的源是
 *       ok:true、count:0（可能是空清单，也可能是被反爬页/错误页顶替），调用方应按 count 判断贡献。
 */
async function loadCommunity(options = {}) {
  const map = new Map()
  const reports = []
  let timeoutMs = DEFAULT_COMMUNITY_TIMEOUT_MS
  try {
    const opts = options && typeof options === 'object' ? options : {}
    timeoutMs = normalizeTimeout(opts.timeoutMs, DEFAULT_COMMUNITY_TIMEOUT_MS)
    const fetcher = opts.fetcher === undefined ? globalThis.fetch : opts.fetcher
    const defs = normalizeCommunitySources(opts.sources === undefined ? COMMUNITY_SOURCES : opts.sources)
    const outcomes = await Promise.all(
      defs.map((def) => settleWithTimeout(() => fetchCommunitySource(def, fetcher, timeoutMs), timeoutMs)),
    )
    for (let i = 0; i < defs.length; i++) {
      const def = defs[i]
      const outcome = outcomes[i]
      if (!outcome.ok) {
        reports.push({ url: def.url, ok: false, count: 0, error: outcome.error })
        continue
      }
      const part = outcome.value
      let count = 0
      if (part instanceof Map) {
        for (const [host, ips] of part) {
          for (const ip of ips) {
            addIp(map, host, ip)
            count += 1
          }
        }
      }
      reports.push({ url: def.url, ok: true, count, error: null })
    }
  } catch (error) {
    // 兜底：连参数/内部异常也不向调用方抛（正常路径不会走到这里）
    reports.push({ url: '', ok: false, count: 0, error: errorText(error, timeoutMs) })
  }
  return { map, sources: reports }
}

export {
  DEFAULT_RESOLVERS, DEFAULT_DOH_ENDPOINTS, COMMUNITY_SOURCES,
  resolveAll, loadCommunity, parseHostsText, parseCommunityJson, deriveRanges,
}

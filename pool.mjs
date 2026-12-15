/**
 * pool.mjs —— 端点池（本项目的"大脑"）
 *
 * 职责：
 *   · 候选来源：静态种子表 + TLS 实测校验缓存 + 段扫描 + 社区清单 + DNS
 *   · 选点：Finagle Peak-EWMA + p2c（成本 = 延迟 × 在途数），下载类域名再按吞吐惩罚
 *   · 淘汰：Envoy 式异常点驱逐（连续失败 2 次起，10s 起翻倍，封顶 60s）
 *   · 建连：Happy Eyeballs 式错峰对冲（300ms 加一路，判据是"收到 ServerHello"）
 *   · 后台任务：段扫描 / 社区清单刷新 / 吞吐探测
 *
 * 依赖：log.mjs（日志）、dns.mjs（resolveA）、sources.mjs（多解析器/社区清单/段推导）、
 * health.mjs（健康打分）。不依赖 relay.mjs（entry），也不依赖
 * mitm.mjs —— 依赖方向单向，不会形成循环 import。
 */

import net from 'node:net'
import tls from 'node:tls'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

import { log, debug, event, HERE } from './log.mjs'
import { resolveA } from './dns.mjs'
import { resolveAll, loadCommunity as loadCommunitySources, deriveRanges } from './sources.mjs'
import { recordOutcome, rankCandidates, classify, ageOf, scoreOf, snapshot } from './health.mjs'

const LISTEN_HOST = '127.0.0.1'
const LISTEN_PORT = 443
const UPSTREAM_PORT = 443
const IDLE_TIMEOUT_MS = 120_000
const MAX_HELLO_BYTES = 64 * 1024

/**
 * 被按 SNI 整条阻断的域名。实测：换 IP、并发、拆包、改写 SNI 全部无效，
 * 只有真正的代理能救。这里保留清单，用于给出明确的一行日志并立刻断开，
 * 避免浏览器把 20 秒耗在等超时上。
 */
const BLOCKED_SNI = new Set(['raw.githubusercontent.com', 'gist.github.com'])
/** 运行时确认过「一个候选都不通」的被阻断域名，之后直接秒失败，不再每次等校验。 */
const blockedConfirmed = new Set()

/** 启动时预热、之后每 8 分钟刷新的域名（浏览器一打开就要连的那几个）。 */
const WARMUP_HOSTS = [
  'github.com',
  'api.github.com',
  'codeload.github.com',
  'objects.githubusercontent.com',
  'avatars.githubusercontent.com',
  'github.githubassets.com',
  // release 资产下载走这组边缘：不预热的话，池子里全是没实测过的种子，
  // p2c 只能靠随机抽，抽到被限速/被黑洞的那批就整条连接失败。
  'release-assets.githubusercontent.com',
]

/**
 * 已验证端点缓存。DNS 对 github.com 的回答是污染的（同一域名每次给不同 IP，
 * 有些是 Fastly 的边缘节点，握手后返回 "unknown domain"），所以候选 IP 必须
 * 用 TLS 证书校验过才算数：能对 servername 出示合法证书，才证明它在服务这个域名。
 */
const IP_CACHE_FILE = join(HERE, 'relay-ips.json')
/**
 * 已知可用的 GitHub 端点，作为污染环境下的种子（候选，仍需实测）。
 * 20.x 是新加坡/亚洲边缘，140.82.x 是美国边缘 —— 实测这两批会被**分别**封锁：
 * 11:31 时 20.x 大面积 SYN 黑洞，而 140.82.x 全部 200；所以两批都要留在池子里，
 * 否则一被封就整站不通（这正是「刚上传完仓库，浏览器就打不开」的现场）。
 */
const SEED_IPS = {
  'github.com': [
    // 社区清单（maxiaof/github-hosts，2026-11-26 更新）里实测 578ms 的一台，
    // 注意它在 172.139.x，**不在** GitHub 的 AS36459 公告里，靠 ASN 枚举永远发现不了。
    '172.139.64.112',
    '140.82.112.3', '140.82.113.3', '140.82.114.3', '140.82.114.4', '140.82.116.3', '140.82.121.3',
    '140.82.112.4', '140.82.113.4',
    '20.205.243.166', '20.6.7.17', '20.200.245.247', '20.27.177.113',
  ],
  'api.github.com': ['20.29.134.17', '140.82.114.6', '140.82.112.5', '140.82.113.5', '140.82.112.6', '20.205.243.168', '20.200.245.245'],
  'codeload.github.com': ['140.82.113.9', '140.82.112.9', '20.205.243.165', '57.155.223.241'],
  // release 大文件走这组边缘。实测 .133 那批会被黑洞，而 .154 这批能正常出 1.5~1.8MB/s；
  // DNS 只给 .133，所以必须手工补 .154，否则 release 资产直接下不动。
  'release-assets.githubusercontent.com': [
    '185.199.111.154', '185.199.108.154', '185.199.109.154', '185.199.110.154',
    '185.199.111.133', '185.199.108.133',
  ],
  'gist.github.com': ['140.82.113.3', '20.205.243.166', '20.205.243.168'],
  // raw 真名被 SNI 阻断，只能走 MITM + 别名 SNI。以前这里没种子：池子全靠 11-26 的旧缓存
  // （只剩 1 个 IP），乘以 2 个别名 = 2 组，那对组合一被 RST 整个 raw 就全灭
  // （15:23 实测连续 6/6 失败，日志「已试 2/2 组」）。和 objects/avatars 同一个 Fastly 边缘组。
  'raw.githubusercontent.com': ['185.199.108.133', '185.199.109.133', '185.199.110.133', '185.199.111.133'],
  'objects.githubusercontent.com': ['185.199.108.133', '185.199.109.133'],
  'avatars.githubusercontent.com': ['185.199.108.133', '185.199.109.133'],
  'github.githubassets.com': ['185.199.108.215', '185.199.111.215'],
}

/**
 * 每个域名的「算它活着」判据。只做 TLS 握手不够：实测存在握手成功、
 * 但拿不到 HTTP 响应的 IP（表现为浏览器 err_connection_reset），
 * 也有 SNI 对、但 vhost 不对的 IP（codeload 在 github.com 边缘上只回 301）。
 */
const VALIDATE_RULES = {
  'github.com': { path: '/', ok: s => s === 200 || s === 301 || s === 403 },
  'www.github.com': { path: '/', ok: s => s === 200 || s === 301 || s === 403 },
  'api.github.com': { path: '/', ok: s => s === 200 || s === 401 || s === 403 },
  'codeload.github.com': { path: '/git/git/tar.gz/refs/tags/v2.43.0', ok: s => s === 200 },
  'docs.github.com': { path: '/', ok: s => s >= 200 && s < 400 },
  // release 资产的 URL 必须带签名，无签名的 GET / 一律 4xx（403/404），
  // 所以 4xx 就是"这台边缘活着"。别改成 200：那会把所有能用的边缘判死。
  'release-assets.githubusercontent.com': { path: '/', ok: s => s === 200 || s === 206 || (s >= 400 && s < 500) },
}
const DEFAULT_RULE = { path: '/', ok: s => s >= 200 && s < 500 }

let validatedCache = {}
try { validatedCache = JSON.parse(readFileSync(IP_CACHE_FILE, 'utf8')) } catch { /* 首次运行 */ }

/**
 * 曾经成功过的端点（跨重启保留）。
 *
 * 为什么需要它：validatedCache 只存「最近一次校验通过的那几个」。实测过一次坏窗口里
 * 校验结果是 1/14 valid，缓存就被冲成 1 个 IP，进程一重启，其余 13 个明明能用过的
 * IP 全被忘了 —— 而其中往往就有当时唯一活着的那台（现场：只剩 4.149.173.80 能用，
 * 但它不在池子里，于是全灭）。所以「用过且成功过」这件事必须单独记，且不受校验结果覆盖。
 */
const KNOWN_GOOD_FILE = join(HERE, 'relay-known.json')
const KNOWN_GOOD_MAX_PER_HOST = 40
let knownGood = {}
try { knownGood = JSON.parse(readFileSync(KNOWN_GOOD_FILE, 'utf8')) } catch { /* 首次运行 */ }
let knownDirty = false
let knownSaveTimer = null

function scheduleKnownSave() {
  knownDirty = true
  if (knownSaveTimer) return
  knownSaveTimer = setTimeout(() => {
    knownSaveTimer = null
    if (!knownDirty) return
    knownDirty = false
    try { writeFileSync(KNOWN_GOOD_FILE, JSON.stringify(knownGood, null, 2)) } catch { /* 写失败不影响转发 */ }
  }, 10_000)
  if (typeof knownSaveTimer.unref === 'function') knownSaveTimer.unref()
}

function noteKnownGood(host, ip) {
  const key = String(host).toLowerCase()
  const bucket = knownGood[key] ?? {}
  bucket[ip] = { at: Date.now(), n: (bucket[ip]?.n ?? 0) + 1 }
  const kept = Object.entries(bucket).sort((a, b) => b[1].at - a[1].at).slice(0, KNOWN_GOOD_MAX_PER_HOST)
  knownGood[key] = Object.fromEntries(kept)
  scheduleKnownSave()
}

/** 某域名曾经成功过的端点（最近成功过的在前） */
function knownGoodIps(host) {
  const bucket = knownGood[String(host).toLowerCase()]
  if (!bucket) return []
  return Object.entries(bucket).sort((a, b) => b[1].at - a[1].at).map(([ip]) => ip)
}

function saveCache() {
  try { writeFileSync(IP_CACHE_FILE, JSON.stringify(validatedCache, null, 2)) } catch { /* 缓存写失败不影响转发 */ }
}

/**
 * 验证某个 IP 是否真在服务该域名：发一次真实 HTTPS 请求，
 * 拿到符合该域名预期的 HTTP 状态才算活；成功返回耗时（毫秒），失败返回 null。
 * 只做 TLS 握手会放过「握手成功但随后被 RST / vhost 不对」的 IP。
 */
function validateEndpoint(host, ip) {
  return new Promise((resolve) => {
    const rule = VALIDATE_RULES[host] ?? DEFAULT_RULE
    const started = Date.now()
    let done = false
    let socket
    const finish = (result) => {
      if (done) return
      done = true
      try { socket?.destroy() } catch {}
      resolve(result)
    }
    socket = tls.connect({ host: ip, port: UPSTREAM_PORT, servername: host, timeout: 3000 }, () => {
      socket.write(`GET ${rule.path} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: github-relay-check\r\nAccept: */*\r\nConnection: close\r\n\r\n`)
    })
    let buf = Buffer.alloc(0)
    socket.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk])
      const head = buf.toString('latin1', 0, Math.min(buf.length, 300))
      const match = head.match(/^HTTP\/1\.[01] (\d{3})/)
      if (!match) return
      const status = Number(match[1])
      if (rule.ok(status)) finish(Date.now() - started)
      else finish(null)
    })
    socket.on('error', () => finish(null))
    socket.on('timeout', () => finish(null))
    socket.on('close', () => finish(null))
  })
}

/* 社区维护的 GitHub IP 清单（GitHub520，无需访问 GitHub 即可取到） */
let communityMap = null
let communityPromise = null

/**
 * 社区清单：原来是单个 hellogithub hosts.json，现在合并 sources.mjs 的三个源
 * （hellogithub 的 json + hosts 文本、GitLab 的 ineo6/hosts 镜像），任一源失败不影响其它。
 * 这些 IP 只是"待测候选"，必须过 validateEndpoint 才能进池。
 */
async function loadCommunity() {
  try {
    const { map, sources } = await loadCommunitySources({ timeoutMs: 10_000 })
    const useful = sources.filter(s => s.ok && s.count > 0)
    log(`community list loaded: ${map.size} hosts（${useful.length}/${sources.length} 源有效）`)
    for (const s of sources) {
      if (!s.ok || s.count === 0) log(`community 源无贡献：${s.url} ${s.error ?? 'count=0'}`)
    }
    return map
  } catch (error) {
    log(`community list unavailable: ${error.message}`)
    return new Map()
  }
}

/** 单飞：预热会并发拉起多个域名的校验，绝不能各抓一遍社区清单。 */
function ensureCommunity() {
  if (communityMap) return Promise.resolve(communityMap)
  if (!communityPromise) {
    communityPromise = loadCommunity().then((map) => { communityMap = map; return map })
  }
  return communityPromise
}

/**
 * 校验并刷新端点清单。绝不让握手等它：
 *   - 有缓存（哪怕过期）就先拿旧的用，同时在后台单飞刷新；
 *   - 只有完全没有缓存时才阻塞等待，且同一域名只跑一份校验。
 * 浏览器对首次字节的耐心只有几秒（实测 Chrome 0.5s 就放弃），
 * 旧版让每条新连接都各等一遍 6 秒校验，浏览器必然全红。
 */
const inflight = new Map()

async function validateAndStore(host, originalHost) {
  const key = host.toLowerCase()
  const community = await ensureCommunity()

  // 多解析器 + DoH 一起问：不同递归/地域返回的边缘 IP 往往不一样，这是扩池最便宜的一步。
  // 只等 4s，超时就当没解析出东西（绝不能把浏览器握手卡在这里）。
  const resolved = await resolveAll(key, { timeoutMs: 4000 }).catch(error => {
    log(`多解析器失败 ${key}：${error.message}`)
    return { ips: [], errors: [] }
  })
  const fromDns = resolved.ips ?? []
  const candidates = [...new Set([
    ...(SEED_IPS[key] ?? []),
    ...(community.get(key) ?? []),
    ...(originalHost ? (community.get(originalHost.toLowerCase()) ?? []) : []),
    ...fromDns,
  ])]
  if (!candidates.length) return []

  // 并行实测所有候选，谁握手成功且最快就用谁。
  const results = await Promise.all(candidates.map(async ip => ({ ip, ms: await validateEndpoint(key, ip) })))
  const valid = results.filter(r => r.ms !== null).sort((a, b) => a.ms - b.ms)
  if (!valid.length) {
    log(`no working endpoint for ${host} (tried ${candidates.join(', ')})`)
    event('validate', { host: key, ok: false, reason: `0/${candidates.length} valid` })
    // 关键是别把还能用的旧清单冲掉
    return validatedCache[key]?.ips ?? []
  }
  const ips = valid.map(r => r.ip)
  // 校验阶段本来就量到了每个端点的真实首字节延迟，直接拿来当 EWMA 的初始样本。
  // 不这么做的话，所有"还没被用过"的端点成本都是同一个中间值 400，p2c 等于随机抽签：
  // 抽到"回包 600ms 且传不动"的美国边缘（实测 140.82.112/113/114.x 单页 7.5~20s）
  // 就会握手成功然后卡死，客户端等到超时。实测同一时刻 20.200.245.247 只要 1.1s。
  for (const r of valid.slice(0, 8)) {
    const entry = getStat(key, r.ip)
    if (entry.samples === 0) {
      entry.ewma = r.ms
      entry.samples = 1
      entry.lastOk = Date.now()
    }
  }
  preferred.set(key, { ip: ips[0], at: Date.now() })
  validatedCache[key] = { ips, verified: valid[0].ip, ms: valid[0].ms, at: Date.now() }
  saveCache()
  log(`endpoint ${host} -> ${valid[0].ip} (${valid[0].ms}ms, ${valid.length}/${candidates.length} valid)`)
  event('validate', {
    host: key, ip: valid[0].ip, ms: valid[0].ms, ok: true,
    reason: `${valid.length}/${candidates.length} valid`,
  })
  return ips
}

function startValidation(host, originalHost) {
  const key = host.toLowerCase()
  const existing = inflight.get(key)
  if (existing) return existing
  const promise = validateAndStore(host, originalHost)
    .catch((error) => {
      log(`validation failed for ${host}: ${error.message}`)
      return validatedCache[key]?.ips ?? []
    })
    .finally(() => { inflight.delete(key) })
  inflight.set(key, promise)
  return promise
}

/** 后台刷新（不阻塞任何握手）。 */
function refreshEndpoints(host, originalHost = null) {
  void startValidation(host, originalHost)
}

async function resolveValidated(host, originalHost = null) {
  const key = host.toLowerCase()
  const hit = validatedCache[key]
  const hasUsable = Array.isArray(hit?.ips) && hit.ips.length > 0

  if (hasUsable) {
    if (Date.now() - hit.at > 15 * 60_000) refreshEndpoints(host, originalHost)
    return hit.ips
  }
  return startValidation(host, originalHost)
}

/* ------------------------------------------------------------------ *
 * 端点选择
 *   评分：Finagle 的 Peak-EWMA + p2c（成本 = 延迟 × 在途数）
 *   淘汰：Envoy 式异常点驱逐（连续失败按 20s 起翻倍，上限 10 分钟）
 *   建连：Happy Eyeballs 式错峰对冲（判据从「TCP 连上」换成「收到 ServerHello」）
 * ------------------------------------------------------------------ */

/**
 * 每个 (host, ip) 的运行状态：
 *   ewma         指数加权延迟（成功样本，越小越好）
 *   pending      正在使用的连接数（p2c 成本 = ewma × (1 + pending)）
 *   fails        连续失败次数
 *   ejectedUntil 异常点驱逐截止时间
 */
const stats = new Map()
/** 吞吐量实测（只对下载类域名做）：`host|ip` -> { bps, at } */
const throughput = new Map()
/** 需要按吞吐量择优的域名（clone / tarball 这类大流量） */
const THROUGHPUT_HOSTS = ['codeload.github.com', 'release-assets.githubusercontent.com']
/** 每个域名最近一次真正成功的端点（快路径：先试它，避免每次都在多个 IP 之间抽签） */
const preferred = new Map() // host -> { ip, at }
const EJECT_BASE_MS = 10_000
const EJECT_MAX_MS = 60_000

function statKey(host, ip) { return `${host}|${ip}` }

function getStat(host, ip) {
  const key = statKey(host, ip)
  let entry = stats.get(key)
  if (!entry) {
    entry = { ewma: 0, samples: 0, pending: 0, fails: 0, ejectedUntil: 0, lastOk: 0 }
    stats.set(key, entry)
  }
  return entry
}

function noteSuccess(host, ip, ms) {
  const entry = getStat(host, ip)
  entry.ewma = entry.samples === 0 ? ms : entry.ewma * 0.7 + ms * 0.3
  entry.samples += 1
  entry.fails = 0
  entry.ejectedUntil = 0
  entry.lastOk = Date.now()
  noteKnownGood(host, ip)
  preferred.set(host, { ip, at: Date.now() })
}

function noteFailure(host, ip) {
  const entry = getStat(host, ip)
  entry.fails += 1
  if (entry.fails >= 2) {
    entry.ejectedUntil = Date.now() + Math.min(EJECT_MAX_MS, EJECT_BASE_MS * 2 ** (entry.fails - 2))
  }
  if (preferred.get(host)?.ip === ip) preferred.delete(host)
}

function isEjected(host, ip) {
  return (stats.get(statKey(host, ip))?.ejectedUntil ?? 0) > Date.now()
}

/** p2c 成本：延迟 × 在途连接数；没测过的给中间值，保留被抽中的机会（探索） */
function costOf(host, ip) {
  const entry = stats.get(statKey(host, ip))
  let base
  if (!entry || entry.samples === 0) base = 400
  else base = entry.ewma * (1 + entry.pending)
  // 下载类域名额外按吞吐惩罚：实测同一域名不同 IP 差 140 倍（3.7MB/s vs 26KB/s），
  // 只按首字节延迟挑会挑到"响应快但传得慢"的边缘。
  const speed = throughput.get(statKey(host, ip))
  if (speed && speed.bps > 0 && Date.now() - speed.at < 30 * 60_000) {
    const ratio = Math.max(0.02, Math.min(1, speed.bps / 3_000_000))
    base *= 1 / ratio
  }
  return base
}

/** 挑下一个候选：上次成功的优先；否则随机取两个挑成本低的（p2c） */
function pickNext(host, pool, tried) {
  const usable = pool.filter(ip => !tried.has(ip) && !isEjected(host, ip))
  if (!usable.length) return pool.find(ip => !tried.has(ip)) ?? null

  const best = preferred.get(host)
  if (best && usable.includes(best.ip) && Date.now() - best.at < 10 * 60_000) {
    // 不能无条件钉住"上次成功那台"：实测会被钉在 489ms 的机器上，而池子里有 200ms 的。
    // 只有当它不比最快候选慢 30% 以上时才走快路径，否则重新用 p2c 挑。
    const fastest = Math.min(...usable.map(ip => costOf(host, ip)))
    if (costOf(host, best.ip) <= fastest * 1.3) return best.ip
  }

  if (usable.length === 1) return usable[0]

  const first = usable[Math.floor(Math.random() * usable.length)]
  const second = usable[Math.floor(Math.random() * usable.length)]
  if (first === second) return first
  return costOf(host, first) <= costOf(host, second) ? first : second
}

/**
 * 错峰对冲建连：先放一路，HEDGE_DELAY_MS 内没拿到 ServerHello 再放一路到别的 IP。
 * 名额按池子大小自适应（3~6 路）；谁先回 ServerHello 就用谁，其余立即销毁。
 * 相比「一上来并发 4 路」，正常情况只开 1 路，坏 IP 才逐步加码。
 */
const HEDGE_DELAY_MS = 300
/** 健康边缘 200~400ms 必回 ServerHello；超过这个时间还没开口的，直接判死换路，避免它拖到几秒后才回包胜出。 */
const HEDGE_STALE_MS = 1600
const HEDGE_BUDGET_MS = 4500

function hedgedConnect(host, pool, payload) {
  return new Promise((resolve, reject) => {
    const maxAttempts = hedgeWidthFor(pool.length)
    const tried = new Set()
    const live = new Set()
    let settled = false
    let launched = 0
    let hedgeTimer = null

    const budgetTimer = setTimeout(() => finishFail(), HEDGE_BUDGET_MS)

    function clearTimers() {
      if (hedgeTimer) clearTimeout(hedgeTimer)
      clearTimeout(budgetTimer)
    }

    /** 放弃一次尝试：回收 pending、记失败、必要时补一路 */
    function dropAttempt(rec) {
      const entry = getStat(host, rec.ip)
      entry.pending = Math.max(0, entry.pending - 1)
      live.delete(rec)
      try { rec.socket.destroy() } catch {}
    }

    function finishFail() {
      if (settled) return
      settled = true
      clearTimers()
      // 预算耗尽时还在途的这几路，是"TCP 连上了但整段时间一个字节都不回"的典型坏端点
      // （线上就是 curl: (35) schannel: failed to receive handshake 的那种 IP）。
      // 旧版只 dropAttempt 不记失败，等于每次都在同一个坑里重新踩一遍。
      for (const rec of live) {
        noteFailure(host, rec.ip)
        event('connect', { host, ip: rec.ip, ms: Date.now() - rec.startedAt, ok: false, reason: 'budget' })
        dropAttempt(rec)
      }
      live.clear()
      debug(`hedge all-fail ${host}: tried=${[...tried].join(',')} pool=${pool.length} maxAttempts=${maxAttempts}`)
      // 全灭时**不再无条件清空驱逐记录**。旧版这里把整池 fails/ejectedUntil 归零，
      // 于是刚被证明是坏的 IP 在下一条连接里又被抽中，日志 12:29~12:32 那种
      // 「连续几十分钟 all upstream attempts failed」就是它自我复现出来的。
      // 只有当整池都试过（说明是链路级封锁，而非个别 IP 坏）才把失败计数减半，
      // 让好 IP 不被一次坏窗口长期关在门外；驱逐本身有 10~60s TTL，会自己恢复。
      if (tried.size >= pool.length) {
        for (const ip of pool) {
          const entry = stats.get(statKey(host, ip))
          if (entry?.fails > 0) {
            entry.fails -= 1
            entry.ejectedUntil = entry.fails >= 2
              ? Date.now() + Math.min(EJECT_MAX_MS, EJECT_BASE_MS * 2 ** (entry.fails - 2))
              : 0
          }
        }
      }
      reject(new Error(`all upstream attempts failed (${tried.size} tried of ${pool.length})`))
    }

    function finishOk(rec, firstChunk, ms) {
      if (settled) { try { rec.socket.destroy() } catch {} ; return }
      settled = true
      clearTimers()
      debug(`hedge win ${host} -> ${rec.ip} ${ms}ms firstChunk=${firstChunk?.length ?? 0}B`)
      event('connect', { host, ip: rec.ip, ms, ok: true })
      // 先把赢家静音：从 resolve 到 tunnel() 重新挂上 data 监听之间，socket 仍处于流动模式，
      // 这期间到达的字节会直接蒸发（TLS 记录丢一段 = 客户端 SEC_E_DECRYPT_FAILURE）。
      // pause 之后字节留在内核/流缓冲里，tunnel() 里 resume 再吐出来。
      try { rec.socket.pause() } catch {}
      // 落选的几路必须回收 pending，否则它们的成本被永久抬高（曾经因此再也抽不到它们）
      for (const other of live) {
        if (other === rec) continue
        dropAttempt(other)
      }
      live.clear()
      const winnerEntry = getStat(host, rec.ip)
      winnerEntry.pending = Math.max(0, winnerEntry.pending - 1)
      resolve({ socket: rec.socket, ip: rec.ip, firstChunk, ms })
    }

    function launch() {
      if (settled) return
      hedgeTimer = null

      // 把已经沉默太久的在途尝试剪掉：它即使几秒后才回包，也不该拖慢这次握手。
      // 剪掉的这一路同样要记失败，否则「连上但不吭声」的 IP 永远学不到坏。
      for (const rec of [...live]) {
        if (Date.now() - rec.startedAt > HEDGE_STALE_MS) {
          debug(`hedge stale-cut ${host} -> ${rec.ip} ${Date.now() - rec.startedAt}ms 无 ServerHello`)
          event('connect', { host, ip: rec.ip, ms: Date.now() - rec.startedAt, ok: false, reason: 'stale' })
          noteFailure(host, rec.ip)
          dropAttempt(rec)
        }
      }

      const ip = pickNext(host, pool, tried)
      if (!ip) { if (!live.size) finishFail(); return }

      tried.add(ip)
      launched += 1
      const entry = getStat(host, ip)
      entry.pending += 1
      const startedAt = Date.now()
      const socket = net.createConnection({ host: ip, port: UPSTREAM_PORT })
      const rec = { ip, socket, startedAt }
      live.add(rec)

      socket.on('error', () => {}) // 落选/迟到错误必须有人接，否则会打死进程
      debug(`hedge launch #${launched} ${host} -> ${ip}（pool=${pool.length} maxAttempts=${maxAttempts}）`)

      const onFail = (why = 'unknown') => {
        if (settled || !live.has(rec)) return
        debug(`hedge attempt fail #${ip} ${host} after ${Date.now() - startedAt}ms reason=${why}`)
        event('connect', { host, ip, ms: Date.now() - startedAt, ok: false, reason: why })
        dropAttempt(rec)
        noteFailure(host, ip)
        // 这一路废了：还有名额就立刻补一路，否则等其它在途的结果
        if (!live.size) { if (launched < maxAttempts) launch(); else finishFail() }
        else if (launched < maxAttempts && !hedgeTimer) hedgeTimer = setTimeout(launch, 50)
      }

      socket.once('connect', () => {
        if (settled) { try { socket.destroy() } catch {} ; return }
        socket.write(payload)
      })
      socket.once('data', (chunk) => {
        if (settled) return
        const ms = Date.now() - startedAt
        noteSuccess(host, ip, ms)
        finishOk(rec, chunk, ms)
      })
      socket.once('error', (error) => onFail(error?.code ?? error?.message ?? 'error'))
      socket.once('close', () => onFail('closed-before-serverhello'))

      if (launched < maxAttempts) hedgeTimer = setTimeout(launch, HEDGE_DELAY_MS)
    }

    launch()
  })
}

/* ------------------------------------------------------------------ *
 * 分级抢连（health.mjs 打分驱动）
 *
 * 与 hedgedConnect 的区别：hedgedConnect 是「按 300ms 错峰一个一个加」，
 * 池子比预算大时后面的候选永远轮不到。这里改成按健康分排序后**分级全并发**：
 * 第一级只放 3 路（健康分最高的 3 个），一级一级往下掉。
 * 正常情况第一级就中，一条连接只发 3 个 SYN（旧算法最多 16 个）。
 * ------------------------------------------------------------------ */

/** 同时在途的上游尝试上限：防止浏览器一开页就喷出几百个 SYN（自己触发 QoS） */
const MAX_INFLIGHT = Number(process.env.RELAY_MAX_INFLIGHT ?? 24)
let attemptInflight = 0

/** 每一级给多长预算；总预算 ≈ 3.9s，比旧版 4.5s 更短 */
const TIER_BUDGET_MS = [900, 1500, 1600]
/** 整条连接最多愿意花在"找端点"上的时间；最后一层会吃掉它的剩余量 */
const TIER_TOTAL_BUDGET_MS = Number(process.env.RELAY_TIER_TOTAL_MS ?? 3900)
/** 最后一层至少给这么久，否则等于没试 */
const TIER_MIN_BUDGET_MS = 800
/** 每一级取几个候选（池子小的时候自动缩短） */
const TIER_SIZE = [3, 6, 8]
/** 在途过多时改成小步推进：覆盖全部候选，只是同时只开更少的连接 */
const OVERLOAD_TIER_SIZE = [2, 3]

/** 这一路尝试结束（无论胜负都回落在途计数） */
function releaseAttempt(host, rec, ok, now, reasons) {
  const entry = getStat(host, rec.ip)
  entry.pending = Math.max(0, entry.pending - 1)
  attemptInflight = Math.max(0, attemptInflight - 1)
  if (ok) { noteSuccess(host, rec.ip, Date.now() - rec.startedAt) }
  else { noteFailure(host, rec.ip) }
  recordOutcome(host, rec.ip, ok, now, ok ? Date.now() - rec.startedAt : 0)
}

/**
 * 同一级内全并发抢连：谁先回 ServerHello 用谁，其余立刻销毁并记失败。
 * 语义与 hedgedConnect 一致（成功带出 firstChunk，失败 reject），只是不再错峰。
 */
function raceConnect(host, ips, payload, budgetMs) {
  return new Promise((resolve, reject) => {
    if (!ips.length) { reject(new Error('race: empty candidate set')); return }
    const live = new Set()
    let settled = false

    const timer = setTimeout(() => finishFail(`race budget ${budgetMs}ms`), budgetMs)

    const finishOk = (rec, chunk) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      const now = Date.now()
      releaseAttempt(host, rec, true, now)
      const ms = now - rec.startedAt
      // 落选的那几路：回收 pending、记失败、立刻销毁（否则白占连接数）
      for (const other of live) {
        if (other === rec) continue
        releaseAttempt(host, other, false, now)
        try { other.socket.destroy() } catch {}
      }
      live.clear()
      try { rec.socket.pause() } catch {}
      resolve({ socket: rec.socket, ip: rec.ip, ms, firstChunk: chunk })
    }

    const finishFail = (why) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      const now = Date.now()
      for (const rec of live) {
        releaseAttempt(host, rec, false, now)
        event('connect', { host, ip: rec.ip, ms: now - rec.startedAt, ok: false, reason: why })
        try { rec.socket.destroy() } catch {}
      }
      live.clear()
      reject(new Error(why))
    }

    /** 单路自己死了（连上被 RST / 连不上）：不影响同级的其它路 */
    const oneDied = (rec, why) => {
      if (settled || !live.has(rec)) return
      live.delete(rec)
      releaseAttempt(host, rec, false, Date.now())
      event('connect', { host, ip: rec.ip, ms: Date.now() - rec.startedAt, ok: false, reason: why })
      try { rec.socket.destroy() } catch {}
      if (!live.size) finishFail('all candidates died')
    }

    for (const ip of ips) {
      const entry = getStat(host, ip)
      entry.pending += 1
      attemptInflight += 1
      const rec = { ip, startedAt: Date.now(), socket: null }
      const socket = net.createConnection({ host: ip, port: UPSTREAM_PORT })
      rec.socket = socket
      live.add(rec)

      socket.on('error', () => {}) // 关闭事件统一处理，避免未捕获错误打死进程
      socket.once('connect', () => {
        if (settled) { try { socket.destroy() } catch {} ; return }
        socket.write(payload)
      })
      socket.once('data', (chunk) => { finishOk(rec, chunk) })
      socket.once('close', () => { oneDied(rec, 'closed-before-serverhello') })
    }
  })
}

/**
 * 单层预算。
 *
 * 非最后一层用固定档位（够一次握手）；最后一层把总预算的剩余部分吃满：
 * 小池（3~6 个候选）常出现"前两层 900+1500ms 没中，第三层只剩 1600ms"的白白浪费，
 * 大池（40 个候选）又不能让固定档位把总时长顶穿客户端耐心。
 */
function tierBudget(index, count, elapsedMs, budgets = TIER_BUDGET_MS, totalMs = TIER_TOTAL_BUDGET_MS) {
  const remaining = Math.max(TIER_MIN_BUDGET_MS, totalMs - elapsedMs)
  // 最后一层：剩余时间全给它，别把好不容易剩的预算浪费掉
  if (index >= count - 1) return remaining
  // 其余层：既不超过档位，也不吃掉后面各层该得的那份（池子大时层数多，均分才不会超总时长）
  const left = Math.max(1, count - index)
  const fair = Math.floor(remaining / left)
  const base = budgets[index] ?? budgets[budgets.length - 1]
  return Math.max(TIER_MIN_BUDGET_MS, Math.min(base, fair))
}

/**
 * 全灭之后在后台把池子重刷一遍（8s 内只刷一次，单飞由 startValidation 保证）。
 *
 * 平时的定时刷新是 15 分钟一次，而实测封锁是分钟级涨落：一轮全灭之后往往几十秒
 * 就会开窗。等 15 分钟的定时器，等于把整段窗口错过；每 8s 重刷则在开窗后的第一次
 * 连接就能拿到新鲜候选。
 */
const lastAllFailRefresh = new Map()
function schedulePoolRefresh(host) {
  const key = String(host).toLowerCase()
  const now = Date.now()
  if (now - (lastAllFailRefresh.get(key) ?? 0) < 8000) return
  lastAllFailRefresh.set(key, now)
  debug(`all-fail 触发池刷新 ${key}`)
  void startValidation(key, null).catch(() => {})
}

/**
 * 把排好序的候选切成"分级"。
 *
 * 不变式：所有候选都必须被覆盖（flatten 后长度等于输入长度）。
 * 这条曾被打破：在途过多时旧实现把 tiers 砍成只剩第一级，于是 17 个候选只有 3 个被试过。
 */
function planTiers(ordered, sizes, overloaded = false) {
  const eff = overloaded ? OVERLOAD_TIER_SIZE : sizes
  // 最后一档同时决定"每层最多开几路"：尾巴必须按这个上限切，不能一股脑塞进最后一层，
  // 否则过载保护形同虚设（17 个候选 → 最后一层 12 路同时打出去）
  const cap = eff[eff.length - 1] ?? 8
  const tiers = []
  let cursor = 0
  for (const size of eff) {
    if (cursor >= ordered.length) break
    tiers.push(ordered.slice(cursor, cursor + size))
    cursor += size
  }
  while (cursor < ordered.length) {
    tiers.push(ordered.slice(cursor, cursor + cap))
    cursor += cap
  }
  return tiers.filter(tier => tier.length > 0)
}

/**
 * 分级抢连：按健康分排序 → 3 路 → 6 路 → 其余。
 * 返回结构与 hedgedConnect 一致，relay.mjs 可以直接换。
 */
async function connectTiered(host, pool, payload, opts = {}) {
  const now = opts.now ?? Date.now()
  const { ordered, explored, scores } = rankCandidates(host, pool, { now })

  const budgets = opts.budgets ?? TIER_BUDGET_MS
  const totalMs = opts.totalMs ?? TIER_TOTAL_BUDGET_MS
  const startedAt = now

  // 在途太多时缩小每层并发，但**绝不丢候选**。
  // 原来的写法是 `tiers.length = 1`，等于把池子砍到前 3 个再判死 —— 正是这个算法要修的
  // 「只试 3 个就判死」老毛病（现场日志：并发一高就出现 race budget 3900ms 却只试 3 个 IP）。
  const overloaded = attemptInflight >= MAX_INFLIGHT
  if (overloaded) debug(`inflight ${attemptInflight} >= ${MAX_INFLIGHT}，缩小每层并发为 ${OVERLOAD_TIER_SIZE.join('/')}`)
  const tiers = planTiers(ordered, opts.sizes ?? TIER_SIZE, overloaded)

  let lastError = new Error('no candidate')
  for (let i = 0; i < tiers.length; i += 1) {
    const tier = tiers[i].filter(Boolean)
    if (!tier.length) continue
    const elapsed = Date.now() - startedAt
    const budget = tierBudget(i, tiers.length, elapsed, budgets, totalMs)
    debug(`tier${i + 1} ${host} 放 ${tier.length} 路（预算 ${budget}ms）：${tier.join(', ')}`)
    try {
      const conn = await raceConnect(host, tier, payload, budget)
      debug(`tier${i + 1} 命中 ${conn.ip} ${conn.ms}ms${explored ? `（含探索候选 ${explored}）` : ''}`)
      return { ...conn, tier: i + 1, explored }
    } catch (error) {
      lastError = error
    }
  }

  // 全灭：把当前排名记进日志，便于事后判断「是候选都死了，还是分数排错了」
  log(`all upstream attempts failed (${host}) 排名前5：${scores.slice(0, 5).map(s => `${s.ip}=${s.score.toFixed(2)}`).join(' ')}`)
  // 全灭说明这一轮窗口里全池不可达，立刻在后台重刷候选，抓「下一分钟开窗」
  schedulePoolRefresh(host)
  throw lastError
}

/* ------------------------------------------------------------------ *
 * 主动健康探测：所有连接共享一份「现在谁活着」的实测结果
 *
 * 探针是「按健康分反向调度」的：分数高的少探（省流量），分数低的多探（快速
 * 判死/复活）。Envoy/HAProxy 都是这么干的——故障后端检查更频繁。
 * 成本：池 21 个 → 平均 2~3 次/秒，与浏览器开多少连接无关。
 * ------------------------------------------------------------------ */

const PROBE_TICK_MS = Number(process.env.RELAY_PROBE_TICK_MS ?? 1000)
/** 每次 tick 最多新起几个探针 */
const PROBE_BATCH = Number(process.env.RELAY_PROBE_BATCH ?? 4)
const probeInflight = new Set()
let probeTimer = null

/** 该端点是否到了该探的时候：越坏探得越勤 */
function probeDue(host, ip, now) {
  const age = ageOf(host, ip, now)
  if (!Number.isFinite(age)) return true // 从没测过，立刻探
  const cls = classify(host, ip, now)
  const interval = cls === 'bad' ? 3000 : cls === 'weak' ? 4000 : 8000
  return age >= interval
}

async function probeTick(hosts, poolGetter) {
  const now = Date.now()
  const pending = []
  for (const host of hosts) {
    const pool = poolGetter(host) ?? []
    for (const ip of pool) {
      if (probeInflight.has(`${host}|${ip}`)) continue
      if (!probeDue(host, ip, now)) continue
      pending.push({ host, ip, age: ageOf(host, ip, now) })
    }
  }
  // 最久没测的先探；从没测过的（age=Infinity）排最前
  pending.sort((a, b) => b.age - a.age)

  for (const item of pending.slice(0, PROBE_BATCH)) {
    if (probeInflight.size >= PROBE_BATCH * 2) break
    const key = `${item.host}|${item.ip}`
    probeInflight.add(key)
    void validateEndpoint(item.host, item.ip)
      .then((ms) => {
        recordOutcome(item.host, item.ip, ms !== null, Date.now(), ms ?? 0)
        if (ms !== null && !Number.isFinite(ageOf(item.host, item.ip, Date.now() - 1))) { /* noop */ }
      })
      .catch(() => { recordOutcome(item.host, item.ip, false, Date.now(), 0) })
      .finally(() => { probeInflight.delete(key) })
  }
}

/** 启动周期探测（幂等）。poolGetter 决定每个域名当前该探哪些 IP */
function startHealthProbes({ hosts, poolGetter, tickMs = PROBE_TICK_MS } = {}) {
  if (probeTimer) return probeTimer
  if (!hosts?.length || typeof poolGetter !== 'function') return null
  probeTimer = setInterval(() => { void probeTick(hosts, poolGetter) }, tickMs)
  if (typeof probeTimer.unref === 'function') probeTimer.unref()
  log(`健康探测已启动：${hosts.join(', ')}（每 ${tickMs}ms 一轮，单轮最多 ${PROBE_BATCH} 个）`)
  return probeTimer
}

function stopHealthProbes() {
  if (probeTimer) clearInterval(probeTimer)
  probeTimer = null
}

/* ------------------------------------------------------------------ *
 * 按段扩池：GitHub 的封锁是按 IP 段生效的（实测 20.x 全灭而 140.82.x 全活），
 * 所以一个 /24 抽一个代表 IP 去验证，好段再往里扩几个，成本低且直接对上故障模式。
 * ------------------------------------------------------------------ */

/**
 * 已知的 GitHub 官方地址段。2026-11-26 用 RIPEstat 拉全了 AS36459 的 24 个 IPv4 前缀，
 * 展开 36 个 /24、实测 72 个样本，结论是：**github.com 这个 vhost 只在一部分边缘上应答**——
 * 140.82.112~114/116/121 的 .3/.4 回 200，192.30.25x、143.55.64.0/20、140.82.115/117/12x 一律超时。
 * 所以这里只保留实测有效的段，别再把探测配额浪费在不服务 github.com 的段上（白探还会触发 GitHub 限流）。
 */
const KNOWN_RANGES = [
  '140.82.112.0/20',
  '20.205.243.0/24',
  '20.27.177.0/24',
  '20.200.245.0/24',
  '20.6.7.0/24',
  '57.155.223.0/24',
]
/** 需要扩池的域名（其余子域的 vhost 只在固定几个 IP 上，扩了也没用） */
const DISCOVERY_HOSTS = ['github.com']
/** 段状态：good 的段会继续扩，bad 的段暂时不再探 */
const rangeState = new Map() // `${host}|${cidr}` -> { good: boolean, at: number }
/** 段里探出来的可用 IP */
const discovered = new Map() // host -> Map<ip, at>

function expandCidrTo24(cidr) {
  const [base, bitsRaw] = cidr.split('/')
  const bits = Number(bitsRaw)
  const octets = base.split('.').map(Number)
  if (bits >= 24) return [`${octets[0]}.${octets[1]}.${octets[2]}.0/24`]
  const span = 2 ** (24 - bits)
  const startThird = octets[2]
  const out = []
  for (let i = 0; i < span; i += 1) out.push(`${octets[0]}.${octets[1]}.${startThird + i}.0/24`)
  return out
}

function sampleFrom24(cidr24, offsets) {
  const prefix = cidr24.replace(/\.0\/24$/, '')
  return offsets.map(offset => `${prefix}.${offset}`)
}

async function probeWithConcurrency(tasks, limit = 6) {
  const results = []
  let index = 0
  async function worker() {
    while (index < tasks.length) {
      const current = tasks[index]
      index += 1
      results.push(await current())
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, tasks.length) }, worker))
  return results
}

let discoveryRunning = false

/**
 * 社区清单刷新：172.139.x、20.29.x 这类 GitHub 前端**不在它的 ASN 公告里**，
 * ASN 枚举永远找不到，只有社区维护的 hosts 清单会收录。所以定期抓两份清单，
 * 逐条用真实 HTTPS 校验后并入候选池（验证不过的一律丢弃，不污染选择器）。
 */
let communityIpsRunning = false

async function refreshCommunityIps() {
  if (communityIpsRunning) return
  communityIpsRunning = true
  try {
    const wantedHosts = new Set(WARMUP_HOSTS)
    const pairs = []
    // 统一走 sources.mjs 的多源合并（hellogithub 两个 + GitLab 镜像），单源失败不影响其它
    const { map: fromCommunity } = await loadCommunitySources({ timeoutMs: 10_000 })
    for (const [host, ips] of fromCommunity) {
      if (!wantedHosts.has(host)) continue
      for (const ip of ips) pairs.push({ host, ip })
    }
    if (!pairs.length) return

    const seen = new Set()
    const tasks = []
    for (const { host, ip } of pairs) {
      const key = `${host}|${ip}`
      if (seen.has(key)) continue
      seen.add(key)
      if (discovered.get(host)?.has(ip)) continue
      tasks.push(async () => {
        const ms = await validateEndpoint(host, ip)
        if (ms === null) return
        const bucket = discovered.get(host) ?? new Map()
        bucket.set(ip, Date.now())
        discovered.set(host, bucket)
        log(`community endpoint ${host} -> ${ip} (${ms}ms)`)
      })
    }
    await probeWithConcurrency(tasks, 4)
  } catch (error) {
    log(`community refresh failed: ${error.message}`)
  } finally {
    communityIpsRunning = false
  }
}

async function discoverRanges() {
  if (discoveryRunning) return
  discoveryRunning = true
  try {
    for (const host of DISCOVERY_HOSTS) {
      const now = Date.now()
      const tasks = []
      // 0) 先按"真实解析出来过哪些 IP"动态推导 /24，比静态 KNOWN_RANGES 更贴近当下可用的段。
      //    多解析器往往返回同段不同尾数的 IP，反推 /24 就能把整段当作待扫目标。
      const resolved = await resolveAll(host, { timeoutMs: 4000 }).catch(() => ({ ips: [] }))
      const dynamic24 = deriveRanges(resolved.ips ?? [], { limit: 24 })
      const cidr24List = [...new Set([
        ...KNOWN_RANGES.flatMap(cidr => expandCidrTo24(cidr)),
        ...dynamic24,
      ])]
      if (dynamic24.length) debug(`dynamic ranges ${host}: ${dynamic24.join(', ')}`)
      // 1) 每个 /24 抽一个代表 IP，先判断段的好坏
      for (const cidr24 of cidr24List) {
        const key = `${host}|${cidr24}`
        const state = rangeState.get(key)
        if (state && now - state.at < 60_000) continue // 一分钟内探过就跳过
        tasks.push(async () => {
          const [ip] = sampleFrom24(cidr24, [3])
          const ms = await validateEndpoint(host, ip)
          rangeState.set(key, { good: ms !== null, at: Date.now() })
          if (ms !== null) {
            const bucket = discovered.get(host) ?? new Map()
            bucket.set(ip, Date.now())
            discovered.set(host, bucket)
            debug(`range ${cidr24} 可用（${ip} ${ms}ms）`)
          }
          return ms
        })
      }
      await probeWithConcurrency(tasks, 4)

      // 2) 好段里再扩几个偏移，增加可用端点密度
      const expandTasks = []
      for (const [key, state] of rangeState) {
        if (!state.good || !key.startsWith(`${host}|`)) continue
        const cidr24 = key.split('|')[1]
        for (const offset of [4, 5, 6, 9, 12]) {
          const ip = `${cidr24.replace(/\.0\/24$/, '')}.${offset}`
          const bucket = discovered.get(host)
          if (bucket?.has(ip)) continue
          expandTasks.push(async () => {
            const ms = await validateEndpoint(host, ip)
            if (ms !== null) {
              const map = discovered.get(host) ?? new Map()
              map.set(ip, Date.now())
              discovered.set(host, map)
            }
            return ms
          })
        }
      }
      await probeWithConcurrency(expandTasks, 4)

      const bucket = discovered.get(host)
      if (bucket) log(`pool ${host}: ${bucket.size} 个已验证端点（${[...bucket.keys()].join(', ')}）`)
    }
  } catch (error) {
    log(`range discovery failed: ${error.message}`)
  } finally {
    discoveryRunning = false
  }
}

/**
 * 该域名的候选池 = 种子 + 已验证缓存 + 段扫描/社区清单结果（去重）。
 *
 * 这里曾经只取「最近一次校验通过的列表」，后果很严重：某次校验只剩 2 个 IP 时就
 * 把池子缩成 2 个，而这 2 个正好被掐，于是连续几分钟 "all upstream attempts failed"，
 * 可实际上别的 IP 是通的（日志里 11:03:33 通、11:03:34 校验报全死、11:03:58 又通）。
 * 现在种子永远在池子里，选择交给 EWMA/p2c + 驱逐。
 */
function poolFor(host, baseIps) {
  const bucket = discovered.get(host)
  return [...new Set([
    ...(SEED_IPS[host] ?? []),
    ...baseIps,
    ...knownGoodIps(host),
    ...(bucket ? bucket.keys() : []),
  ])]
}

/** 按健康分排好序的候选池（给 MITM 层选上游用） */
function rankPool(host, pool, now = Date.now()) {
  return rankCandidates(host, pool, { now }).ordered
}

/**
 * 真实 SNI 这条路是不是已经被整段阻断？
 *
 * 判据：至少 3 个候选有实测数据，且其中最好的那个分数也低于 0.05。
 * 这个信号驱动 relay.mjs 把 github.com 切到 MITM（换 SNI 连上游）；
 * 封锁开窗后探针会重新打高分，于是自动切回字节透传。
 */
const SNI_BLOCKED_SCORE = 0.05
const SNI_BLOCKED_MIN_SAMPLES = 3
function sniLooksBlocked(host, pool, now = Date.now()) {
  if (!Array.isArray(pool) || pool.length < SNI_BLOCKED_MIN_SAMPLES) return false
  let known = 0
  let best = 0
  for (const ip of pool) {
    if (!Number.isFinite(ageOf(host, ip, now))) continue
    known += 1
    const { score } = scoreOf(host, ip, now)
    if (score > best) best = score
  }
  return known >= SNI_BLOCKED_MIN_SAMPLES && best < SNI_BLOCKED_SCORE
}

/** 一次建连最多试几个候选。**必须覆盖整个候选池**（上限只做防爆保护）。 */
const MAX_HEDGE_ATTEMPTS = 16

/**
 * 一条连接最多错峰试几路。
 *
 * 这里原来是 `ceil(pool/3)`（3~6 路），于是 8 个候选只试 3 个就判死：
 * 线上日志 "all upstream attempts failed (3 tried of 8)" 而候选池里的 .154 那批
 * 明明能通（curl --resolve 200/206、实测 1.5~1.8MB/s）。这条连接就此 abort，
 * 客户端看到的是 curl (35) schannel: failed to receive handshake / 0 字节。
 * 用 _selftest_hedge.mjs 复现：池尾那台可用、其余 8 台不可达时，旧上限 10 轮里 5 轮失败。
 *
 * 所以名额就是候选池本身（封顶 16）：只要时间预算还够，就把没试过的候选都试一遍。
 * 并发压力仍由 300ms 错峰 + 1.6s 剪枝控制——真正同时在途的最多 6 路左右，
 * 不会因为"名额=池子大小"变成一次性打十几个 TCP。
 */
function hedgeWidthFor(poolSize) {
  return Math.max(3, Math.min(MAX_HEDGE_ATTEMPTS, poolSize))
}

/**
 * 吞吐量实测：只对大流量域名做。取 512KB 的 Range 片段计时，
 * 因为"首字节快"跟"传得快"完全是两回事（实测差 140 倍）。
 */
const THROUGHPUT_WARMUP_BYTES = 128 * 1024
const THROUGHPUT_BYTES = 256 * 1024
const THROUGHPUT_PATHS = {
  'codeload.github.com': '/git/git/tar.gz/refs/tags/v2.43.0',
}
/**
 * release-assets 的地址是带签名的临时 URL（几十分钟失效），只能运行时现取：
 * 查 cli/cli 最新 release 里最大的资产 → 跟随重定向拿到最终 URL 的 path+query。
 * 实测它和 objects.githubusercontent.com 不是同一台主机，是独立的一组边缘。
 */
const RELEASE_ASSET_HOST = 'release-assets.githubusercontent.com'
const releaseProbe = { path: null, size: 0, at: 0 }

/**
 * 直连某个 IP 发一次 HTTPS GET（自己写请求、自己读响应头 + 最多 maxBody 字节的 body）。
 *
 * 为什么不能继续用 fetch：系统 DNS 已经被本机接管（GitHub 域名 → 127.0.0.1），
 * 所以 `fetch('https://release-assets.githubusercontent.com/...')` 解出来的就是 127.0.0.1，
 * 又回到本机中继自己（debug 日志里能看到对应的 `client data +... info=release-assets...`）。
 * 于是一个「诊断/测速用」的探测变成「先让 release 域通，才能测 release 域」的循环依赖：
 * 域名越坏、探测越拿不到 URL，`throughput release-assets` 一行都不会出现。
 * 这里改成直接对已验证 IP 建 TLS（SNI 正确），彻底不走系统 DNS。
 */
/**
 * 解 chunked 编码。api.github.com 一律用 Transfer-Encoding: chunked 回包
 * （body 以 "8000\r\n{" 开头），不解码就 JSON.parse 不了——第一版改动就是死在这。
 */
function decodeChunked(buf) {
  const parts = []
  let p = 0
  while (p < buf.length) {
    const lineEnd = buf.indexOf('\r\n', p, 'latin1')
    if (lineEnd < 0) break
    const size = parseInt(buf.toString('latin1', p, lineEnd).split(';')[0].trim(), 16)
    if (!Number.isFinite(size) || size <= 0) break
    const start = lineEnd + 2
    if (start + size > buf.length) { parts.push(buf.subarray(start)); break }
    parts.push(buf.subarray(start, start + size))
    p = start + size + 2 // 跳过 chunk 末尾的 \r\n
  }
  return Buffer.concat(parts)
}

function rawHttpsGet(host, ip, path, { headers = {}, timeout = 12_000, maxBody = 512 * 1024 } = {}) {
  return new Promise((resolve) => {
    let done = false
    let head = ''
    const chunks = []
    let bodyLen = 0
    const socket = tls.connect({ host: ip, port: UPSTREAM_PORT, servername: host, timeout })
    const finish = (why) => {
      if (done) return
      done = true
      try { socket.destroy() } catch {}
      const status = Number((head.match(/^HTTP\/1\.[01] (\d{3})/) ?? [])[1] ?? 0)
      const headerMap = {}
      for (const line of head.split('\r\n').slice(1)) {
        const idx = line.indexOf(':')
        if (idx > 0) headerMap[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim()
      }
      const raw = Buffer.concat(chunks)
      const body = /chunked/i.test(headerMap['transfer-encoding'] ?? '') ? decodeChunked(raw) : raw
      resolve({ status, headers: headerMap, body, why, ip })
    }
    socket.on('secureConnect', () => {
      // 头必须合并成一份：直接拼接会出现两个 Accept（`Accept: */*` + 调用方的），
      // api.github.com 对重复 Accept 的回应不是我们要的 302（这里踩过一次）。
      const merged = new Map([
        ['host', host],
        ['user-agent', 'github-relay-probe'],
        ['accept', '*/*'],
        ['connection', 'close'],
      ])
      for (const [key, value] of Object.entries(headers)) merged.set(key.toLowerCase(), value)
      const restore = { host: 'Host', 'user-agent': 'User-Agent', accept: 'Accept', connection: 'Connection' }
      const lines = [`GET ${path} HTTP/1.1`]
      for (const [key, value] of merged) lines.push(`${restore[key] ?? key}: ${value}`)
      socket.write(lines.join('\r\n') + '\r\n\r\n')
    })
    socket.on('data', (chunk) => {
      if (!head) {
        head += chunk.toString('latin1')
        const idx = head.indexOf('\r\n\r\n')
        if (idx < 0) { if (head.length > 32 * 1024) finish('header too large'); return }
        const rest = Buffer.from(head.slice(idx + 4), 'latin1')
        head = head.slice(0, idx)
        if (rest.length) { chunks.push(rest); bodyLen += rest.length }
      } else {
        chunks.push(chunk)
        bodyLen += chunk.length
      }
      if (bodyLen >= maxBody) finish('enough')
    })
    socket.on('end', () => finish('end'))
    socket.on('error', (error) => finish(error?.code ?? error?.message ?? 'error'))
    socket.on('timeout', () => finish('timeout'))
    socket.on('close', () => finish('close'))
  })
}

/** 探测用候选：优先用已验证缓存（含"上次成功"那台），没有就直连公共 DNS 查。 */
async function probeIpsFor(host) {
  const cached = validatedCache[host]?.ips
  if (Array.isArray(cached) && cached.length) {
    const best = preferred.get(host)?.ip
    return best && cached.includes(best) ? [best, ...cached.filter(ip => ip !== best)] : [...cached]
  }
  return resolveA(host)
}

/**
 * 并发向几个候选 IP 发同一个请求，第一个**满足 accept 条件**的响应胜出；
 * 都不满足就返回第一个有响应的（便于日志定位）。
 * 必须并发：实测 github.com 的边缘对 release 下载路径 8s 都不回包的比例很高
 * （同一排 IP 里有的 340ms 回 302、有的整段静默），串行试等于把预算全喂给坏 IP；
 * 也不能"谁先回就用谁"——先回的可能是 vhost 不对的边缘（403 错误页），不是 JSON/没有 Location。
 */
function rawHttpsGetFirst(host, ips, path, { headers = {}, timeout = 6000, maxBody = 512 * 1024, width = 6, accept = res => res.status > 0 } = {}) {
  return new Promise((resolve) => {
    const candidates = [...new Set(ips)].slice(0, width)
    if (!candidates.length) { resolve(null); return }
    let settled = false
    let live = candidates.length
    let fallback = null
    for (const ip of candidates) {
      rawHttpsGet(host, ip, path, { headers, timeout, maxBody }).then((res) => {
        live -= 1
        if (settled) return
        if (accept(res)) { settled = true; resolve(res); return }
        if (res.status > 0 && !fallback) fallback = res
        if (live === 0) resolve(fallback)
      })
    }
  })
}

async function resolveReleaseProbeUrl() {
  try {
    // 1) release 元数据：直连 api.github.com 的已验证 IP（不跟随任何重定向，自身也不走系统 DNS）
    const apiRes = await rawHttpsGetFirst('api.github.com', await probeIpsFor('api.github.com'),
      '/repos/cli/cli/releases/latest', {
        headers: { Accept: 'application/vnd.github+json' },
        timeout: 8000,
        accept: res => res.status === 200,
      })
    if (!apiRes || apiRes.status !== 200) {
      debug(`release probe: api.github.com 拿不到 200（status=${apiRes?.status ?? 'null'}）`)
      return false
    }
    let data = null
    try { data = JSON.parse(apiRes.body.toString('utf8')) } catch (error) {
      debug(`release probe: api body 不是 JSON（${error.message}，${apiRes.body.length}B）`)
      return false
    }

    const asset = (data.assets ?? []).sort((a, b) => b.size - a.size)[0]
    if (!asset?.browser_download_url) return false

    // 2) 只读 302 的 Location，**不真的去连 release-assets**：
    //    这一步以前用 fetch 跟随重定向，等于「必须 release 域能连上才能做测速」，
    //    正是待修故障本身。
    //
    //    优先用 api 的资产端点（Accept: application/octet-stream）拿签名地址：
    //    实测 github.com 的边缘对 /releases/download/... 这条路径大面积静默
    //    （同一排 IP 里 340ms 回 302 和 8s 不回包混在一起），而 api 的三个边缘 600ms 稳定回 302。
    //    github.com 那条留作兜底。
    let location = ''
    const assetApiPath = asset.url ? new URL(asset.url).pathname : `/repos/cli/cli/releases/assets/${asset.id}`
    const apiRedirect = await rawHttpsGetFirst('api.github.com', await probeIpsFor('api.github.com'),
      assetApiPath, {
        headers: { Accept: 'application/octet-stream' },
        timeout: 8000,
        maxBody: 8 * 1024,
        accept: r => Boolean(r.headers.location),
      })
    location = apiRedirect?.headers?.location ?? ''
    if (!location) {
      debug(`release probe: api 资产端点 ${assetApiPath} 没给 Location（status=${apiRedirect?.status ?? 'null'} why=${apiRedirect?.why ?? '-'}），兜底走 github.com`)
      const assetUrl = new URL(asset.browser_download_url)
      const ghRes = await rawHttpsGetFirst(assetUrl.hostname, await probeIpsFor(assetUrl.hostname),
        assetUrl.pathname + assetUrl.search, {
          timeout: 6000,
          maxBody: 16 * 1024,
          width: 10,
          accept: r => Boolean(r.headers.location),
        })
      location = ghRes?.headers?.location ?? ''
      debug(`release probe: github.com 兜底${location ? '拿到 Location' : `也没拿到（status=${ghRes?.status ?? 'null'}）`}`)
    }
    if (!location) {
      debug('release probe: 拿不到签名地址（api 与 github.com 都没回 Location）')
      return false
    }

    const finalUrl = new URL(location, asset.browser_download_url)
    if (finalUrl.hostname !== RELEASE_ASSET_HOST) {
      debug(`release probe: 重定向到 ${finalUrl.hostname}，不是 ${RELEASE_ASSET_HOST}`)
      return false
    }
    releaseProbe.path = finalUrl.pathname + finalUrl.search
    releaseProbe.size = asset.size
    releaseProbe.at = Date.now()
    debug(`release probe url 已刷新（${asset.name} ${(asset.size / 1024 / 1024).toFixed(1)}MB，path=${releaseProbe.path.slice(0, 60)}…）`)
    return true
  } catch (error) {
    debug(`release probe url 刷新失败：${error.message}`)
    return false
  }
}

function throughputPath(host) {
  if (host === RELEASE_ASSET_HOST) {
    if (!releaseProbe.path || Date.now() - releaseProbe.at > 45 * 60_000) return null
    return releaseProbe.path
  }
  return THROUGHPUT_PATHS[host] ?? null
}

/** 单次测量：丢掉 warm-up（TCP slow start 斜坡不计入），只测稳态段 */
function measureThroughputOnce(host, ip, timeoutMs = 8000) {
  const path = throughputPath(host)
  if (!path) return Promise.resolve(0)
  return new Promise((resolve) => {
    let steadyStart = 0
    let steadyBytes = 0
    let total = 0
    let done = false
    const socket = tls.connect({ host: ip, port: UPSTREAM_PORT, servername: host, timeout: timeoutMs })
    const fin = () => {
      if (done) return
      done = true
      const elapsed = steadyStart ? Math.max(1, Date.now() - steadyStart) : 0
      try { socket.destroy() } catch {}
      resolve(elapsed && steadyBytes > 0 ? (steadyBytes / elapsed) * 1000 : 0)
    }
    socket.on('secureConnect', () => {
      const want = THROUGHPUT_WARMUP_BYTES + THROUGHPUT_BYTES
      socket.write(`GET ${path} HTTP/1.1\r\nHost: ${host}\r\nRange: bytes=0-${want - 1}\r\nUser-Agent: relay-speed\r\nConnection: close\r\n\r\n`)
    })
    socket.on('data', (chunk) => {
      total += chunk.length
      if (steadyStart === 0 && total >= THROUGHPUT_WARMUP_BYTES) {
        steadyStart = Date.now()
        steadyBytes = total - THROUGHPUT_WARMUP_BYTES
      } else if (steadyStart !== 0) {
        steadyBytes += chunk.length
      }
      if (steadyStart !== 0 && steadyBytes >= THROUGHPUT_BYTES) fin()
    })
    socket.on('error', fin)
    socket.on('timeout', fin)
    socket.on('end', fin)
    socket.on('close', fin)
    setTimeout(fin, timeoutMs + 500)
  })
}

/** 三次取中位数：同一台机器两分钟内能测出 0.2MB/s 和 3.5MB/s，单次就是噪声 */
async function measureThroughput(host, ip) {
  const samples = []
  for (let i = 0; i < 3; i += 1) {
    const bps = await measureThroughputOnce(host, ip)
    if (bps > 0) samples.push(bps)
  }
  if (!samples.length) return 0
  samples.sort((a, b) => a - b)
  return samples[Math.floor(samples.length / 2)]
}

let speedProbing = false
/** 带 ±20% 抖动的自我调度：固定 setInterval 会让所有 IP 在同一秒被同时探，浪费突发带宽 */
function scheduleThroughput() {
  const base = 10 * 60_000
  const delay = Math.round(base * (0.8 + Math.random() * 0.4))
  setTimeout(() => { void probeThroughputAll(); scheduleThroughput() }, delay)
}
async function probeThroughputAll() {
  if (speedProbing) return
  speedProbing = true
  try {
    for (const host of THROUGHPUT_HOSTS) {
      if (host === RELEASE_ASSET_HOST && !throughputPath(host)) {
        const ok = await resolveReleaseProbeUrl()
        if (!ok) { debug('release-assets 跳过：拿不到可用 URL'); continue }
      }
      let pool = poolFor(host, validatedCache[host]?.ips ?? [])
      if (!pool.length) pool = await resolveValidated(host)
      // 取样顺序：不再用 pool.slice(0,5) 的插入顺序（那等于把预算全给种子）。
      // 按「从没测过 / 最久没测」优先（不确定性优先，LUCB 的意思），
      // 并强制带上当前领先者（preferred）和刚解除驱逐、需要 ProbeOpen 的 IP。
      const preferredIp = preferred.get(host)?.ip
      const scored = pool.map(ip => ({ ip, at: throughput.get(statKey(host, ip))?.at ?? 0 }))
      scored.sort((a, b) => a.at - b.at)
      const chosen = []
      if (preferredIp && pool.includes(preferredIp)) chosen.push(preferredIp)
      for (const ip of pool) {
        if (isEjected(host, ip) === false && !throughput.has(statKey(host, ip)) && !chosen.includes(ip)) { chosen.push(ip); break }
      }
      for (const item of scored) {
        if (chosen.length >= 5) break
        if (!chosen.includes(item.ip)) chosen.push(item.ip)
      }
      const results = await Promise.all(chosen.map(async ip => ({ ip, bps: await measureThroughput(host, ip) })))
      for (const { ip, bps } of results) {
        // 测不到不等于坏：只当"没有样本"，不回写失败（避免误驱逐健康 IP）
        if (bps > 0) throughput.set(statKey(host, ip), { bps, at: Date.now() })
      }
      const measured = results.filter(r => r.bps > 0).sort((a, b) => b.bps - a.bps)
      if (measured.length) {
        log(`throughput ${host}: ${measured[0].ip} 最快 ${(measured[0].bps / 1024 / 1024).toFixed(1)}MB/s（测 ${measured.length}/${chosen.length}：${measured.map(m => `${m.ip}=${(m.bps / 1024 / 1024).toFixed(2)}MB/s`).join(' ')}）`)
        for (const { ip, bps } of measured) {
          event('throughput', { host, ip, ok: true, reason: `${(bps / 1024 / 1024).toFixed(2)}MB/s` })
        }
      }
    }
  } catch (error) {
    debug(`throughput probe: ${error.message}`)
  } finally {
    speedProbing = false
  }
}

function penalize(host, ip) {
  noteFailure(host, ip)
}

function reward(host, ip) {
  if (!stats.get(statKey(host, ip))?.samples) noteSuccess(host, ip, 1)
  else noteSuccess(host, ip, stats.get(statKey(host, ip)).ewma)
}

/** 某域名已验证端点（mitm.mjs 要按别名取池，但不该直接摸可变缓存对象） */
function cachedIps(host) {
  return validatedCache[host]?.ips
}

export {
  LISTEN_HOST, LISTEN_PORT, UPSTREAM_PORT, IDLE_TIMEOUT_MS, MAX_HELLO_BYTES,
  BLOCKED_SNI, blockedConfirmed, WARMUP_HOSTS, SEED_IPS, VALIDATE_RULES,
  validatedCache, cachedIps, knownGoodIps, saveCache, validateEndpoint,
  resolveValidated, refreshEndpoints, startValidation,
  stats, throughput, preferred, getStat, noteSuccess, noteFailure, isEjected, costOf, pickNext,
  poolFor, rankPool, sniLooksBlocked, hedgeWidthFor, hedgedConnect, penalize, reward,
  raceConnect, connectTiered, tierBudget, planTiers, startHealthProbes, stopHealthProbes, snapshot, MAX_INFLIGHT,
  discoverRanges, refreshCommunityIps, probeThroughputAll, scheduleThroughput,
}

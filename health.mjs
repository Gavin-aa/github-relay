/**
 * health.mjs —— 端点健康打分（纯逻辑，不碰网络）
 *
 * 排序分 = 段健康分 × 单IP健康分 × 时段因子 × 新鲜度衰减
 *
 * 为什么这么分：
 *   · 封锁是按 IP 段生效的（实测同一个 /24 内成败高度一致，而 20.27.177.x 与
 *     140.82.112.x 相差 3.4 倍），所以段分是最稳的一层，样本也最容易堆起来。
 *   · 单 IP 分会因段内个别节点被墙而抖动，所以给短半衰期（2 分钟），让它跟得上。
 *   · 时段因子只能做全局：把 1511 次样本摊到「段 × 24 小时」每格只有 4 次，
 *     统计上没有意义。全局时段样本够，先当公共先验用。
 *   · 新鲜度衰减是这套东西的命门：数据只能证明「最近几分钟可用」持续有效
 *     （滞后 1 分钟：上次可用→这次 78.6%，上次不可用→这次 25%），
 *     没有任何证据支持「昨天好所以今天也好」。所以分数必须随时间打折。
 */

import { log } from './log.mjs'

/* ------------------------------------------------------------------ *
 * 参数
 * ------------------------------------------------------------------ */

/** 段分半衰期：慢变量，代表「这个段最近整体行不行」 */
const SEG_HALF_LIFE_MS = 30 * 60_000
/** 单 IP 分半衰期：快变量，代表「这台机器此刻行不行」 */
const IP_HALF_LIFE_MS = 2 * 60_000
/** 新鲜度衰减半衰期：离上次实测越久，分数越往下走 */
const FRESH_HALF_LIFE_MS = 90_000
/** 全新（从没测过）的端点给多少新鲜度，介于「刚测过」和「很久没测」之间 */
const FRESH_UNSEEN = 0.6
/** 时段因子的最小样本量，低于它就当 1.0（不启用），避免小样本噪声 */
const TOD_MIN_SAMPLES = 20
/** 时段因子的裁剪范围：不允许把某一小时打到 0.5 以下或抬到 1.5 以上 */
const TOD_CLAMP = [0.5, 1.5]
/** 探索概率：留这么多连接给「低分但很久没测」的端点，防止分数自我固化 */
const EXPLORE_RATE = 0.05
/**
 * 速度因子的参考延迟：300ms 及以上按 300/ms 折算，120ms → 1.0（钳住上限）。
 * 只靠成功率排序是不够的 —— 全网都健康时大家成功率都趋近 1，分数差会被压到 0.01，
 * 排序就退化成了候选池的原始顺序（而池头常常是历史最差的那几台）。加上速度项后，
 * 「都健康」时按快慢排，「有的死」时按健康排，两种局面都有区分度。
 */
const SPEED_REF_MS = 300
const SPEED_MIN = 0.2
const SPEED_UNKNOWN = 0.6

/* ------------------------------------------------------------------ *
 * 状态
 * ------------------------------------------------------------------ */

/** host -> Map(seg24 -> entry) */
const segments = new Map()
/** `${host}|${ip}` -> entry */
const ips = new Map()
/** hour(0-23) -> {ok, n}，全局时段统计 */
const hours = new Map()
/** 打分模块是否被真实结果喂过（影子模式期间也要喂，否则切过去是空的） */
let sampleCount = 0

function decayFactor(halfLifeMs, dtMs) {
  if (!(dtMs > 0)) return 1
  return Math.pow(0.5, dtMs / halfLifeMs)
}

function segOf(ip) {
  const parts = String(ip).split('.')
  return parts.length === 4 ? `${parts[0]}.${parts[1]}.${parts[2]}` : String(ip)
}

/**
 * 衰减加权平均：把一次结果并进老值。
 * 等价于「旧样本按半衰期打折后再算比例」，但只存两个数（比例、有效权重），
 * 不必为每个端点存时间序列。
 */
function fold(entry, ok, now, halfLifeMs) {
  if (!entry.at) {
    entry.at = now
    entry.ratio = ok ? 1 : 0
    entry.n = 1
    return entry
  }
  const k = decayFactor(halfLifeMs, now - entry.at)
  const weight = entry.n * k + 1
  entry.ratio = (entry.ratio * (weight - 1) + (ok ? 1 : 0)) / weight
  entry.n = weight
  entry.at = now
  return entry
}

function entryFor(map, key) {
  let entry = map.get(key)
  if (!entry) { entry = { ratio: 0.5, n: 0, at: 0, lastMs: 0 }; map.set(key, entry) }
  return entry
}

/** 记一次真实结果（抢连成功/失败、或探针结果都走这里） */
function recordOutcome(host, ip, ok, now = Date.now(), ms = 0) {
  const key = String(host).toLowerCase()
  if (!segments.has(key)) segments.set(key, new Map())
  fold(entryFor(segments.get(key), segOf(ip)), ok, now, SEG_HALF_LIFE_MS)
  const ipEntry = fold(entryFor(ips, `${key}|${ip}`), ok, now, IP_HALF_LIFE_MS)
  if (ok && ms > 0) ipEntry.lastMs = ms

  const hour = new Date(now).getHours()
  const h = hours.get(hour) ?? { ok: 0, n: 0 }
  h.ok += ok ? 1 : 0
  h.n += 1
  hours.set(hour, h)

  sampleCount += 1
}

/* ------------------------------------------------------------------ *
 * 打分
 * ------------------------------------------------------------------ */

function segRatio(host, ip) {
  const entry = segments.get(String(host).toLowerCase())?.get(segOf(ip))
  return entry && entry.n > 0 ? entry.ratio : 0.5
}

function ipRatio(host, ip) {
  const entry = ips.get(`${String(host).toLowerCase()}|${ip}`)
  return entry && entry.n > 0 ? entry.ratio : 0.5
}

function freshness(host, ip, now) {
  const entry = ips.get(`${String(host).toLowerCase()}|${ip}`)
  if (!entry || entry.n === 0) return FRESH_UNSEEN
  const age = Math.max(0, now - entry.at)
  // 刚测过 → 1.0，越久越往 0.35 掉
  return 0.35 + 0.65 * decayFactor(FRESH_HALF_LIFE_MS, age)
}

/** 全局时段因子：相对该域名整体成功率的位置，样本不足返回 1 */
function hourFactor(now) {
  const h = hours.get(new Date(now).getHours())
  if (!h || h.n < TOD_MIN_SAMPLES) return 1
  let ok = 0
  let n = 0
  for (const v of hours.values()) { ok += v.ok; n += v.n }
  if (!n) return 1
  const overall = ok / n
  if (!overall) return 1
  const ratio = (h.ok + 1) / (h.n + 2) // Beta 平滑：小样本朝 0.5 拉
  const factor = ratio / overall
  const [lo, hi] = TOD_CLAMP
  return Math.min(hi, Math.max(lo, factor))
}

/** 速度因子：越快越高，没实测过给中间值 */
function speedFactor(host, ip) {
  const entry = ips.get(`${String(host).toLowerCase()}|${ip}`)
  if (!entry || !(entry.lastMs > 0)) return SPEED_UNKNOWN
  return Math.max(SPEED_MIN, Math.min(1, SPEED_REF_MS / entry.lastMs))
}

/** 一个端点的综合分（越大越好），也给它为什么得分的明细 */
function scoreOf(host, ip, now = Date.now()) {
  const s = segRatio(host, ip)
  const i = ipRatio(host, ip)
  const t = hourFactor(now)
  const f = freshness(host, ip, now)
  const v = speedFactor(host, ip)
  // 注意：明细字段不要叫 ip —— 调用方会把它和候选 IP 字符串展开在同一个对象里，会互相覆盖
  return { score: s * i * t * f * v, seg: s, ipr: i, tod: t, fresh: f, speed: v }
}

/**
 * 候选排序 + 探索。
 * 返回 ordered（按分从高到低）与 explored（本轮强行插入的那一个，可能为 null）。
 */
function rankCandidates(host, pool, { now = Date.now(), exploreRate = EXPLORE_RATE, random = Math.random } = {}) {
  const key = String(host).toLowerCase()
  const seen = pool.map(ip => {
    const entry = ips.get(`${key}|${ip}`)
    return {
      ip,
      ...scoreOf(host, ip, now),
      // 同分时的次级排序键：实测延迟。没测过的一致排到最后，
      // 否则「全网都健康 → 分数都是 0.97」时会退化成按候选池原始顺序（而池头常有历史最差的几台）。
      ms: entry?.lastMs > 0 ? entry.lastMs : 9999,
    }
  })
  seen.sort((a, b) => (b.score - a.score) || (a.ms - b.ms))

  let explored = null
  if (pool.length > 1 && random() < exploreRate) {
    // 只在「很久没测过 / 从没测过」的尾部里挑，把探索预算花在没信息的地方
    const candidates = seen.filter(x => {
      const entry = ips.get(`${String(host).toLowerCase()}|${x.ip}`)
      return !entry || entry.n === 0 || now - entry.at > 5 * 60_000
    })
    if (candidates.length) {
      const pick = candidates[Math.floor(random() * candidates.length)]
      explored = pick.ip
    }
  }
  const ordered = seen.map(x => x.ip)
  if (explored) {
    const idx = ordered.indexOf(explored)
    if (idx > 0) { ordered.splice(idx, 1); ordered.unshift(explored) }
  }
  return { ordered, explored, scores: seen }
}

/* ------------------------------------------------------------------ *
 * 运维接口
 * ------------------------------------------------------------------ */

function resetHealth() {
  segments.clear(); ips.clear(); hours.clear(); sampleCount = 0
}

/** 供日志/诊断：某域名当前分数快照（前 limit 个） */
function snapshot(host, pool, limit = 8, now = Date.now()) {
  const { scores } = rankCandidates(host, pool, { now, exploreRate: 0, random: () => 0.99 })
  return scores.slice(0, limit)
}

function healthStats() {
  return { segments: segments.size, ips: ips.size, hours: hours.size, samples: sampleCount }
}

/** 某端点距离上次实测多久（毫秒），没测过返回 Infinity */
function ageOf(host, ip, now = Date.now()) {
  const entry = ips.get(`${String(host).toLowerCase()}|${ip}`)
  if (!entry || entry.n === 0) return Infinity
  return now - entry.at
}

/** 端点当前的粗分类，给探针调度用：bad 要探得更勤，才能快速判死/复活 */
function classify(host, ip, now = Date.now()) {
  const entry = ips.get(`${String(host).toLowerCase()}|${ip}`)
  if (!entry || entry.n === 0) return 'unknown'
  const age = now - entry.at
  if (entry.ratio < 0.35) return 'bad'
  if (entry.ratio < 0.7) return 'weak'
  return age > 60_000 ? 'stale' : 'good'
}

export {
  SEG_HALF_LIFE_MS, IP_HALF_LIFE_MS, FRESH_HALF_LIFE_MS, TOD_MIN_SAMPLES, EXPLORE_RATE, SPEED_REF_MS, SPEED_UNKNOWN,
  segOf, decayFactor, recordOutcome, scoreOf, rankCandidates, hourFactor, speedFactor,
  segRatio, ipRatio, freshness, resetHealth, snapshot, healthStats, ageOf, classify,
}

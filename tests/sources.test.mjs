/**
 * sources.mjs 单测：纯函数解析 + 可注入假源验证聚合/去重/失败隔离/超时
 *
 * 这里不发起任何真实网络请求：
 *   · parseHostsText / parseCommunityJson / deriveRanges 只吃字符串/数组
 *   · resolveAll 一律注入假 queryUdp 与假 fetcher（连默认解析器/默认 DoH 都不碰）
 *   · loadCommunity 一律注入假 fetcher（覆盖三个默认 URL，但不真的 fetch）
 */
import test from 'node:test'
import assert from 'node:assert/strict'

import {
  DEFAULT_RESOLVERS, DEFAULT_DOH_ENDPOINTS, COMMUNITY_SOURCES,
  resolveAll, loadCommunity, parseHostsText, parseCommunityJson, deriveRanges,
} from '../sources.mjs'

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

/* ------------------------------------------------------------------ *
 * 纯函数：parseHostsText
 * ------------------------------------------------------------------ */

test('parseHostsText：跳过注释/空行/非法行，支持 CRLF、行尾注释、一行多域名，只留 GitHub 域名', () => {
  const text = [
    '\uFEFF# GitHub520 Host Start',
    '',
    '20.27.177.113 github.com\r\n',
    '140.82.112.3   api.github.com   github.com  # 行尾注释',
    '140.82.112.3\tgithub.com\traw.githubusercontent.com',
    '1.2.3.4 example.com',
    'not-an-ip github.com',
    '999.1.1.1 err.github.com',
    '8.8.8.8',
    '140.82.112.3 bad..github.com github.com',
    '185.199.108.153 WWW.GitHub.COM',
    '185.199.108.154 GitHub.IO.',
    '1.2.3.4 github.com#紧贴域名的注释',
    '   # 只有空白和注释',
  ].join('\n')

  const map = parseHostsText(text)

  // 键按首次出现顺序；域名统一小写；非 GitHub 域名被忽略；非法行没有打断后面的解析
  assert.deepEqual([...map.keys()], ['github.com', 'api.github.com', 'raw.githubusercontent.com', 'www.github.com', 'github.io'])
  assert.deepEqual(map.get('github.com'), ['20.27.177.113', '140.82.112.3', '1.2.3.4'], '同域多 IP 保留顺序并去重；坏域名不污染同行的好域名')
  assert.deepEqual(map.get('api.github.com'), ['140.82.112.3'])
  assert.deepEqual(map.get('raw.githubusercontent.com'), ['140.82.112.3'])
  assert.deepEqual(map.get('www.github.com'), ['185.199.108.153'], '大小写规整为小写')
  assert.deepEqual(map.get('github.io'), ['185.199.108.154'], '末尾根点被规整掉')
  assert.equal(map.has('example.com'), false, '不含 github 的域名不入表')
  assert.equal(map.has('err.github.com'), false, 'IP 非法的行整行跳过')
  assert.equal(map.has('bad..github.com'), false, '域名非法的字段跳过')
  assert.equal([...map.values()].flat().includes('999.1.1.1'), false)
  assert.equal([...map.values()].flat().includes('8.8.8.8'), false, '没有域名的裸 IP 行跳过')
})

test('parseHostsText：非字符串输入返回空 Map，不抛异常', () => {
  for (const bad of [null, undefined, 42, {}, ['20.27.177.113 github.com'], Buffer.from('20.27.177.113 github.com')]) {
    const map = parseHostsText(bad)
    assert.ok(map instanceof Map)
    assert.equal(map.size, 0)
  }
  assert.equal(parseHostsText('').size, 0)
  assert.equal(parseHostsText('# 全是注释\r\n\r\n').size, 0)
})

/* ------------------------------------------------------------------ *
 * 纯函数：parseCommunityJson
 * ------------------------------------------------------------------ */

test('parseCommunityJson：正常二元组按域名聚合、去重，缺字段/类型不对/非 GitHub 的畸形条目逐条跳过', () => {
  const text = JSON.stringify([
    ['20.27.177.113', 'github.com'],
    ['140.82.112.3', 'API.GitHub.COM'],
    ['20.27.177.113', 'github.com'],
    ['185.199.108.153', 'raw.githubusercontent.com'],
    ['1.2.3.4', 'example.com'],
    ['999.1.1.1', 'bad.github.com'],
    ['20.27.177.999', 'bad-ip.github.com'],
    ['20.27.177.113'],
    [null, 'nullip.github.com'],
    ['not-an-ip', 'github.com'],
    ['20.27.177.115', null],
    ['20.27.177.116', 123],
    'github.com',
    null,
    42,
    { ip: '20.27.177.117', host: 'obj.github.com' },
    [],
  ])

  const map = parseCommunityJson(text)

  assert.deepEqual([...map.keys()], ['github.com', 'api.github.com', 'raw.githubusercontent.com'])
  assert.deepEqual(map.get('github.com'), ['20.27.177.113'], '重复二元组去重；坏条目没有带入非法 IP')
  assert.deepEqual(map.get('api.github.com'), ['140.82.112.3'], '域名统一小写')
  assert.deepEqual(map.get('raw.githubusercontent.com'), ['185.199.108.153'])
  assert.equal(map.has('example.com'), false, '非 GitHub 域名被忽略')
  assert.equal(map.has('bad.github.com'), false)
  assert.equal(map.has('nullip.github.com'), false)
  assert.equal(map.has('bad-ip.github.com'), false)
})

test('parseCommunityJson：非数组/坏 JSON/非字符串一律返回空 Map，不抛异常', () => {
  const badInputs = [
    '', '[]', '{}', '{"github.com":["20.27.177.113"]}', '{"hosts":[]}', '"github.com"', '123', 'null', 'true',
    '[', '[["20.27.177.113","github.com"]', '\uFEFFnot json',
    null, undefined, 42, {}, { github: ['20.27.177.113'] },
  ]
  for (const bad of badInputs) {
    const map = parseCommunityJson(bad)
    assert.ok(map instanceof Map, `输入 ${String(bad)} 应返回 Map`)
    assert.equal(map.size, 0, `输入 ${String(bad)} 应是空 Map`)
  }
  // 容错：已经 JSON.parse 过的数组也可直接传入
  const preParsed = parseCommunityJson([['20.27.177.113', 'github.com']])
  assert.deepEqual(preParsed.get('github.com'), ['20.27.177.113'])
})

/* ------------------------------------------------------------------ *
 * 纯函数：deriveRanges
 * ------------------------------------------------------------------ */

test('deriveRanges：同 /24 去重、非法 IP 跳过、保持网段首次出现的输入顺序', () => {
  const ips = [
    '20.27.177.113',
    '140.82.112.3',
    '20.27.177.9',       // 与第一项同段
    'not-an-ip',
    null,
    123,
    '20.205.243.166',
    '140.82.112.200',    // 与第二项同段
    '999.1.1.1',
    '256.27.177.1',
    '::1',
    '1.2.3.999',
    '20.27.177.200',     // 又一次同段
    ' 8.8.8.8 ',         // 带空白的不是合法 IP，跳过
    '8.8.8.8',
    '20.27.177.113',
  ]
  assert.deepEqual(deriveRanges(ips), [
    '20.27.177.0/24',
    '140.82.112.0/24',
    '20.205.243.0/24',
    '8.8.8.0/24',
  ])
})

test('deriveRanges：limit 上限生效（默认 32，可覆盖为更小值，0/负数返回空），非数组不抛', () => {
  const many = Array.from({ length: 40 }, (_, i) => `10.0.${i}.${i + 1}`)
  const byDefault = deriveRanges(many)
  assert.equal(byDefault.length, 32, '默认上限 32')
  assert.equal(byDefault[0], '10.0.0.0/24')
  assert.equal(byDefault[31], '10.0.31.0/24')

  assert.deepEqual(deriveRanges(many, { limit: 2 }), ['10.0.0.0/24', '10.0.1.0/24'])
  assert.deepEqual(deriveRanges(many, { limit: 1 }), ['10.0.0.0/24'])
  assert.deepEqual(deriveRanges(many, { limit: 0 }), [])
  assert.deepEqual(deriveRanges(many, { limit: -5 }), [])
  // 上限是在跳过非法项之后计数的
  assert.deepEqual(deriveRanges(['bad', '10.0.5.9', '10.0.4.2', '10.0.5.100', '10.0.6.1'], { limit: 2 }), ['10.0.5.0/24', '10.0.4.0/24'])
  // 输入不足 32 段时全部保留
  assert.equal(deriveRanges(many.slice(0, 3)).length, 3)

  assert.deepEqual(deriveRanges(null), [])
  assert.deepEqual(deriveRanges(undefined), [])
  assert.deepEqual(deriveRanges([]), [])
  assert.deepEqual(deriveRanges(many, null), byDefault, '第二个参数传 null 也不抛，按默认上限')
})

/* ------------------------------------------------------------------ *
 * 默认源清单（只做静态断言，不发请求）
 * ------------------------------------------------------------------ */

test('默认源清单：UDP 多解析器、DoH 至少覆盖阿里与 DNSPod、社区清单覆盖三个指定 URL', () => {
  assert.ok(DEFAULT_RESOLVERS.length >= 4, '默认应有多个 UDP 解析器')
  assert.equal(new Set(DEFAULT_RESOLVERS).size, DEFAULT_RESOLVERS.length, '默认解析器不重复')
  assert.ok(DEFAULT_DOH_ENDPOINTS.includes('https://dns.alidns.com/resolve'))
  assert.ok(DEFAULT_DOH_ENDPOINTS.includes('https://doh.pub/dns-query'))
  assert.deepEqual(COMMUNITY_SOURCES.map((s) => s.url), [
    'https://raw.hellogithub.com/hosts.json',
    'https://raw.hellogithub.com/hosts',
    'https://gitlab.com/ineo6/hosts/-/raw/master/hosts',
  ])
  assert.deepEqual(COMMUNITY_SOURCES.map((s) => s.format), ['json', 'hosts', 'hosts'])
})

/* ------------------------------------------------------------------ *
 * resolveAll：只注入假 queryUdp / 假 fetcher
 * ------------------------------------------------------------------ */

test('resolveAll：多 UDP + 双 DoH 并行聚合，按源顺序去重；单源失败只进 errors，不拖累其它源', async () => {
  const udpCalls = []
  const udpDelays = { u1: 25, u3: 5 } // u1 配置在前却最晚完成，用来证明结果顺序不依赖完成先后
  const queryUdp = async (host, server, timeoutMs) => {
    udpCalls.push({ host, server, timeoutMs })
    await sleep(udpDelays[server] ?? 0)
    if (server === 'u2') throw new Error('SERVFAIL 上游拒绝')
    if (server === 'u1') return ['20.27.177.113', '20.27.177.113', '140.82.112.3']
    if (server === 'u3') return ['140.82.112.3', '20.205.243.166', 'not-an-ip', null]
    return []
  }
  const dohCalls = []
  const fetcher = async (url, init) => {
    dohCalls.push(url)
    assert.ok(init && init.signal instanceof AbortSignal, 'DoH 请求必须带超时 signal')
    assert.equal(init.headers.accept, 'application/dns-json')
    if (url.startsWith('https://dns.alidns.com/resolve')) {
      await sleep(10)
      return new Response(JSON.stringify({
        Status: 0,
        Answer: [
          { type: 5, data: 'github.com.' },
          { type: 1, data: '20.27.177.113' },
          { type: 1, data: '4.149.173.80' },
          { type: 1, data: '999.1.1.1' },
          { type: 28, data: '::1' },
        ],
      }), { status: 200 })
    }
    if (url.startsWith('https://doh.pub/dns-query')) return new Response('busy', { status: 503 })
    throw new Error(`测试未配置的 URL：${url}`)
  }

  const res = await resolveAll('GitHub.COM', {
    timeoutMs: 1000,
    resolvers: ['u1', 'u2', 'u3', 'u1'],
    dohEndpoints: ['https://dns.alidns.com/resolve', 'https://doh.pub/dns-query'],
    queryUdp,
    fetcher,
  })

  assert.deepEqual(res.ips, ['20.27.177.113', '140.82.112.3', '20.205.243.166', '4.149.173.80'],
    '按 resolvers → dohEndpoints 顺序拼接去重；CNAME/AAAA/非法 IP 不进入结果')
  assert.deepEqual(Object.keys(res.perSource), [
    'udp:u1', 'udp:u2', 'udp:u3', 'doh:https://dns.alidns.com/resolve', 'doh:https://doh.pub/dns-query',
  ])
  assert.deepEqual(res.perSource['udp:u1'], ['20.27.177.113', '140.82.112.3'])
  assert.deepEqual(res.perSource['udp:u2'], [], '失败的源在 perSource 里是空数组')
  assert.deepEqual(res.perSource['udp:u3'], ['140.82.112.3', '20.205.243.166'])
  assert.deepEqual(res.perSource['doh:https://dns.alidns.com/resolve'], ['20.27.177.113', '4.149.173.80'])
  assert.deepEqual(res.perSource['doh:https://doh.pub/dns-query'], [])

  assert.equal(res.errors.length, 2, '只有两个失败源进 errors')
  assert.match(res.errors[0], /^udp:u2: .*SERVFAIL/)
  assert.match(res.errors[1], /^doh:https:\/\/doh\.pub\/dns-query: HTTP 503$/)

  assert.equal(udpCalls.length, 3, '重复配置的 u1 只查一次')
  assert.deepEqual(udpCalls.map((c) => c.server), ['u1', 'u2', 'u3'])
  assert.ok(udpCalls.every((c) => c.host === 'github.com'), '传给解析器的域名统一小写')
  assert.ok(udpCalls.every((c) => c.timeoutMs === 1000), '总预算小于 UDP 单源上限时按总预算')
  assert.deepEqual(dohCalls, [
    'https://dns.alidns.com/resolve?name=github.com&type=A',
    'https://doh.pub/dns-query?name=github.com&type=A',
  ])
})

test('resolveAll：UDP 全部失败时，并行的 DoH 仍能兜底产出 IP（含最小假响应对象）', async () => {
  const started = []
  const queryUdp = async (host, server) => {
    started.push(`udp:${server}`)
    throw new Error('UDP 53 被拦截')
  }
  const fetcher = async (url) => {
    const which = url.includes('alidns') ? 'ali' : 'dnspod'
    started.push(which)
    if (which === 'ali') {
      return new Response(JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '140.82.112.3' }] }), { status: 200 })
    }
    // 只实现 ok/status/json 的最小假响应，也必须被接受
    return { ok: true, status: 200, json: async () => ({ Status: 0, Answer: [{ type: 1, data: '20.205.243.166' }] }) }
  }

  const res = await resolveAll('api.github.com', {
    timeoutMs: 500,
    resolvers: ['223.5.5.5', '119.29.29.29'],
    dohEndpoints: ['https://dns.alidns.com/resolve', 'https://doh.pub/dns-query'],
    queryUdp,
    fetcher,
  })

  assert.deepEqual(res.ips, ['140.82.112.3', '20.205.243.166'])
  assert.deepEqual(res.perSource['udp:223.5.5.5'], [])
  assert.deepEqual(res.perSource['udp:119.29.29.29'], [])
  assert.equal(res.errors.length, 2)
  assert.ok(res.errors.every((e) => /UDP 53 被拦截/.test(e)))
  // 三个源在同一轮同步启动，没有等 UDP 超时才去问 DoH
  assert.deepEqual(started, ['udp:223.5.5.5', 'udp:119.29.29.29', 'ali', 'dnspod'])
})

test('resolveAll：挂死的 UDP 与无视 AbortSignal 的 DoH 都在预算内返回，快源结果不受影响', async () => {
  const signals = []
  const queryUdp = (host, server) => {
    if (server === 'fast') return Promise.resolve(['20.27.177.113'])
    return new Promise(() => {}) // 永不 settle
  }
  const fetcher = (url, init) => {
    signals.push(init.signal)
    return new Promise(() => {}) // 故意不理会 signal，验证外层硬超时
  }

  const t0 = Date.now()
  const res = await resolveAll('github.com', {
    timeoutMs: 60,
    resolvers: ['fast', 'hung'],
    dohEndpoints: ['https://dns.alidns.com/resolve'],
    queryUdp,
    fetcher,
  })
  const elapsed = Date.now() - t0

  assert.ok(elapsed >= 50 && elapsed < 1000, `总预算约 60ms，实际 ${elapsed}ms（不能被挂死源无界拖住）`)
  assert.deepEqual(res.ips, ['20.27.177.113'], '快源已有结果，照常返回')
  assert.deepEqual(res.perSource['udp:fast'], ['20.27.177.113'])
  assert.deepEqual(res.perSource['udp:hung'], [])
  assert.deepEqual(res.perSource['doh:https://dns.alidns.com/resolve'], [])
  assert.equal(res.errors.length, 2)
  assert.match(res.errors.find((e) => e.startsWith('udp:hung:')), /超时/)
  assert.match(res.errors.find((e) => e.startsWith('doh:')), /超时/)
  assert.equal(signals.length, 1)
  await sleep(10)
  assert.equal(signals[0].aborted, true, 'AbortSignal.timeout 到点后应处于 aborted 状态')
})

test('resolveAll：无效域名不发任何查询，返回空结果和中文错误', async () => {
  let called = 0
  const res = await resolveAll('bad host!', {
    queryUdp: async () => { called += 1; return [] },
    fetcher: async () => { called += 1; return new Response('[]', { status: 200 }) },
  })
  assert.equal(called, 0)
  assert.deepEqual(res.ips, [])
  assert.deepEqual(res.perSource, {})
  assert.equal(res.errors.length, 1)
  assert.match(res.errors[0], /无效域名/)
})

/* ------------------------------------------------------------------ *
 * loadCommunity：只注入假 fetcher
 * ------------------------------------------------------------------ */

const DEFAULT_URLS = COMMUNITY_SOURCES.map((s) => s.url)

test('loadCommunity：三个默认社区源并行抓取，JSON 二元组与 hosts 文本都能合并，去重并过滤非法/无关条目', async () => {
  const calls = []
  const jsonBody = JSON.stringify([
    ['20.27.177.113', 'github.com'],
    ['185.199.108.153', 'raw.githubusercontent.com'],
    ['1.2.3.4', 'example.com'],
    ['not-an-ip', 'bad.github.com'],
    ['20.27.177.113'],
    ['140.82.112.3', 'api.github.com'],
  ])
  const hellogithubHosts = [
    '# GitHub520 Host Start',
    '20.27.177.113 github.com',
    '140.82.112.3\tgithub.com',
    '185.199.108.153 raw.githubusercontent.com',
    '1.2.3.4 example.com',
    '8.8.8.8',
    '# GitHub520 Host End',
    '',
  ].join('\r\n')
  const gitlabHosts = [
    '# gitlab hosts',
    '140.82.112.3 github.com',
    '20.205.243.166 api.github.com',
    '20.205.243.166 gist.github.com',
  ].join('\n')

  const fetcher = async (url, init) => {
    calls.push(url)
    assert.ok(init && init.signal instanceof AbortSignal, '每个社区源请求都要带超时 signal')
    if (url === DEFAULT_URLS[0]) return new Response(jsonBody, { status: 200, headers: { 'content-type': 'application/json' } })
    if (url === DEFAULT_URLS[1]) return new Response(hellogithubHosts, { status: 200 })
    if (url === DEFAULT_URLS[2]) return { ok: true, status: 200, text: async () => gitlabHosts }
    throw new Error(`测试未配置的 URL：${url}`)
  }

  const { map, sources } = await loadCommunity({ fetcher, timeoutMs: 1000 })

  assert.deepEqual(calls, DEFAULT_URLS, '三个默认 URL 在同一轮全部启动，顺序与配置一致')
  assert.deepEqual(sources, [
    { url: DEFAULT_URLS[0], ok: true, count: 3, error: null },
    { url: DEFAULT_URLS[1], ok: true, count: 3, error: null },
    { url: DEFAULT_URLS[2], ok: true, count: 3, error: null },
  ])
  assert.deepEqual([...map.entries()], [
    ['github.com', ['20.27.177.113', '140.82.112.3']],
    ['raw.githubusercontent.com', ['185.199.108.153']],
    ['api.github.com', ['140.82.112.3', '20.205.243.166']],
    ['gist.github.com', ['20.205.243.166']],
  ], 'host 与 IP 都按首次出现顺序去重；非 GitHub 域名/非法条目不入表')
})

test('loadCommunity：一个源抛错、一个源 HTTP 500，其余源照常返回；失败只记在对应源的 error', async () => {
  const urls = ['https://fake.test/a/hosts.json', 'https://fake.test/b/hosts', 'https://fake.test/c/hosts']
  const fetcher = async (url) => {
    if (url === urls[0]) return new Response(JSON.stringify([['20.27.177.113', 'github.com']]), { status: 200 })
    if (url === urls[1]) throw new Error('ECONNRESET 模拟断网')
    return new Response('rate limited', { status: 500 })
  }

  const { map, sources } = await loadCommunity({ fetcher, sources: urls, timeoutMs: 500 })

  assert.deepEqual([...map.entries()], [['github.com', ['20.27.177.113']]])
  assert.equal(sources.length, 3)
  assert.deepEqual(sources[0], { url: urls[0], ok: true, count: 1, error: null })
  assert.deepEqual(sources[1], { url: urls[1], ok: false, count: 0, error: 'ECONNRESET 模拟断网' })
  assert.deepEqual(sources[2], { url: urls[2], ok: false, count: 0, error: 'HTTP 500' })
})

test('loadCommunity：挂死且无视 AbortSignal 的源按预算超时，不拖累其它源', async () => {
  const urls = ['https://fake.test/good.json', 'https://fake.test/hang/hosts']
  let seenSignal = null
  const fetcher = (url, init) => {
    if (url === urls[0]) return Promise.resolve(new Response('[["20.27.177.113","github.com"]]', { status: 200 }))
    seenSignal = init.signal
    return new Promise(() => {}) // 永不 settle，也不监听 abort
  }

  const t0 = Date.now()
  const { map, sources } = await loadCommunity({ fetcher, sources: urls, timeoutMs: 60 })
  const elapsed = Date.now() - t0

  assert.ok(elapsed >= 50 && elapsed < 1000, `每源超时约 60ms，实际 ${elapsed}ms`)
  assert.deepEqual([...map.entries()], [['github.com', ['20.27.177.113']]], '好源的结果照常合并')
  assert.deepEqual(sources[0], { url: urls[0], ok: true, count: 1, error: null })
  assert.deepEqual(sources[1], { url: urls[1], ok: false, count: 0, error: '超时（60ms）' })
  await sleep(10)
  assert.equal(seenSignal.aborted, true, '传给 fetch 的 AbortSignal 到点已 abort')
})

test('loadCommunity：坏 JSON、顶层非数组只记该源失败；只含无关域名的源 ok:true/count:0；整体永不 throw', async () => {
  const urls = [
    'https://fake.test/bad-json.json',
    'https://fake.test/not-array.json',
    'https://fake.test/only-other/hosts',
    'https://fake.test/good.json',
  ]
  const fetcher = async (url) => {
    if (url === urls[0]) return new Response('[["20.27.177.113","github.com"]', { status: 200 }) // 截断的 JSON
    if (url === urls[1]) return new Response('{"github.com":["20.27.177.113"]}', { status: 200 })
    if (url === urls[2]) return new Response('1.2.3.4 example.com\n# 没有 GitHub 条目\n', { status: 200 })
    return new Response('[["20.27.177.113","github.com"]]', { status: 200 })
  }

  const { map, sources } = await loadCommunity({ fetcher, sources: urls, timeoutMs: 500 })

  assert.deepEqual([...map.entries()], [['github.com', ['20.27.177.113']]], '只有好源贡献数据')
  for (let i = 0; i < 2; i++) {
    assert.equal(sources[i].url, urls[i])
    assert.equal(sources[i].ok, false)
    assert.equal(sources[i].count, 0)
  }
  assert.match(sources[0].error, /JSON 解析失败/)
  assert.match(sources[1].error, /顶层不是数组/)
  // HTTP 200、hosts 文本可解析，只是过滤后没有任何 GitHub 条目：不算抓取失败，但 count=0 提醒调用方它没贡献
  assert.deepEqual(sources[2], { url: urls[2], ok: true, count: 0, error: null })
  assert.deepEqual(sources[3], { url: urls[3], ok: true, count: 1, error: null })
})

test('loadCommunity：fetcher 不可用时整体仍正常 resolve，失败写进每个源的 error', async () => {
  const urls = ['https://fake.test/a/hosts', 'https://fake.test/b/hosts']
  const { map, sources } = await loadCommunity({ fetcher: null, sources: urls, timeoutMs: 200 })
  assert.equal(map.size, 0)
  assert.equal(sources.length, 2)
  for (const s of sources) {
    assert.equal(s.ok, false)
    assert.equal(s.count, 0)
    assert.match(s.error, /fetch/)
  }
})

/**
 * DNS 报文编解码单测
 *
 * 覆盖 dnsBuildResponse / dnsParseQuestion 这一对「自己造响应、自己解响应」的往返，
 * 以及 buildQuery → dnsParseQuestion → dnsBuildResponse → parseAnswers 的整条链路。
 * 这些都是纯函数，不碰网络、不读 hosts，可以在中继跑着的时候随时跑。
 */
import test from 'node:test'
import assert from 'node:assert/strict'

import { buildQuery, parseAnswers, dnsParseQuestion, dnsBuildResponse, hijackAddress, HIJACK_ADDRESSES } from '../dns.mjs'

/** 手工拼一个查询，用于构造 buildQuery 造不出来的形态（AAAA、压缩指针） */
function rawQuery(name, type = 1, id = 0x1111) {
  const header = Buffer.alloc(12)
  header.writeUInt16BE(id, 0)
  header.writeUInt16BE(0x0100, 2)
  header.writeUInt16BE(1, 4)
  const labels = name.split('.').filter(Boolean)
  const parts = [header]
  for (const label of labels) {
    const b = Buffer.from(label, 'ascii')
    parts.push(Buffer.from([b.length]), b)
  }
  parts.push(Buffer.from([0]))
  const tail = Buffer.alloc(4)
  tail.writeUInt16BE(type, 0)
  tail.writeUInt16BE(1, 2)
  parts.push(tail)
  return Buffer.concat(parts)
}

test('buildQuery：头部字段与标签编码符合 RFC1035', () => {
  const q = buildQuery('api.github.com', 0x1234)
  assert.equal(q.readUInt16BE(0), 0x1234, 'ID 原样写入')
  assert.equal(q.readUInt16BE(2), 0x0100, 'RD=1')
  assert.equal(q.readUInt16BE(4), 1, 'QDCOUNT=1')
  assert.equal(q.readUInt16BE(6), 0, 'ANCOUNT=0')
  // 12 字节头 + (3+3+6+... 每段 1+len) + 1 结束字节 + 4
  assert.equal(q.length, 12 + (1 + 3) + (1 + 6) + (1 + 3) + 1 + 4)
  assert.equal(q[12], 3, '首个标签长度')
  assert.equal(q.toString('ascii', 13, 16), 'api')
  assert.equal(q[16], 6)
  assert.equal(q.toString('ascii', 17, 23), 'github')
  assert.equal(q[q.length - 5], 0, '名字以 0 结尾')
  assert.equal(q.readUInt16BE(q.length - 4), 1, 'QTYPE=A')
  assert.equal(q.readUInt16BE(q.length - 2), 1, 'QCLASS=IN')
})

test('dnsParseQuestion：能解析回自己造的查询，qEnd 指向问题段末尾', () => {
  const q = buildQuery('api.github.com', 0x1234)
  const parsed = dnsParseQuestion(q)
  assert.equal(parsed.name, 'api.github.com')
  assert.equal(parsed.type, 1)
  assert.equal(parsed.qEnd, q.length)
})

test('dnsParseQuestion：域名统一小写（避免大小写造成池子分裂）', () => {
  const q = buildQuery('WWW.GitHub.COM', 1)
  assert.equal(dnsParseQuestion(q).name, 'www.github.com')
})

test('dnsParseQuestion：AAAA 查询的类型号不被当成 A', () => {
  const q = rawQuery('github.com', 28)
  const parsed = dnsParseQuestion(q)
  assert.equal(parsed.type, 28)
  assert.equal(parsed.qEnd, q.length)
})

test('dnsParseQuestion：畸形报文一律返回 null（不能抛异常打死 DNS 循环）', () => {
  assert.equal(dnsParseQuestion(Buffer.alloc(0)), null, '空报文')
  assert.equal(dnsParseQuestion(Buffer.alloc(11)), null, '不足 12 字节头')
  // 问题段就用压缩指针：说明这是响应而不是查询，不能当查询处理
  const compressed = Buffer.alloc(12 + 2 + 4)
  compressed.writeUInt16BE(1, 4)
  compressed[12] = 0xc0
  compressed[13] = 0x0c
  assert.equal(dnsParseQuestion(compressed), null)
  // 名字之后没有 QTYPE/QCLASS
  const truncated = buildQuery('github.com', 1).subarray(0, buildQuery('github.com', 1).length - 4)
  assert.equal(dnsParseQuestion(truncated), null)
})

test('dnsBuildResponse：头部/问题回显/答案条数与长度都对', () => {
  const query = buildQuery('github.com', 0xabcd)
  const question = dnsParseQuestion(query)
  const ips = ['1.2.3.4', '5.6.7.8']
  const resp = dnsBuildResponse(query, question, ips)

  assert.equal(resp.readUInt16BE(0), 0xabcd, 'ID 与会话一致，客户端才认')
  assert.equal(resp[2], 0x81, 'QR=1 + RD=1')
  assert.equal(resp[3], 0x80, 'RA=1')
  assert.equal(resp.readUInt16BE(4), 1, 'QDCOUNT=1')
  assert.equal(resp.readUInt16BE(6), ips.length, 'ANCOUNT=答案条数')

  const questionLen = question.qEnd - 12
  assert.equal(resp.length, 12 + questionLen + ips.length * 16)
  assert.deepEqual(resp.subarray(12, question.qEnd), query.subarray(12, question.qEnd), '问题段原样回显')

  // 第一条答案的资源记录字段
  const rr = 12 + questionLen
  assert.equal(resp.readUInt16BE(rr), 0xc00c, '名字用指向问题段的压缩指针')
  assert.equal(resp.readUInt16BE(rr + 2), 1, 'TYPE=A')
  assert.equal(resp.readUInt16BE(rr + 4), 1, 'CLASS=IN')
  assert.equal(resp.readUInt32BE(rr + 6), 30, 'TTL=30s（跟随健康度滚得快）')
  assert.equal(resp.readUInt16BE(rr + 10), 4, 'RDLENGTH=4')
  assert.deepEqual([...resp.subarray(rr + 12, rr + 16)], [1, 2, 3, 4])
})

test('编解码往返：buildResponse → parseAnswers 能拿回同样的 IP，顺序不变', () => {
  const ips = ['127.0.0.1', '140.82.112.3', '20.205.243.166', '185.199.111.154', '8.8.4.4', '1.1.1.1', '172.139.64.112', '20.27.177.113']
  const query = buildQuery('codeload.github.com', 0x0f0f)
  const resp = dnsBuildResponse(query, dnsParseQuestion(query), ips)
  assert.deepEqual(parseAnswers(resp), ips)
})

test('dnsBuildResponse：IPv6/空答案（AAAA 回空，逼客户端走 A）', () => {
  const query = rawQuery('github.com', 28)
  const question = dnsParseQuestion(query)
  const resp = dnsBuildResponse(query, question, [])
  assert.equal(resp.readUInt16BE(6), 0, 'ANCOUNT=0')
  assert.equal(resp.length, 12 + (question.qEnd - 12))
  assert.deepEqual(parseAnswers(resp), [])
})

test('parseAnswers：垃圾/截断报文返回空数组而不是抛异常', () => {
  assert.deepEqual(parseAnswers(Buffer.alloc(0)), [])
  assert.deepEqual(parseAnswers(Buffer.alloc(11)), [])
  assert.deepEqual(parseAnswers(Buffer.from('这不是 DNS 报文，只是一串中文', 'utf8')), [])
  const query = buildQuery('github.com', 1)
  // 把查询当响应喂进去：ANCOUNT=0，应当没有任何答案
  assert.deepEqual(parseAnswers(query), [])
})

test('解析器兼容真实上游格式：非 A 记录被跳过，只收 A', () => {
  const query = buildQuery('github.com', 0x2222)
  const question = dnsParseQuestion(query)
  const base = dnsBuildResponse(query, question, ['140.82.112.3'])
  // 在答案区前插一条 CNAME（TYPE=5），验证 parseAnswers 只挑 TYPE=1 且能正确跳过长 rdata
  const qLen = question.qEnd - 12
  const cnameRdata = Buffer.from([0x03, 0x66, 0x6f, 0x6f, 0x00])
  const cname = Buffer.alloc(12 + cnameRdata.length)
  cname.writeUInt16BE(0xc00c, 0)
  cname.writeUInt16BE(5, 2)
  cname.writeUInt16BE(1, 4)
  cname.writeUInt32BE(30, 6)
  cname.writeUInt16BE(cnameRdata.length, 10)
  cnameRdata.copy(cname, 12)
  const mixed = Buffer.concat([base.subarray(0, 12 + qLen), cname, base.subarray(12 + qLen)])
  mixed.writeUInt16BE(2, 6) // ANCOUNT=2
  assert.deepEqual(parseAnswers(mixed), ['140.82.112.3'])
})
test('hijackAddress：不同 GitHub 域名必须拿到不同的回环 IP（否则浏览器会合并连接）', () => {
  const hosts = [
    'github.com', 'api.github.com', 'collector.github.com', 'alive.github.com',
    'github.githubassets.com', 'raw.githubusercontent.com', 'avatars.githubusercontent.com',
    'codeload.github.com', 'gist.github.com', 'objects.githubusercontent.com',
  ]
  const addrs = hosts.map(hijackAddress)

  // 全部落在 127.0.0.2..127.0.0.16，且绝不占用 127.0.0.1
  for (const a of addrs) {
    assert.match(a, /^127\.0\.1\.\d+$/, `回环地址格式不对：${a}`)
    assert.notEqual(a, '127.0.0.1', '127.0.0.1 要留给中继自身，不能被域名占用')
    assert.ok(HIJACK_ADDRESSES.includes(a), `${a} 必须在被监听的地址列表里`)
  }

  // 关键不变量：至少一半域名拿到互不相同的地址（哈希冲突在 15 个槽里不可避免，
  // 但绝不能全部撞到同一个地址——那等于回到了「全合并」的老毛病）
  const distinct = new Set(addrs).size
  assert.ok(distinct >= Math.ceil(hosts.length / 2), `不同地址数 ${distinct} 太少（共 ${hosts.length} 个域名）`)
  assert.ok(new Set(hosts.map(h => hijackAddress(h))).size > 1)

  // 同一个域名必须每次得到同一个地址（否则 DNS 缓存会打架）
  assert.equal(hijackAddress('github.com'), hijackAddress('GITHUB.COM'))
  assert.equal(hijackAddress('github.com'), hijackAddress('github.com'))
})

test('HIJACK_ADDRESSES：监听列表覆盖哈希槽区间且不含 127.0.0.1', () => {
  assert.ok(HIJACK_ADDRESSES.length >= 4)
  assert.equal(new Set(HIJACK_ADDRESSES).size, HIJACK_ADDRESSES.length, '监听地址不能重复')
  assert.ok(!HIJACK_ADDRESSES.includes('127.0.0.1'))
  for (const a of HIJACK_ADDRESSES) assert.match(a, /^127\.0\.1\.([2-9]|[1-3][0-9]|4[01])$/)
})
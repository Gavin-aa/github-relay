/**
 * helloInfo() —— 从 TLS ClientHello 里取 SNI
 *
 * 一半用手工构造的字节（精确控制每个字段与截断位置），
 * 一半用 Node/OpenSSL 真实发出的 ClientHello（证明不是"只认自己造的格式"）。
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import net from 'node:net'
import tls from 'node:tls'

import { helloInfo } from '../mitm.mjs'

const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n, 0); return b }
const u24 = (n) => Buffer.from([(n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff])

/**
 * 造一个结构合法的 ClientHello。
 * record: 16 03 01 len | handshake: 01 len3 | body
 * body: version(2) random(32) sid session ciphers comps extensions
 */
function clientHello(host, { sessionId = Buffer.alloc(32, 0x5a), ciphers = Buffer.from([0x13, 0x01, 0x13, 0x02]), comps = Buffer.from([0x00]), sni = true } = {}) {
  const ext = (type, body) => Buffer.concat([u16(type), u16(body.length), body])
  const exts = []
  if (sni) {
    const name = Buffer.from(host, 'ascii')
    const list = Buffer.concat([Buffer.from([0x00]), u16(name.length), name]) // name_type=host_name
    exts.push(ext(0x0000, Buffer.concat([u16(list.length), list])))
  }
  exts.push(ext(0x000a, Buffer.from([0x00, 0x02, 0x00, 0x1d]))) // supported_groups
  const extBlock = Buffer.concat(exts)

  const body = Buffer.concat([
    Buffer.from([0x03, 0x03]),  // legacy_version
    Buffer.alloc(32, 0xaa),     // random
    Buffer.from([sessionId.length]), sessionId,
    u16(ciphers.length), ciphers,
    Buffer.from([comps.length]), comps,
    u16(extBlock.length), extBlock,
  ])
  const hs = Buffer.concat([Buffer.from([0x01]), u24(body.length), body])
  return Buffer.concat([Buffer.from([0x16, 0x03, 0x01]), u16(hs.length), hs])
}

/** 不带扩展块的 ClientHello（走到 "truncated ClientHello" 分支） */
function clientHelloNoExt(host) {
  const full = clientHello(host)
  const bodyLen = full.readUIntBE(6, 3)
  const body = full.subarray(9, 9 + bodyLen)
  // body = version(2) + random(32) + sidLen(1)+sid + ciphersLen(2)+ciphers + compsLen(1)+comps
  const sidLen = body[34]
  let p = 35 + sidLen
  p += 2 + body.readUInt16BE(p)
  p += 1 + body[p]
  const cut = Buffer.concat([body.subarray(0, p)])
  const hs = Buffer.concat([Buffer.from([0x01]), u24(cut.length), cut])
  return Buffer.concat([Buffer.from([0x16, 0x03, 0x01]), u16(hs.length), hs])
}

test('helloInfo：取出 SNI，并给出可用的字段偏移', () => {
  const buf = clientHello('api.github.com')
  const info = helloInfo(buf)
  assert.equal(info.error, undefined)
  assert.equal(info.host, 'api.github.com')
  assert.equal(buf.subarray(info.nameStart, info.nameStart + info.nameLen).toString('ascii'), 'api.github.com')
  assert.equal(buf.readUInt16BE(info.nameLenOffset), 'api.github.com'.length, 'nameLenOffset 指向名字长度字段')
  assert.equal(buf.readUInt16BE(info.listLenOffset), info.nameLen + 3, 'listLenOffset 指向 SNI 列表长度')
  assert.equal(info.recordEnd, buf.length)
  // record 头 5 字节 + handshake（4 字节头 + body）⇒ handshakeEnd 与 recordEnd 都等于报文末尾
  assert.equal(info.handshakeEnd, buf.length)
  assert.equal(info.singleRecord, true, '单 record 内完成：可整段重放')
})

test('helloInfo：不同长度的域名都能解析（长度字段 2 字节，不是 1 字节）', () => {
  for (const host of ['a.io', 'github.com', 'release-assets.githubusercontent.com', 'x'.repeat(120) + '.example.com']) {
    const info = helloInfo(clientHello(host))
    assert.equal(info.host, host)
  }
})

test('helloInfo：分段到达时返回 incomplete（不能当成错误直接断开）', () => {
  const full = clientHello('github.com')
  for (const n of [0, 1, 4, 5, 8, 9, 20, full.length - 40, full.length - 1]) {
    const info = helloInfo(full.subarray(0, n))
    assert.equal(info.incomplete, true, `截断到 ${n} 字节应判 incomplete，实际 ${JSON.stringify(info)}`)
  }
  assert.equal(helloInfo(full).host, 'github.com', '完整报文仍然解析得出')
})

test('helloInfo：非 TLS 握手 / 非 ClientHello 直接报错', () => {
  const buf = clientHello('github.com')
  const appData = Buffer.from(buf)
  appData[0] = 0x17
  assert.equal(helloInfo(appData).error, 'not a TLS handshake')

  const serverHello = Buffer.from(buf)
  serverHello[5] = 0x02
  assert.equal(helloInfo(serverHello).error, 'not a ClientHello')
})

test('helloInfo：没有 SNI 扩展时报 no SNI（不能瞎猜域名）', () => {
  assert.equal(helloInfo(clientHello('github.com', { sni: false })).error, 'no SNI in ClientHello')
})

test('helloInfo：扩展块被截断时报 truncated ClientHello', () => {
  assert.equal(helloInfo(clientHelloNoExt('github.com')).error, 'truncated ClientHello')
})

test('helloInfo：名字长度超出扩展边界时不越界读取', () => {
  const buf = clientHello('github.com')
  const info = helloInfo(buf)
  // 把名字长度改成超过整个缓冲区，必须落到 error 分支而不是读到越界数据
  const broken = Buffer.from(buf)
  broken.writeUInt16BE(0xffff, info.nameLenOffset)
  const out = helloInfo(broken)
  assert.equal(out.host, undefined)
  assert.ok(out.error, `应报错，实际 ${JSON.stringify(out)}`)
})

test('helloInfo：能解析 OpenSSL 真实发出的 ClientHello（不是只认自己造的格式）', async () => {
  const chunks = []
  const server = net.createServer((conn) => {
    conn.on('error', () => {})
    conn.on('data', (d) => chunks.push(d))
  })
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', resolve)
  })
  const { port } = server.address()
  const client = tls.connect({ host: '127.0.0.1', port, servername: 'real.example.com', rejectUnauthorized: false })
  client.on('error', () => {})

  let info
  const deadline = Date.now() + 5000
  while (Date.now() < deadline) {
    if (chunks.length) {
      info = helloInfo(Buffer.concat(chunks))
      if (!info.incomplete) break
    }
    await new Promise(r => setTimeout(r, 20))
  }
  client.destroy()
  await new Promise(r => server.close(r))

  assert.ok(info, '应当收到 ClientHello')
  assert.equal(info.host, 'real.example.com')
  assert.ok(info.nameStart > 0 && info.nameLen === 'real.example.com'.length)
  assert.equal(info.singleRecord, true)
})

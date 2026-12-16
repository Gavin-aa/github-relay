# github-relay —— 本机 GitHub 中继

> 在本机跑一个 DNS + TLS-SNI 中继，让被污染的 GitHub 域名走「实测可用」的边缘 IP。
> **不做 TLS 解密**（raw.githubusercontent.com 除外，见 MITM 一节），不改一个字节。

一句话数据流：浏览器 →（本机 DNS 回 127.0.0.1）→ 本机 443 中继 →（按 SNI 选 IP、错峰对冲）→ GitHub 边缘。

---

## 0. 图形控制台（GitHub-relay.exe）

除命令行外，仓库还提供 Windows 图形控制台，源码在 `gui/RelayGui.cs`。它可查看 443/53 端口、DNS、本地 CA、自启状态和实时日志，并提供启动 / 停止 / 重启 / 连通自检。

- **直接下载**：从 [Releases](https://github.com/Gavin-aa/github-relay/releases/latest) 下载 `GitHub-relay.exe`，放到仓库根目录（与 `relay.mjs` 同级）。
- **自行编译**（仅用 Windows 自带的 .NET Framework 4.x `csc.exe`，无第三方依赖）：

  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File .\gui\build.ps1
  ```

  产物为 `gui\dist\GitHub-relay.exe`（构建产物由 `.gitignore` 忽略，不提交进 Git）。
- 首次使用仍需运行 `setup-certs.ps1` 安装本地 CA（否则 `raw.githubusercontent.com` 不可用），并按第 3 节运行 `install.ps1`。双击 exe 会请求管理员权限；非管理员只能查看状态和自检，启动 / 停止 / 重启需要管理员权限。

> `GitHub-relay.exe` 只是控制台：不包含 Node.js 和中继源码，单独拷到其他目录无法工作。

---

## 1. 架构分层

```
                     浏览器 / curl / git
                             │
                             │ ① DNS 查询（系统 DNS 已指向 127.0.0.1）
                             ▼
┌──────────────────────────────────────────────────────────────────────┐
│ dns.mjs        本地 DNS 服务器   127.0.0.1:53 (UDP)                    │
│   · GitHub 域名 A    → 127.0.0.1（把连接送回中继，由中继按健康度选 IP）  │
│   · GitHub 域名 AAAA → 空（强制走 IPv4，IPv6 到 GitHub 应用层不通）      │
│   · MITM 域名   A    → 127.0.0.1                                      │
│   · 其它域名        → 原样转发 223.5.5.5（不干预）                      │
│   出站解析器：UDP 直连 223.5.5.5 / 119.29.29.29，DoH 兜底，缓存 5 分钟   │
└──────────────────────────────────────────────────────────────────────┘
                             │ ② TCP 连 127.0.0.1:443
                             ▼
┌──────────────────────────────────────────────────────────────────────┐
│ relay.mjs      转发编排层      127.0.0.1:443 (TCP)                     │
│   handle()：clienthello → 取 SNI → 选池 → hedgedConnect → 双向 pipe    │
│   · 首个上游字节到达前：任何失败都能换 IP 重放 ClientHello（客户端无感） │
│   · 拿到 ServerHello 后：原样双向转发，端到端 TLS 不被改动              │
└──────────────────────────────────────────────────────────────────────┘
        │                    │                        │
        ▼                    ▼                        ▼
┌───────────────┐  ┌─────────────────────┐  ┌──────────────────────────┐
│ mitm.mjs      │  │ pool.mjs            │  │ log.mjs                  │
│ TLS 层        │  │ 端点池（大脑）       │  │ 日志层                    │
│               │  │                     │  │                          │
│ helloInfo()   │  │ 候选来源：           │  │ relay.log   人读（不变）  │
│  取 SNI+偏移  │  │  种子表 SEED_IPS     │  │ relay.jsonl 结构化旁路    │
│               │  │  TLS 实测校验缓存    │  │            (JSONL)       │
│ MITM：        │  │  段扫描 /24          │  │                          │
│  raw.gh...    │  │  社区清单            │  │ --stats：成功率 /        │
│  本地终止 TLS │  │   DNS                │  │   p50/p90 / 失败 TOP5    │
│  借 objects…  │  │                     │  │                          │
│  的 SNI 连上游│  │ 选点：EWMA + p2c     │  │                          │
│               │  │ 淘汰：异常点驱逐      │  │                          │
│               │  │ 建连：错峰对冲        │  │                          │
│               │  │ 后台：段扫/社区/吞吐  │  │                          │
└───────────────┘  └─────────────────────┘  └──────────────────────────┘
                             │ ③ TLS 到真实边缘（SNI 正确、字节不改）
                             ▼
                   GitHub 边缘 IP :443
```

依赖方向单向，无循环 import：

```
relay.mjs ──► pool.mjs ──► dns.mjs ──► log.mjs
    │             ▲
    └──► mitm.mjs ┘        （mitm 只依赖 pool；pool 只依赖 dns）
```

### 各层职责与关键参数

| 层 | 文件 | 职责 | 关键参数 |
|---|---|---|---|
| 日志 | `log.mjs` | `relay.log`（人读，格式 `[ISO] 内容`）+ `relay.jsonl` + `--stats` | 事件旁路仅在 entry 里 `enableEvents()` 后写盘 |
| DNS | `dns.mjs` | 出站 A 查询解析器（UDP+DoH）、入站 53 服务器 | TTL **30s**；`resolveA` 缓存 **300s**；上游 `223.5.5.5`,`119.29.29.29`；DoH 超时 8s；转发超时 4s |
| 池 | `pool.mjs` | 候选来源、EWMA/p2c 选点、驱逐、对冲建连、段扫描/社区/吞吐 | 见下表 |
| TLS/MITM | `mitm.mjs` | 取 SNI；`raw.githubusercontent.com` 本地终止 TLS 后借别名 SNI 连上游 | 仅 `raw → objects` 一组别名；ALPN 只给 `http/1.1` |
| 编排 | `relay.mjs` | 一条连接的状态机：hello → resolving → connecting → pipe | 空闲超时 **120s**；ClientHello 上限 **64KB**；端口 443/53 |

池参数（`pool.mjs`）：

| 项 | 值 | 为什么 |
|---|---|---|
| 对冲节奏 | 首路立即，之后每 **300ms** 加一路 | 正常只开 1 路，坏 IP 才加码 |
| 沉默剪枝 | **1600ms** 没 ServerHello 就判死换路 | 健康边缘 200~400ms 必回；不让慢的拖到几秒后胜出 |
| 时间预算 | **4500ms** 全灭判死 | 浏览器对首字节的耐心只有几秒 |
| 名额 | `max(3, min(16, 池大小))` | **必须覆盖整个池**（旧版 `ceil(pool/3)` 漏掉了能用的 IP） |
| 成本 | `ewma × (1 + pending)`，未测过 = **400** | p2c + 在途背压，避免全压一个 IP |
| EWMA | 新样本权重 **0.3**（`0.7×旧 + 0.3×新`） | 跟得上抖动，又不被单次尖峰带偏 |
| 首选快路径 | 不比最便宜候选慢 **1.3 倍**且 10 分钟内有效 | 省抽签抖动，但**不钉死**慢机器 |
| 驱逐 | 连续失败 **2** 次起：10s → 20s → 40s → 封顶 **60s** | 单次失败可能是抖动；成功立即解除 |
| 全灭处理 | 整池都试过时失败计数 **−1**（不清零） | 清零会让坏 IP 下一条连接又被抽中（历史 bug） |
| 校验 | 3s 超时 + 按域名的 HTTP 状态白名单 | 光握手不算活：有「握手成功但 vhost 不对/RST」的 IP |
| 校验缓存 | 15 分钟后台刷新，绝不阻塞握手 | 有旧缓存先用旧的，同时后台单飞刷新 |
| 吞吐惩罚 | `bps / 3MB/s` 比例，地板 **0.02**，30 分钟内有效 | 首字节快 ≠ 传得快（实测差 140 倍）；只对 codeload / release-assets |
| 后台任务 | 预热 8 分钟；段扫描 45s 后每 10 分钟；社区清单 20s 后每 30 分钟；吞吐 30s 后约 10 分钟（±20% 抖动） | 错峰，避免和用户刚打开浏览器抢带宽 |

---

## 2. 文件清单

| 文件 | 作用 |
|---|---|
| `relay.mjs` | **入口**：监听 443、连接编排、`--selftest` / `--stats` |
| `pool.mjs` | 端点池：校验、选点、驱逐、对冲、段扫描、吞吐探测，以及端口/超时常量 |
| `dns.mjs` | DNS 编解码、出站解析器、入站 53 服务器 |
| `mitm.mjs` | ClientHello 解析（`helloInfo`）、MITM 隧道 |
| `log.mjs` | 日志 + JSONL 旁路 + `--stats` 报表 |
| `tests/` | 86 个单测/集成测试（`node --test`） |
| `gui/RelayGui.cs` | Windows 图形控制台源码（WinForms，.NET Framework 4.x） |
| `gui/build.ps1` | 编译图形控制台，生成 `gui/dist/GitHub-relay.exe`（不纳入 Git） |
| `relayctl.ps1` | 11 项控制台菜单（状态/启停/日志/自检/自启/证书/诊断包/恢复出厂） |
| `install.ps1` / `uninstall.ps1` | 一键安装 / 一键回滚（对称，UTF-8 BOM） |
| `watchdog.ps1` | 每 5 分钟由计划任务调用，只在 443 不在时拉起 |
| `setup-certs.ps1` / `setup-admin.ps1` | 签本地 CA / 清 hosts 死记录 + 改 DNS（历史脚本） |
| `relay.log` / `relay.jsonl` | 人读日志 / 结构化事件 |
| `relay-ips.json` | 已验证端点缓存（校验结果，删掉会重新实测） |
| `certs/` | `ca.cer` + `mitm.pfx`（**不要外传**，见第 5 节） |
| `.backup/` | 拆分前的单文件备份 + 一次性拆分/校验脚本（可保留，也可删） |

> `relay.mjs` 末尾有一段**兼容层**：把 `pickNext / poolFor / hedgeWidthFor / noteSuccess /
> noteFailure / getStat / stats / preferred / SEED_IPS / hedgedConnect / helloInfo / dns* /
> wanted / resolveA` 再导出一遍，所以老脚本 `_selftest_picker.mjs` 仍然 `import './relay.mjs'` 就能用。

---

## 3. 常用命令

```powershell
# 起服务（前台调试）
cd <项目目录>
node relay.mjs

# 跑全部测试（86 个，约 10 秒；不需要停服务）
node --test tests/*.test.mjs

# 结构化统计（读 relay.jsonl）
node relay.mjs --stats

# 只做 DNS 自检（不监听）
node relay.mjs --selftest

# 安装 / 回滚
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\uninstall.ps1

# 编译图形控制台（产物 gui\dist\GitHub-relay.exe）
powershell -NoProfile -ExecutionPolicy Bypass -File .\gui\build.ps1
```

`--stats` 输出示例（真实运行结果）：

```
relay.jsonl: <项目目录>\relay.jsonl
事件 39 条   时间 2026-11-29T04:44:37.446Z → 2026-11-29T04:46:43.809Z

成功率
  relay      100.0%（9/9）
  connect    100.0%（9/9）
  mitm       100.0%（3/3）
  drop       0.0%（0/1）
  validate   100.0%（7/7）
  throughput 100.0%（10/10）

建连延迟（connect 成功样本 9 条）
  p50 211ms   p90 388ms   avg 247ms   max 388ms

失败 TOP5 · 按域名
      1  github.com
失败 TOP5 · 按 IP
      1  20.247.166.64
```

JSONL 每行固定字段：`ts / kind / host / ip / ms / ok / reason`，
`kind ∈ {connect, relay, drop, mitm, validate, throughput}`。`relay.log` 的格式与拆分前**逐字节一致**。

---

## 4. 故障排查手册（分层判定）

从下往上排查，**每一步只看一个判据**。先记住两句话：
`relay.log` 记「判决」，`relay.jsonl` 记「每一次尝试」；`RELAY_DEBUG=1` 打开的 debug 行会打出 ClientHello 偏移和每一路对冲。

### L0 进程与端口

```powershell
netstat -ano | Select-String '127.0.0.1:443\s+.*LISTENING'   # TCP 443
netstat -ano -p UDP | Select-String '127.0.0.1:53'          # UDP 53
Get-Content <项目目录>\relay.log -Tail 20
```

- 两个都没有 → 进程没起或起来了又崩了。看 `relay.log` 末尾有没有
  `uncaughtException` / `unhandledRejection` / `process exit code=`；
  512 行不是崩溃、`EADDRINUSE` 才是（443 被别的程序占了）。
- 只有 443、没有 53 → DNS 监听失败（`DNS 监听失败：EADDRINUSE/EACCES`），
  此时仍能用（靠 hosts），但「DNS 回 127.0.0.1」这条路断了。
- 拉起：`install.ps1 -NoTasks -NoDns`（不需要提权）。

### L1 hosts / DNS 是否指向中继

```powershell
Resolve-DnsName github.com -Type A | Select-Object -ExpandProperty IPAddress
```

- 期望 **127.0.0.1**。若得到真实 IP：系统 DNS 没指到 127.0.0.1（`Get-DnsClientServerAddress -AddressFamily IPv4`），
  或 53 没在听。此时中继收不到连接 —— 这是「浏览器直接走真实 IP」的唯一解释。
- 若解析**失败**：DNS 指向 127.0.0.1 但进程没跑（L0）。
- 若 hosts 里有 `127.0.0.1 github.com` 这类残留：也能让连接回来，但会和本方案打架，用 `setup-admin.ps1` 清掉。

### L2 TCP SYN 是否被丢

判据：**连不上**（`curl: (28) Connection timed out` / 浏览器 `ERR_CONNECTION_TIMED_OUT`）。
这是「上游 IP 被丢 SYN」的典型表现，和 TLS 无关。

```powershell
# 绕开中继，直连某个候选 IP，看 TCP 层通不通
curl.exe -sS --ssl-no-revoke --max-time 10 -o NUL -w "%{http_code} %{time_total}s" `
  --resolve "github.com:443:140.82.112.3" https://github.com/
```

- 直连超时 + 换几个 IP 都超时 → 是一批 IP 被丢 SYN（**换 IP 就有救**）。
  中继侧应看到 `no working endpoint for github.com (tried …)` 或
  `drop …: all upstream attempts failed (N tried of M)`；
  `relay.jsonl` 里 `kind=connect ok=false reason=timeout|ETIMEDOUT`。
- 补偿手段：等社区清单刷新（每 30 分钟）、或手工把可用 IP 加进 `SEED_IPS`（`pool.mjs`）。

### L3 TLS 是否被 RST

判据：**连上了但握手被掐**（`curl: (35) schannel: failed to receive handshake`、
`curl: (56) schannel: server closed abruptly (missing close_notify)`、浏览器 `ERR_CONNECTION_RESET`）。

三种成因，看日志区分：

| 日志 | 含义 | 处理 |
|---|---|---|
| `drop …: upstream error: ECONNRESET` | 已提交（收到过 ServerHello）后被掐 | 该 IP 已被 `penalize`，下一条会换；不行就等驱逐 TTL |
| `drop …: all upstream attempts failed (N tried of M)` | 所有候选都没在预算内说话 | 换 IP（段扫描/社区清单）；或整段封锁，见第 6 节 |
| `drop …: raw.githubusercontent.com 被网络按 SNI 阻断…` | 该域名只有代理能救 | 装 CA 走 MITM，或换真代理 |

### L4 vhost 是否正确

判据：**TLS 通了但内容是错的**（301 循环、403 错误页、`unknown domain`）。
成因：IP 在服务别的 vhost（codeload 的边缘只对 codeload 回 200）。

```powershell
# 用正确的 SNI + Host 直连该 IP，看状态码是否符合该域名的白名单
curl.exe -sS --ssl-no-revoke -o NUL -w "%{http_code}\n" --resolve "codeload.github.com:443:140.82.113.9" `
  https://codeload.github.com/git/git/tar.gz/refs/tags/v2.43.0
```

- 期望 `200`。`301/403` 说明这台 IP 不该给这个 vhost 用。
- 中继里的白名单在 `pool.mjs` 的 `VALIDATE_RULES`（每个域名一组可接受的状态码，
  例如 release-assets 的 `4xx` 也算活，因为无签名 URL 本来就 403/404）。
- 校验日志：`endpoint <host> -> <ip> (Nms, x/y valid)` —— `x/y` 太小就是污染严重。

### L5 MITM / 本地 CA

判据：只有 `raw.githubusercontent.com` 挂，其它 GitHub 域名正常。

```powershell
Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Subject -like '*DSH Relay Local CA*' } |
  Select-Object Subject, Thumbprint, NotAfter
Get-Content <项目目录>\relay.log -Tail 50 | Select-String 'mitm'
```

- 没有 CA → `raw` 一定失败（本地证书不被信任）。重装：`setup-certs.ps1`，或
  把 `certs\ca.cer` 导入「当前用户 → 受信任的根证书颁发机构」。
- 有 CA 但仍失败：看 `mitm raw.githubusercontent.com 失败：alias objects.githubusercontent.com unreachable: …`
  —— 那是**别名域**的端点池全灭，去查 `objects.githubusercontent.com` 的可用 IP。
- `curl` 报 `CRYPT_E_REVOCATION_OFFLINE` / `SEC_E_UNTRUSTED_ROOT`：加 `--ssl-no-revoke`（见第 6 节）。

---

## 5. 回滚

### 三条命令

```powershell
# 1) 一键卸载：停进程 → DNS 回退 223.5.5.5,119.29.29.29 → 删计划任务 → 问是否删 CA
powershell -NoProfile -ExecutionPolicy Bypass -File <项目目录>\uninstall.ps1

# 2) 万一 uninstall.ps1 没跑成（比如没提权）：至少把 DNS 拨回去，否则 GitHub 会解析到没人监听的 127.0.0.1
Set-DnsClientServerAddress -InterfaceAlias WLAN -ServerAddresses 223.5.5.5,119.29.29.29; Clear-DnsClientCache

# 3) 顺手把本地 CA 拆掉（不影响别的证书；移除后 raw.githubusercontent.com 立即不可用）
Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Subject -like '*DSH Relay Local CA*' } | ForEach-Object { Remove-Item -Path $_.PSPath -Force }
```

`uninstall.ps1` 的顺序（与 `install.ps1` 对称）：
停进程（443/53 监听者 + 命令行含 `relay.mjs` 的 node）→ DNS 回退 → 删
`GitHubAccel-Autostart` / `GitHubAccel-Watchdog` → 可选删 CA（默认 **N**）→ 打印逐项结果。
它**不动** `hosts`（那里只有加速器留下的死记录，已由 `setup-admin.ps1` 清掉），
也**不动** `certs/` 和桌面 `.bat`。

只想临时停 5 分钟、不想动系统设置：`uninstall.ps1 -KeepDns -NoTasks -KeepCa`（不需要提权），
再 `install.ps1 -NoTasks -NoDns` 起来。

### 本地 CA 的风险与卸载路径

**它是什么**：`certs/ca.cer` 是一张自签根证书，`setup-certs.ps1` 把它装进
**当前用户**的「受信任的根证书颁发机构」，`raw.githubusercontent.com` 的证书由它现场签
（`certs/mitm.pfx`，口令 `dshrelay`，就写在 `mitm.mjs` 里）。

**风险（必须知情）**：

1. **这张 CA 能签任何域名**。谁拿到 `certs/mitm.pfx` + 口令，谁就能对任意 HTTPS 站点
   伪造出「本机信任」的证书。`mitm.pfx` 是明文口令保护的，等同于明文放在项目目录里。
2. 影响范围是**当前用户**（`Cert:\CurrentUser\Root`），不是全系统、不影响其它用户；
   但它对该用户的所有浏览器、curl、git 都生效。
3. `raw.githubusercontent.com` 的流量在本机**被解密过再加密**（MITM 的固有代价）；
   其它 GitHub 域名没有这个问题（纯 TCP 转发，端到端 TLS 不变）。
4. 证书有效期到 **2031-11-28**（生成时 +5 年），到期后 `raw` 会开始报不可信，需重签。

**卸载路径**（任选其一，效果相同）：

```powershell
# A. 一键脚本（顺带停服务、回退 DNS）
.\uninstall.ps1            # 交互式问 y/N
.\uninstall.ps1 -Ca        # 直接删，不问

# B. 控制台菜单
.\relayctl.ps1             # → 9 证书管理 → 2 移除 CA

# C. 手动
Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Subject -like '*DSH Relay Local CA*' } | ForEach-Object { Remove-Item -Path $_.PSPath -Force }
```

删完用这条确认（应当没有输出）：

```powershell
Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Subject -like '*DSH Relay Local CA*' }
```

**建议**：不需要 `raw.githubusercontent.com` 时就删掉 CA；不要把 `certs/` 拷给别人或提交进仓库。

---

## 6. 已知限制（做不到的，明确写清楚）

1. **`gist.github.com` 不可用**。它和 `raw.githubusercontent.com` 一样被按 SNI 整条阻断，
   而 gist 没有「同证书下的可用别名」，MITM 也救不了。中继会给一行明确日志后立刻断开，
   而不是让浏览器干等 20 秒。要访问得用真正的代理。
2. **`raw.githubusercontent.com` 依赖本地 CA**。没装 CA 就不可用；装了才有 MITM。
   它的 ALPN 只给 `http/1.1`（不做 h2 解析）。
3. **schannel 客户端必须加 `--ssl-no-revoke`**。`curl`（Windows 自带，走 schannel）和
   PowerShell 的 `Invoke-WebRequest` 会对 MITM 证书做吊销检查，而本地 CA 没有 CRL/OCSP 分发点，
   于是报 `CRYPT_E_REVOCATION_OFFLINE` 或 `(35) schannel: ...`。
   `curl.exe --ssl-no-revoke` 即可；浏览器（Chromium/Firefox）默认不做硬失败，不受影响。
4. **整段 IPv4 封锁窗口无解**。当某一批段同时被丢 SYN / 投毒（实测：`140.82.*` 全超时、
   `20.*` 回的是假 ServerHello 然后 RST），而候选池里的 IP 全部落在被封锁段内时，
   没有任何换 IP / 拆包 / 改写 SNI 的手段能救 —— 只能等窗口过去，或换网络（手机热点/代理）。
   **本次工程化收尾就遇到了这个窗口**：`github.com` 主站全部候选直连都不通，
   而同一时刻 `api.github.com` / `codeload` / `raw` 全部 200。
5. **只有 IPv4**。AAAA 一律回空，IPv6 到 GitHub 这段实测应用层不通。
6. **首个上游字节到达即提交**，之后上游被 RST 只能断开让客户端重连（不能再换 IP 重放）。
   被投毒的「假 ServerHello」会让它把坏 IP 当成好的，代价是这一次连接失败 ——
   靠 `noteFailure` 驱逐，下一条换 IP。
7. **443 / 53 是单点**。进程挂了全断；watchdog 每 5 分钟兜底一次，因此最坏有约 5 分钟空窗。
8. **依赖系统 DNS 指向 127.0.0.1**。若 DNS 被改回公网，浏览器会直接连真实 IP，
   中继收不到连接（此时行为和没装一样，不会更差）。

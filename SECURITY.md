# 安全说明

本项目包含一个**本地 TLS 中间人（MITM）**组件，仅用于 `raw.githubusercontent.com`。
请在使用前读完本文。

## 它做了什么

- 在 `certs/` 下生成一张本地 CA（`CN=DSH Relay Local CA`），安装到**当前用户**的
  「受信任的根证书颁发机构」存储（`Cert:\CurrentUser\Root`，不需要管理员）。
- 用这张 CA 为 `raw.githubusercontent.com`、`*.githubusercontent.com`、
  `gist.github.com`、`gist.githubusercontent.com` 签发叶子证书，由中继在本机终止 TLS，
  再以别名 `objects.githubusercontent.com` 的 SNI 连上游。
- 其余所有域名**不做任何改动**：中继只读 ClientHello 里的 SNI，字节原样转发，
  客户端看到的仍是 GitHub 自己的证书。

## 风险（必须知道）

1. **这张 CA 能签发任何域名的证书**。任何拿到该 CA 私钥的进程，都可以对你这台机器
   实施中间人。私钥存放在当前用户的证书存储中且标记为可导出。
2. `certs/mitm.pfx` 的口令在代码里写死为 `dshrelay`，**没有机密性**。若你把 `certs/`
   目录同步到网盘或提交进仓库，等同于公开私钥。
3. 该信任是**当前用户范围**的，不影响其它 Windows 账户。

## 如何确认它只签了预期的域名

在 PowerShell 里执行：

```powershell
Get-ChildItem Cert:\CurrentUser\Root | Where-Object Subject -like '*DSH Relay Local CA*'
```

再检查中继签出的叶子证书只覆盖上面列出的四个名字（`certs/` 由 `setup-certs.ps1` 生成，
脚本里明文列出 SAN）。

## 如何彻底移除

```powershell
Get-ChildItem Cert:\CurrentUser\Root |
  Where-Object { $_.Subject -like '*DSH Relay Local CA*' } |
  ForEach-Object { Remove-Item -Path $_.PSPath }
```

或运行 `uninstall.ps1` 并按提示选择移除 CA。移除后 `raw.githubusercontent.com` 恢复
为「被阻断」状态（即不可用），其余功能不受影响。

## 报告问题

发现安全问题时请开 issue 并标注 `security`，不要公开粘贴私钥或证书内容。
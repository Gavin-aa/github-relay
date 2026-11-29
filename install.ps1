# GitHub 加速器中继 —— 安装/启动脚本（与 uninstall.ps1 对称）
#
# 做的事（按顺序）：
#   1) 检查管理员权限、node 与各模块语法（坏代码不许注册成开机自启）
#   2) 注册计划任务 GitHubAccel-Autostart（登录自启）与 GitHubAccel-Watchdog（每 5 分钟看门狗）
#   3) 起服务（已在跑就不动）
#   4) 系统 DNS 指向 127.0.0.1（备用 223.5.5.5）
#   5) 逐项验证：443/53 在听、DNS 解出 127.0.0.1、四条回归 200
#
# 用法：
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
#   .\install.ps1 -NoTasks -NoDns      # 只起服务，不碰计划任务/DNS（排查用）
#   .\install.ps1 -NoChecks            # 跳过最后的联网自检
#
# 需要管理员权限（改 DNS、注册计划任务）。UTF-8 with BOM。

[CmdletBinding()]
param(
  [switch]$NoTasks,
  [switch]$NoDns,
  [switch]$NoChecks
)

$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}
try { $Host.UI.RawUI.WindowTitle = 'GitHub 加速器 安装' } catch {}

$root = 'D:\thinking\dsh\github-relay'
$logFile = Join-Path $root 'install.log'
$TASK_AUTOSTART = 'GitHubAccel-Autostart'
$TASK_WATCHDOG = 'GitHubAccel-Watchdog'
$dnsPrimary = @('127.0.0.1', '223.5.5.5')
$modules = @('log.mjs', 'dns.mjs', 'pool.mjs', 'mitm.mjs', 'relay.mjs')

function Log($msg) {
  $line = '[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg
  Write-Host $line
  try { Add-Content -Path $logFile -Value $line -Encoding UTF8 } catch {}
}
function Say($msg, $color = 'Gray') { Write-Host $msg -ForegroundColor $color }

function Test-Admin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $pr = New-Object Security.Principal.WindowsPrincipal($id)
  return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# 端口一律用 netstat 判定：Get-NetTCPConnection / Get-CimInstance 在子进程里偶发返回空，
# 会把"正在运行"误判成"已停止"（relayctl.ps1 里实测过一次）。
function Get-ListenPids($port, $proto) {
  $rows = @(netstat -ano | Select-String ('^\s*' + $proto + '\s+\S*:' + $port + '\s'))
  if ($proto -eq 'TCP') { $rows = @($rows | Select-String 'LISTENING') }
  return @($rows | ForEach-Object { [int](($_.Line -split '\s+')[-1]) })
}
function Get-Port443 { return @(Get-ListenPids 443 'TCP') }
function Get-Port53 { return @(Get-ListenPids 53 'UDP') }

function Resolve-Node {
  $candidates = @(
    'C:\Program Files\nodejs\node.exe',
    (Join-Path $env:ProgramFiles 'nodejs\node.exe')
  )
  foreach ($c in $candidates) { if ($c -and (Test-Path $c)) { return $c } }
  $cmd = Get-Command node -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  return $null
}

function Register-Tasks($node) {
  $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)

  $act = New-ScheduledTaskAction -Execute $node -Argument 'relay.mjs' -WorkingDirectory $root
  $trg = New-ScheduledTaskTrigger -AtLogOn
  Register-ScheduledTask -TaskName $TASK_AUTOSTART -Action $act -Trigger $trg -Settings $set -RunLevel Highest -Force -ErrorAction Stop | Out-Null
  # 注册后必须校验：以前这里不检查返回值，结果任务没建成照样写"已注册"，
  # 直到用户重启才发现没自启（实测踩过）。
  if (-not (Get-ScheduledTask -TaskName $TASK_AUTOSTART -ErrorAction SilentlyContinue)) {
    throw "计划任务 $TASK_AUTOSTART 注册后不存在"
  }
  Log "已注册计划任务 $TASK_AUTOSTART（登录自启，最高权限）"

  $wact = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument ('-NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $root 'watchdog.ps1') + '"')
  # 每 5 分钟重复。注意：不能用 [TimeSpan]::MaxValue —— 它会被序列化成
  # P99999999DT23H59M59S，超出任务 XML 允许范围，注册直接失败（报"值格式错误"）。
  # 这里用 3650 天；若某些系统仍不接受时长，则退回"无限重复"。
  $registered = $false
  try {
    $trgW = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) `
      -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Days 3650)
    Register-ScheduledTask -TaskName $TASK_WATCHDOG -Action $wact -Trigger $trgW -Settings $set -RunLevel Highest -Force -ErrorAction Stop | Out-Null
    $registered = $true
  } catch {
    Log ('带时长注册看门狗失败：' + $_.Exception.Message + '，改用无限重复')
    $trgW = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Minutes 5)
    Register-ScheduledTask -TaskName $TASK_WATCHDOG -Action $wact -Trigger $trgW -Settings $set -RunLevel Highest -Force -ErrorAction Stop | Out-Null
    $registered = $true
  }
  $watchdog = Get-ScheduledTask -TaskName $TASK_WATCHDOG -ErrorAction SilentlyContinue
  if (-not $watchdog) { throw "计划任务 $TASK_WATCHDOG 注册后不存在" }
  $info = Get-ScheduledTaskInfo -TaskName $TASK_WATCHDOG -ErrorAction SilentlyContinue
  Log ("已注册计划任务 $TASK_WATCHDOG（每 5 分钟，State=" + $watchdog.State + "，下次=" + $info.NextRunTime + "）")
}

function Start-Relay($node) {
  if ((Get-Port443).Count -gt 0) { Log '服务已在运行（443 已被占用），跳过启动'; return $true }
  Log '正在启动服务…'
  Start-Process -FilePath 'cmd.exe' -WorkingDirectory $root -WindowStyle Hidden `
    -ArgumentList @('/c', ('start "" /b "' + $node + '" relay.mjs >> relay.stdout.log 2>> relay.stderr.log'))
  for ($i = 0; $i -lt 20; $i++) {
    Start-Sleep -Milliseconds 500
    if ((Get-Port443).Count -gt 0 -and (Get-Port53).Count -gt 0) { break }
  }
  $ok = ((Get-Port443).Count -gt 0)
  if ($ok) { Log ('服务已启动：443=' + (Get-Port443)[0] + '  53=' + $(if ((Get-Port53).Count) { (Get-Port53)[0] } else { '未监听' })) }
  else { Log '[失败] 443 没有起来，请看 relay.log / relay.stderr.log' }
  return $ok
}

function Set-RelayDns {
  $ifaces = @(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses.Count -gt 0 })
  if (-not $ifaces.Count) { Log '[警告] 没找到配置了 DNS 的网卡，跳过'; return }
  foreach ($i in $ifaces) {
    $old = ($i.ServerAddresses -join ',')
    try {
      Set-DnsClientServerAddress -InterfaceAlias $i.InterfaceAlias -ServerAddresses $dnsPrimary -ErrorAction Stop
      Log ("DNS：{0}  {1} -> {2}" -f $i.InterfaceAlias, $old, ($dnsPrimary -join ','))
    } catch {
      Log ("[失败] DNS：{0} 改不了：{1}" -f $i.InterfaceAlias, $_.Exception.Message)
    }
  }
  try { Clear-DnsClientCache } catch {}
}

function Invoke-Checks {
  $fail = 0
  Say ''
  Say '--- 验证 ---' 'Cyan'
  if ((Get-Port443).Count -gt 0) { Say '  443 监听   ✓' 'Green' } else { Say '  443 监听   ✗' 'Red'; $fail++ }
  if ((Get-Port53).Count -gt 0) { Say '  53  监听   ✓' 'Green' } else { Say '  53  监听   ✗（DNS 不工作，但 relay.log 会记一行原因）' 'Red'; $fail++ }

  $ip = ''
  try { $ip = (Resolve-DnsName github.com -Type A -ErrorAction Stop | Where-Object { $_.IPAddress } | Select-Object -First 1).IPAddress } catch {}
  if ($ip -eq '127.0.0.1') { Say '  DNS 指向    ✓ github.com -> 127.0.0.1' 'Green' }
  else { Say ('  DNS 指向    ✗ github.com -> ' + $(if ($ip) { $ip } else { '解析失败' })) 'Red'; $fail++ }

  if ($NoChecks) { return $fail }
  $targets = @(
    @('github.com', 'https://github.com/'),
    @('api.github.com', 'https://api.github.com/rate_limit'),
    @('codeload', 'https://codeload.github.com/git/git/tar.gz/refs/tags/v2.43.0'),
    @('raw（MITM）', 'https://raw.githubusercontent.com/git/git/master/README.md')
  )
  foreach ($t in $targets) {
    $r = & curl.exe -sS --ssl-no-revoke -o NUL -w '%{http_code} %{time_total}s' --max-time 40 $t[1] 2>&1
    $text = ($r -join ' ')
    if ($text.StartsWith('200')) { Say ('  ' + $t[0].PadRight(12) + '✓ ' + $text) 'Green' }
    else { Say ('  ' + $t[0].PadRight(12) + '✗ ' + $text) 'Red'; $fail++ }
  }
  return $fail
}

# ---------------------------------------------------------------- main
Say ''
Say '  GitHub 加速器中继 —— 安装' 'Cyan'
Say ''

if (-not (Test-Path $root)) { Log "[中止] 目录不存在：$root"; exit 1 }

# 提权只在真的要改系统时要求：改 DNS、注册计划任务需要管理员；
# 只起服务（-NoTasks -NoDns）不需要，别让排查场景还得先过一次 UAC。
$needAdmin = (-not $NoTasks) -or (-not $NoDns)
if ($needAdmin -and -not (Test-Admin)) {
  Log '[中止] 需要管理员权限（要改 DNS / 注册计划任务）。'
  Log '       请右键「以管理员身份运行」，或双击桌面的「GitHub加速器.bat」；'
  Log '       只想先把服务起起来可以加 -NoTasks -NoDns（不需要提权）。'
  exit 1
}
if (-not $needAdmin) { Log '未要求提权的操作（-NoTasks -NoDns），以普通权限继续' }

$node = Resolve-Node
if (-not $node) { Log '[中止] 找不到 node.exe，请先安装 Node.js'; exit 1 }
Log "node：$node"

$bad = @()
foreach ($m in $modules) {
  $p = Join-Path $root $m
  if (-not (Test-Path $p)) { $bad += "$m 缺失"; continue }
  $null = & $node --check $p 2>&1
  if ($LASTEXITCODE -ne 0) { $bad += "$m 语法错误" }
}
if ($bad.Count) {
  Log ('[中止] 代码自检不通过：' + ($bad -join '；'))
  exit 1
}
Log ('语法自检通过：' + ($modules -join ', '))

if (-not $NoTasks) {
  try { Register-Tasks $node } catch { Log ('[失败] 注册计划任务：' + $_.Exception.Message) }
} else { Log '按参数跳过计划任务注册（-NoTasks）' }

$started = Start-Relay $node
if (-not $started) { Log '[失败] 服务没能起来，后续 DNS/自检不再执行'; exit 1 }

if (-not $NoDns) { Set-RelayDns } else { Log '按参数跳过 DNS 设置（-NoDns）' }

$fail = Invoke-Checks
Say ''
if ($fail -eq 0) {
  if ($NoChecks) { Log '安装完成：服务在跑、DNS 指向中继（本次按参数跳过了联网自检）' }
  else { Log '安装完成：服务在跑、DNS 指向中继、四条回归全部 200' }
}
else { Log "[注意] 有 $fail 项没通过；服务本身可能仍在跑，请看 README 的排障手册" }
Say ''
exit $(if ($fail -eq 0) { 0 } else { 2 })

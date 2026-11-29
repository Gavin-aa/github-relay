# GitHub 加速器中继 —— 一键卸载/回滚脚本（与 install.ps1 对称）
#
# 做的事（按顺序，任何一步失败都继续往下走，最后统一打印结果）：
#   1) 停进程（443/53 的监听者 + 命令行里带 relay.mjs 的 node）
#   2) 系统 DNS 回退到 223.5.5.5,119.29.29.29（不回退的话 GitHub 会解析失败！）
#   3) 删除计划任务 GitHubAccel-Autostart / GitHubAccel-Watchdog
#   4) 可选移除本地 CA（默认 N；移除后 raw.githubusercontent.com 会不可用）
#   5) 打印逐项结果
#
# 用法：
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\uninstall.ps1
#   .\uninstall.ps1 -Ca           # 连本地 CA 一起删（不问）
#   .\uninstall.ps1 -KeepCa       # 保留 CA，不问（自动化用）
#   .\uninstall.ps1 -KeepDns      # 只停服务，不动 DNS
#   .\uninstall.ps1 -NoTasks      # 保留开机自启/看门狗
#
# 需要管理员权限（改 DNS、删计划任务）。UTF-8 with BOM。

[CmdletBinding()]
param(
  [switch]$Ca,
  [switch]$KeepCa,
  [switch]$KeepDns,
  [switch]$NoTasks
)

$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}
try { $Host.UI.RawUI.WindowTitle = 'GitHub 加速器 卸载' } catch {}

$root = 'D:\thinking\dsh\github-relay'
$logFile = Join-Path $root 'uninstall.log'
$TASK_AUTOSTART = 'GitHubAccel-Autostart'
$TASK_WATCHDOG = 'GitHubAccel-Watchdog'
$dnsFallback = @('223.5.5.5', '119.29.29.29')
$CA_MATCH = '*DSH Relay Local CA*'

$result = [ordered]@{}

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
function Get-ListenPids($port, $proto) {
  $rows = @(netstat -ano | Select-String ('^\s*' + $proto + '\s+\S*:' + $port + '\s'))
  if ($proto -eq 'TCP') { $rows = @($rows | Select-String 'LISTENING') }
  return @($rows | ForEach-Object { [int](($_.Line -split '\s+')[-1]) })
}
function Get-Port443 { return @(Get-ListenPids 443 'TCP') }
function Get-Port53 { return @(Get-ListenPids 53 'UDP') }

Say ''
Say '  GitHub 加速器中继 —— 卸载/回滚' 'Cyan'
Say '  将执行：停进程 → DNS 回退 → 删计划任务 → 可选删 CA' 'Yellow'
Say ''

# 提权只在真的要改系统时要求：改 DNS、删计划任务需要管理员；
# 只停服务 / 只删本地 CA（当前用户证书存储）不需要。
$needAdmin = (-not $KeepDns) -or (-not $NoTasks)
if ($needAdmin -and -not (Test-Admin)) {
  Log '[中止] 需要管理员权限（要回退 DNS / 删计划任务）。'
  Log '       请右键「以管理员身份运行」；只停服务可用 -KeepDns -NoTasks（不需要提权）。'
  exit 1
}
if (-not $needAdmin) { Log '未要求提权的操作（-KeepDns -NoTasks），以普通权限继续' }

# ---------------------------------------------------------------- 1) 停进程
$pids = @()
$pids += (Get-Port443)
$pids += (Get-Port53)
$procs = @(Get-CimInstance Win32_Process -Filter "Name='node.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -like '*relay.mjs*' })
$pids += @($procs | ForEach-Object { [int]$_.ProcessId })
$pids = @($pids | Where-Object { $_ -gt 0 } | Sort-Object -Unique)

if ($pids.Count) {
  foreach ($p in $pids) {
    try { Stop-Process -Id $p -Force -ErrorAction Stop; Log "已停止进程 pid=$p" }
    catch { Log ("[失败] 停 pid=$p：" + $_.Exception.Message) }
  }
} else {
  Log '没有发现正在运行的中继进程'
}
Start-Sleep -Seconds 2
$left443 = @(Get-Port443)
$left53 = @(Get-Port53)
if (-not $left443.Count -and -not $left53.Count) {
  $result['服务已停止'] = '是（443/53 已释放）'
} else {
  $result['服务已停止'] = "否（443=$($left443 -join ',') 53=$($left53 -join ',') 仍在监听）"
}

# ---------------------------------------------------------------- 2) DNS 回退
if ($KeepDns) {
  Log '按参数保留 DNS 不动（-KeepDns）；注意此时 GitHub 将解析到 127.0.0.1 但没人监听'
  $result['DNS'] = '未改动（-KeepDns）'
} else {
  $ifaces = @(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses.Count -gt 0 })
  $done = @()
  foreach ($i in $ifaces) {
    $old = ($i.ServerAddresses -join ',')
    try {
      Set-DnsClientServerAddress -InterfaceAlias $i.InterfaceAlias -ServerAddresses $dnsFallback -ErrorAction Stop
      Log ("DNS 回退：{0}  {1} -> {2}" -f $i.InterfaceAlias, $old, ($dnsFallback -join ','))
      $done += $i.InterfaceAlias
    } catch {
      Log ("[失败] DNS 回退：{0}：{1}" -f $i.InterfaceAlias, $_.Exception.Message)
    }
  }
  try { Clear-DnsClientCache } catch {}
  if ($done.Count) { $result['DNS'] = ($dnsFallback -join ',') + "（$($done -join ',')）" }
  else { $result['DNS'] = '回退失败' }
}

# ---------------------------------------------------------------- 3) 计划任务
if ($NoTasks) {
  Log '按参数保留计划任务（-NoTasks）'
  $result['计划任务'] = '未改动（-NoTasks）'
} else {
  $removed = @()
  foreach ($t in @($TASK_AUTOSTART, $TASK_WATCHDOG)) {
    if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) {
      try {
        Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction Stop
        Log "已删除计划任务 $t"
        $removed += $t
      } catch { Log ("[失败] 删除计划任务 $t：" + $_.Exception.Message) }
    } else {
      Log "计划任务 $t 本来就不存在"
    }
  }
  if ($removed.Count) { $result['计划任务'] = '已删除 ' + ($removed -join ' / ') }
  else { $result['计划任务'] = '无（本来就没注册）' }
}

# ---------------------------------------------------------------- 4) 本地 CA
$cas = @(Get-ChildItem Cert:\CurrentUser\Root -ErrorAction SilentlyContinue | Where-Object { $_.Subject -like $CA_MATCH })
if (-not $cas.Count) {
  Log '本地 CA 本来就没装'
  $result['本地 CA'] = '无'
} else {
  Say ''
  foreach ($c in $cas) { Say ('  找到本地 CA：' + $c.Subject + '  到期 ' + $c.NotAfter) }
  $answer = 'n'
  if ($Ca) { $answer = 'y' }
  elseif ($KeepCa) { $answer = 'n' }
  else { $answer = Read-Host '  移除本地 CA？（移除后 raw.githubusercontent.com 立即不可用）(y/N)' }
  if ($answer -eq 'y') {
    foreach ($c in $cas) {
      try { Remove-Item -Path $c.PSPath -Force -ErrorAction Stop; Log ('已移除 CA：' + $c.Thumbprint) }
      catch { Log ('[失败] 移除 CA ' + $c.Thumbprint + '：' + $_.Exception.Message) }
    }
    $still = @(Get-ChildItem Cert:\CurrentUser\Root -ErrorAction SilentlyContinue | Where-Object { $_.Subject -like $CA_MATCH })
    if (-not $still.Count) { $result['本地 CA'] = '已移除（raw 不再可用）' }
    else { $result['本地 CA'] = "仍有 $($still.Count) 个残留" }
  } else {
    Log '按回答保留本地 CA'
    $result['本地 CA'] = '已保留（raw 仍可用）'
  }
}

# ---------------------------------------------------------------- 5) 结果
Say ''
Say '  === 卸载结果 ===' 'Cyan'
foreach ($k in $result.Keys) { Say ('  {0,-12} {1}' -f $k, $result[$k]) }
Say ''
Say '  说明：' 'DarkGray'
Say '    · hosts 不会还原：里面那些 127.0.0.1 记录是加速器留下的死记录，已由 setup-admin.ps1 清理' 'DarkGray'
Say '    · certs\ 与桌面 .bat 未改动；要重新启用请运行 install.ps1' 'DarkGray'
Say ''
exit 0

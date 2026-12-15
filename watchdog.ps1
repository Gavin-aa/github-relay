# 看门狗：每 5 分钟由计划任务调用
#   1) 服务不在            -> 拉起
#   2) 服务在、但跑太久    -> 重启
#      中继长时间运行会累积端点 EWMA、驱逐记录与校验缓存，症状是「端口仍在监听、
#      TLS 握手能过、但拿不到 HTTP 响应」，重启即恢复。2026-12-13 建连成功率跌到 8%
#      就是这种状态，而旧版看门狗只在 443 没人监听时才动作，抓不到它。
#   两条保险：正在有连接在跑时不重启（等到下一轮），旧进程没退干净就绝不启动新实例。
$root = $PSScriptRoot
$logFile = Join-Path $root 'watchdog.log'
$node = 'C:\Program Files\nodejs\node.exe'
$maxUptimeHours = 12
function Log($m) { Add-Content -Path $logFile -Value ("[{0}] {1}" -f (Get-Date -Format 'MM-dd HH:mm:ss'), $m) -Encoding UTF8 }

function Get-Listeners { @(Get-NetTCPConnection -LocalPort 443 -State Listen -ErrorAction SilentlyContinue) }
function Get-ActiveClients {
  @(Get-NetTCPConnection -LocalPort 443 -State Established -ErrorAction SilentlyContinue |
    Where-Object { $_.RemoteAddress -in @('127.0.0.1', '::1') }).Count
}

$relayPid = $null
$listener = Get-Listeners | Select-Object -First 1

if ($listener) {
  $relayPid = $listener.OwningProcess
  $proc = Get-Process -Id $relayPid -ErrorAction SilentlyContinue
  if (-not $proc) { exit 0 }
  $uptime = (Get-Date) - $proc.StartTime
  if ($uptime.TotalHours -lt $maxUptimeHours) { exit 0 }
  $active = Get-ActiveClients
  $forceFile = Join-Path $PSScriptRoot '.force-restart'
  if ($active -gt 0 -and -not (Test-Path $forceFile)) {
    Log ("中继已运行 {0:N1} 小时，但当前有 {1} 条连接在用，本轮不重启" -f $uptime.TotalHours, $active)
    exit 0
  }
  Log ("中继已运行 {0:N1} 小时，超过阈值 {1} 小时，按计划重启 pid={2}" -f $uptime.TotalHours, $maxUptimeHours, $relayPid)
} else {
  Log '443 未监听，准备拉起中继'
}

# 停掉所有 relay 进程（命令行读不到时，退回用监听端口的 pid）
$relayPids = @()
$relayPids += @(Get-CimInstance Win32_Process -Filter "Name='node.exe'" -ErrorAction SilentlyContinue |
  Where-Object { $_.CommandLine -like '*relay.mjs*' } | Select-Object -ExpandProperty ProcessId)
if ($relayPids.Count -eq 0 -and $relayPid) { $relayPids = @($relayPid) }
foreach ($p in $relayPids) { Stop-Process -Id $p -Force -ErrorAction SilentlyContinue }

# 等端口真正空出来再启动，避免新实例撞 EADDRINUSE 空跑一场
$deadline = (Get-Date).AddSeconds(15)
while ((Get-Date) -lt $deadline) {
  if ((Get-Listeners).Count -eq 0) { break }
  Start-Sleep -Milliseconds 500
}
if ((Get-Listeners).Count -gt 0) {
  Log '旧进程仍占用 443（很可能权限不足，杀不掉），放弃本次重启'
  exit 1
}

# 优先走自启任务，保持和开机一致的启动路径
$started = $false
try { Start-ScheduledTask -TaskName 'GitHubAccel-Autostart' -ErrorAction Stop; $started = $true } catch { }
if (-not $started) {
  Start-Process -FilePath 'cmd.exe' -ArgumentList @('/c', ('start "" /b "' + $node + '" relay.mjs >> relay.stdout.log 2>> relay.stderr.log')) -WorkingDirectory $root -WindowStyle Hidden
}

Start-Sleep -Seconds 8
$after = (Get-Listeners).Count
Log ("看门狗重启完成：443=" + $after)
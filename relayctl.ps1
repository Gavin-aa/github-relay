# GitHub 加速器控制台 —— 由 GitHub加速器.bat 提权后调用
$ErrorActionPreference = 'Continue'
$root = $PSScriptRoot
$iface = (Get-NetAdapter | Where-Object { # GitHub 加速器控制台 —— 由 GitHub加速器.bat 提权后调用
$ErrorActionPreference = 'Continue'
$root = $PSScriptRoot
$node = 'C:\Program Files\nodejs\node.exe'
$log = Join-Path $root 'relay.log'
$dnsPrimary = @('127.0.0.1', '223.5.5.5')
$dnsFallback = @('223.5.5.5', '119.29.29.29')
$TASK_AUTOSTART = 'GitHubAccel-Autostart'
$TASK_WATCHDOG = 'GitHubAccel-Watchdog'

try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}
$Host.UI.RawUI.WindowTitle = 'GitHub 加速器控制台'

function Test-Admin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $p = New-Object Security.Principal.WindowsPrincipal($id)
  return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
$isAdmin = Test-Admin

# 端口与进程都用 netstat 判定：Get-NetTCPConnection/Get-CimInstance 在子进程里偶发返回空，
# 会把"正在运行"误判成"已停止"（实测过一次），netstat 更钝但可靠。
function Get-ListenPids($port, $proto) {
  $rows = @(netstat -ano | Select-String ('^\s*' + $proto + '\s+\S*:' + $port + '\s'))
  if ($proto -eq 'TCP') { $rows = @($rows | Select-String 'LISTENING') }
  return @($rows | ForEach-Object { [int](($_.Line -split '\s+')[-1]) })
}
function Get-RelayProcs {
  $pids = @()
  foreach ($pn in 443, 53) { $pids += (Get-ListenPids $pn 'TCP'); $pids += (Get-ListenPids $pn 'UDP') }
  $pids = @($pids | Sort-Object -Unique)
  return @($pids | ForEach-Object { [pscustomobject]@{ ProcessId = $_ } })
}
function Get-Port443 { return @(Get-ListenPids 443 'TCP') }
function Get-Port53 { return @(Get-ListenPids 53 'UDP') }
function Get-DnsNow { @((Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -eq $iface }).ServerAddresses) }
function Get-CertDays {
  $c = Get-ChildItem Cert:\CurrentUser\Root -ErrorAction SilentlyContinue | Where-Object { $_.Subject -like '*DSH Relay Local CA*' } | Select-Object -First 1
  if (-not $c) { return -1 }
  return [int]($c.NotAfter - (Get-Date)).TotalDays
}
function Get-TaskState($name) {
  $t = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
  if ($t) { return '已启用' }
  return '未启用'
}

function Show-Status {
  $p443 = Get-Port443
  $p53 = Get-Port53
  $procs = @($p443 | ForEach-Object { [pscustomobject]@{ ProcessId = $_ } })
  $dns = Get-DnsNow
  $days = Get-CertDays
  $size = 0
  if (Test-Path $log) { $size = [int]((Get-Item $log).Length / 1KB) }
  $today = (Get-Date).ToString('yyyy-MM-dd')
  $ok = 0; $bad = 0; $pref = '-'
  if (Test-Path $log) {
    $lines = Get-Content $log -Encoding UTF8 -Tail 4000 -ErrorAction SilentlyContinue
    $ok = @($lines | Select-String 'relay github.com').Count
    $bad = @($lines | Select-String 'drop ').Count
    $last = $lines | Select-String 'relay github.com ->' | Select-Object -Last 1
    if ($last) { $pref = ($last.Line -split '-> ')[1] }
  }
  Write-Host ''
  Write-Host ('  服务   ' + $(if ($procs.Count) { ('● 运行中 (pid ' + $procs[0].ProcessId + ')') } else { '○ 已停止' })) -ForegroundColor $(if ($procs.Count) { 'Green' } else { 'Red' })
  Write-Host ('  端口   443 ' + $(if ($p443.Count) { '✓' } else { '✗' }) + '   53 ' + $(if ($p53.Count) { '✓' } else { '✗' }))
  Write-Host ('  DNS    ' + ($dns -join ', ') + '   自启 ' + (Get-TaskState $TASK_AUTOSTART))
  Write-Host ('  证书   ' + $(if ($days -lt 0) { '未安装（raw 不可用）' } else { '本地 CA，剩余 ' + $days + ' 天' }))
  Write-Host ('  近期   成功 ' + $ok + ' 次 / 失败 ' + $bad + ' 次   首选 ' + $pref)
  Write-Host ('  日志   ' + $size + ' KB' + $(if ($isAdmin) { '' } else { '   （非管理员：改 DNS/自启会失败）' }))
  if ($days -ge 0 -and $days -lt 30) { Write-Host '  [警告] CA 证书 30 天内到期，请用菜单 9 重签' -ForegroundColor Yellow }
  Write-Host ''
}

function Start-Relay {
  if ((Get-RelayProcs).Count) { Write-Host '  已在运行，无需启动。' -ForegroundColor Yellow; return }
  Start-Process -FilePath 'cmd.exe' -ArgumentList @('/c', ('start "" /b "' + $node + '" relay.mjs >> relay.stdout.log 2>> relay.stderr.log')) -WorkingDirectory $root -WindowStyle Hidden
  Start-Sleep -Seconds 6
  if ((Get-Port443).Count) { Write-Host '  服务已启动。' -ForegroundColor Green } else { Write-Host '  启动失败，请看菜单 5 的日志。' -ForegroundColor Red; return }
  try {
    foreach ($i in @(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses.Count -gt 0 })) {
      Set-DnsClientServerAddress -InterfaceAlias $i.InterfaceAlias -ServerAddresses $dnsPrimary -ErrorAction Stop
    }
    Clear-DnsClientCache
    Write-Host '  系统 DNS 已指向 127.0.0.1。' -ForegroundColor Green
  } catch {
    Write-Host '  改 DNS 失败（需要管理员权限）。请用桌面「GitHub加速器.bat」启动。' -ForegroundColor Red
  }
}

function Stop-Relay {
  $procs = Get-RelayProcs
  if (-not $procs.Count) { Write-Host '  本来就没在运行。' -ForegroundColor Yellow }
  foreach ($p in $procs) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
  Start-Sleep -Seconds 2
  try {
    foreach ($i in @(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses.Count -gt 0 })) {
      Set-DnsClientServerAddress -InterfaceAlias $i.InterfaceAlias -ServerAddresses $dnsFallback -ErrorAction Stop
    }
    Clear-DnsClientCache
    Write-Host '  已停止，DNS 已回退到 223.5.5.5（否则 GitHub 会解析失败）。' -ForegroundColor Green
  } catch {
    Write-Host '  进程已停，但 DNS 回退失败（需管理员）。当前 DNS 仍指向 127.0.0.1，GitHub 将无法解析！' -ForegroundColor Red
  }
}

function Show-LiveLog {
  if (-not (Test-Path $log)) { Write-Host '  还没有日志。' ; return }
  Write-Host '  （Ctrl+C 返回菜单）' -ForegroundColor DarkGray
  try { Get-Content $log -Encoding UTF8 -Tail 200 -Wait } catch {}
}

function Show-ProblemLog {
  if (-not (Test-Path $log)) { Write-Host '  还没有日志。'; return }
  $n = Read-Host '  看最近多少行（默认 2000）'
  if (-not $n) { $n = 2000 }
  $rows = Get-Content $log -Encoding UTF8 -Tail ([int]$n) | Select-String 'drop |uncaught|ECONNRESET|no working endpoint|attempts failed'
  if (-not $rows) { Write-Host '  这段时间没有异常记录。' -ForegroundColor Green; return }
  $rows | Select-Object -Last 40 | ForEach-Object { '  ' + $_.Line }
  Write-Host ('  共 ' + $rows.Count + ' 条异常。') -ForegroundColor Yellow
}

function Invoke-SelfTest {
  Write-Host '  正在测试（约 20 秒）…'
  $targets = @(
    @('DNS 解析 github.com', 'dns'),
    @('github.com', 'https://github.com/'),
    @('api.github.com', 'https://api.github.com/rate_limit'),
    @('codeload（10MB）', 'https://codeload.github.com/git/git/tar.gz/refs/tags/v2.43.0'),
    @('raw（MITM）', 'https://raw.githubusercontent.com/git/git/master/README.md')
  )
  foreach ($t in $targets) {
    if ($t[1] -eq 'dns') {
      $ip = (Resolve-DnsName github.com -Type A -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress } | Select-Object -First 1).IPAddress
      if ($ip -eq '127.0.0.1') { Write-Host ('  ' + $t[0] + '  → 通过 (127.0.0.1)') -ForegroundColor Green }
      else { Write-Host ('  ' + $t[0] + '  → 失败 (' + $ip + ')，DNS 没指向中继') -ForegroundColor Red }
      continue
    }
    $r = & curl.exe -sS --ssl-no-revoke -o NUL -w '%{http_code} %{time_total}' --max-time 40 $t[1] 2>&1
    $code = ($r -join ' ').Split(' ')[0]
    if ($code -eq '200') { Write-Host ('  ' + $t[0].PadRight(18) + ' → 通过  ' + ($r -join ' ')) -ForegroundColor Green }
    else { Write-Host ('  ' + $t[0].PadRight(18) + ' → 失败  ' + ($r -join ' ')) -ForegroundColor Red }
  }
}

function Show-Endpoints {
  if (-not (Test-Path $log)) { Write-Host '  还没有日志。'; return }
  Write-Host '  最近一次吞吐实测：'
  Get-Content $log -Encoding UTF8 -Tail 5000 | Select-String 'throughput ' | Select-Object -Last 3 | ForEach-Object { '    ' + $_.Line }
  Write-Host '  最近被驱逐/失败：'
  Get-Content $log -Encoding UTF8 -Tail 5000 | Select-String 'no working endpoint|attempts failed' | Select-Object -Last 5 | ForEach-Object { '    ' + $_.Line }
  $a = Read-Host '  要跑端点选择器回归测试吗？需要临时停服务（y/N）'
  if ($a -eq 'y') {
    Stop-Process -Id (Get-RelayProcs).ProcessId -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    & $node (Join-Path $root '_selftest_picker.mjs')
    Write-Host '  测完记得回菜单按 1 重新启动服务。' -ForegroundColor Yellow
  }
}

function Set-Autostart {
  $cur = Get-TaskState $TASK_AUTOSTART
  Write-Host ('  当前：' + $cur)
  $a = Read-Host '  [1] 启用  [2] 关闭  [0] 返回'
  if ($a -eq '1') {
    $act = New-ScheduledTaskAction -Execute $node -Argument 'relay.mjs' -WorkingDirectory $root
    $trg = New-ScheduledTaskTrigger -AtLogOn
    $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    Register-ScheduledTask -TaskName $TASK_AUTOSTART -Action $act -Trigger $trg -Settings $set -RunLevel Highest -Force | Out-Null
    $wact = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $root 'watchdog.ps1') + '"')
    $wtrg = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)
    Register-ScheduledTask -TaskName $TASK_WATCHDOG -Action $wact -Trigger $wtrg -Settings $set -RunLevel Highest -Force | Out-Null
    Write-Host '  已启用：登录自启 + 每 5 分钟看门狗。' -ForegroundColor Green
  } elseif ($a -eq '2') {
    Unregister-ScheduledTask -TaskName $TASK_AUTOSTART -Confirm:$false -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TASK_WATCHDOG -Confirm:$false -ErrorAction SilentlyContinue
    Write-Host '  已关闭自启与看门狗。' -ForegroundColor Yellow
  }
}

function Show-Cert {
  $c = Get-ChildItem Cert:\CurrentUser\Root -ErrorAction SilentlyContinue | Where-Object { $_.Subject -like '*DSH Relay Local CA*' } | Select-Object -First 1
  if (-not $c) { Write-Host '  未安装 CA（raw.githubusercontent.com 会不可用）' -ForegroundColor Yellow }
  else { Write-Host ('  CA：' + $c.Subject + '  到期 ' + $c.NotAfter + '  剩余 ' + [int]($c.NotAfter-(Get-Date)).TotalDays + ' 天') }
  Write-Host '  [1] 重签证书  [2] 移除 CA  [0] 返回'
  $a = Read-Host '  选择'
  if ($a -eq '1') { & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'setup-certs.ps1') }
  elseif ($a -eq '2') {
    $y = Read-Host '  移除后 raw 会失效，确定？(y/N)'
    if ($y -eq 'y') {
      Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Subject -like '*DSH Relay Local CA*' } | Remove-Item -Force
      Write-Host '  已移除。' -ForegroundColor Yellow
    }
  }
}

function Export-Diag {
  $out = Join-Path ([Environment]::GetFolderPath('Desktop')) ('GitHub加速诊断-' + (Get-Date -Format 'MMdd-HHmm') + '.zip')
  $tmp = Join-Path $env:TEMP ('accdiag-' + [guid]::NewGuid().ToString('N').Substring(0, 6))
  New-Item -ItemType Directory -Force -Path $tmp | Out-Null
  if (Test-Path $log) { Get-Content $log -Encoding UTF8 -Tail 2000 | Set-Content (Join-Path $tmp 'relay-tail.log') -Encoding UTF8 }
  $info = @()
  $info += 'time=' + (Get-Date)
  $info += 'procs=' + ((Get-RelayProcs) | ForEach-Object { $_.ProcessId } | Join-String -Separator ',')
  $info += 'dns=' + ((Get-DnsNow) -join ',')
  $info += 'port443=' + (Get-Port443).Count + ' port53=' + (Get-Port53).Count
  $info += 'certDays=' + (Get-CertDays)
  $info += 'autostart=' + (Get-TaskState $TASK_AUTOSTART)
  $info | Set-Content (Join-Path $tmp 'state.txt') -Encoding UTF8
  Copy-Item "$env:WINDIR\System32\drivers\etc\hosts" (Join-Path $tmp 'hosts.txt') -ErrorAction SilentlyContinue
  Compress-Archive -Path (Join-Path $tmp '*') -DestinationPath $out -Force
  Remove-Item $tmp -Recurse -Force
  Write-Host ('  已导出：' + $out) -ForegroundColor Green
}

function Reset-All {
  Write-Host '  将执行：停服务 → DNS 回退 → 关闭自启 → 可选移除 CA' -ForegroundColor Yellow
  $y = Read-Host '  确认？(y/N)'
  if ($y -ne 'y') { return }
  Stop-Relay
  Unregister-ScheduledTask -TaskName $TASK_AUTOSTART -Confirm:$false -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName $TASK_WATCHDOG -Confirm:$false -ErrorAction SilentlyContinue
  Write-Host '  自启已关闭。CA 需在菜单 9 里单独移除。'
}

while ($true) {
  Show-Status
  Write-Host '  [1] 启动服务     [2] 停止服务     [3] 重启服务'
  Write-Host '  [4] 实时日志     [5] 筛查日志     [6] 连通自检'
  Write-Host '  [7] 端点体检     [8] 开机自启     [9] 证书管理'
  Write-Host '  [10] 导出诊断包  [11] 恢复出厂    [0] 退出（不停止服务）'
  Write-Host ''
  $choice = Read-Host '  请选择'
  switch ($choice) {
    '1' { Start-Relay }
    '2' { Stop-Relay }
    '3' { Stop-Relay; Start-Relay }
    '4' { Show-LiveLog }
    '5' { Show-ProblemLog }
    '6' { Invoke-SelfTest }
    '7' { Show-Endpoints }
    '8' { Set-Autostart }
    '9' { Show-Cert }
    '10' { Export-Diag }
    '11' { Reset-All }
    '0' { break }
    default { Write-Host '  没这个选项。' -ForegroundColor Yellow }
  }
  if ($choice -eq '0') { break }
}
.Status -eq 'Up' } | Select-Object -First 1).Name
$node = 'C:\Program Files\nodejs\node.exe'
$log = Join-Path $root 'relay.log'
$dnsPrimary = @('127.0.0.1', '223.5.5.5')
$dnsFallback = @('223.5.5.5', '119.29.29.29')
$TASK_AUTOSTART = 'GitHubAccel-Autostart'
$TASK_WATCHDOG = 'GitHubAccel-Watchdog'

try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}
$Host.UI.RawUI.WindowTitle = 'GitHub 加速器控制台'

function Test-Admin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $p = New-Object Security.Principal.WindowsPrincipal($id)
  return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
$isAdmin = Test-Admin

# 端口与进程都用 netstat 判定：Get-NetTCPConnection/Get-CimInstance 在子进程里偶发返回空，
# 会把"正在运行"误判成"已停止"（实测过一次），netstat 更钝但可靠。
function Get-ListenPids($port, $proto) {
  $rows = @(netstat -ano | Select-String ('^\s*' + $proto + '\s+\S*:' + $port + '\s'))
  if ($proto -eq 'TCP') { $rows = @($rows | Select-String 'LISTENING') }
  return @($rows | ForEach-Object { [int](($_.Line -split '\s+')[-1]) })
}
function Get-RelayProcs {
  $pids = @()
  foreach ($pn in 443, 53) { $pids += (Get-ListenPids $pn 'TCP'); $pids += (Get-ListenPids $pn 'UDP') }
  $pids = @($pids | Sort-Object -Unique)
  return @($pids | ForEach-Object { [pscustomobject]@{ ProcessId = $_ } })
}
function Get-Port443 { return @(Get-ListenPids 443 'TCP') }
function Get-Port53 { return @(Get-ListenPids 53 'UDP') }
function Get-DnsNow { @((Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -eq $iface }).ServerAddresses) }
function Get-CertDays {
  $c = Get-ChildItem Cert:\CurrentUser\Root -ErrorAction SilentlyContinue | Where-Object { $_.Subject -like '*DSH Relay Local CA*' } | Select-Object -First 1
  if (-not $c) { return -1 }
  return [int]($c.NotAfter - (Get-Date)).TotalDays
}
function Get-TaskState($name) {
  $t = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
  if ($t) { return '已启用' }
  return '未启用'
}

function Show-Status {
  $p443 = Get-Port443
  $p53 = Get-Port53
  $procs = @($p443 | ForEach-Object { [pscustomobject]@{ ProcessId = $_ } })
  $dns = Get-DnsNow
  $days = Get-CertDays
  $size = 0
  if (Test-Path $log) { $size = [int]((Get-Item $log).Length / 1KB) }
  $today = (Get-Date).ToString('yyyy-MM-dd')
  $ok = 0; $bad = 0; $pref = '-'
  if (Test-Path $log) {
    $lines = Get-Content $log -Encoding UTF8 -Tail 4000 -ErrorAction SilentlyContinue
    $ok = @($lines | Select-String 'relay github.com').Count
    $bad = @($lines | Select-String 'drop ').Count
    $last = $lines | Select-String 'relay github.com ->' | Select-Object -Last 1
    if ($last) { $pref = ($last.Line -split '-> ')[1] }
  }
  Write-Host ''
  Write-Host ('  服务   ' + $(if ($procs.Count) { ('● 运行中 (pid ' + $procs[0].ProcessId + ')') } else { '○ 已停止' })) -ForegroundColor $(if ($procs.Count) { 'Green' } else { 'Red' })
  Write-Host ('  端口   443 ' + $(if ($p443.Count) { '✓' } else { '✗' }) + '   53 ' + $(if ($p53.Count) { '✓' } else { '✗' }))
  Write-Host ('  DNS    ' + ($dns -join ', ') + '   自启 ' + (Get-TaskState $TASK_AUTOSTART))
  Write-Host ('  证书   ' + $(if ($days -lt 0) { '未安装（raw 不可用）' } else { '本地 CA，剩余 ' + $days + ' 天' }))
  Write-Host ('  近期   成功 ' + $ok + ' 次 / 失败 ' + $bad + ' 次   首选 ' + $pref)
  Write-Host ('  日志   ' + $size + ' KB' + $(if ($isAdmin) { '' } else { '   （非管理员：改 DNS/自启会失败）' }))
  if ($days -ge 0 -and $days -lt 30) { Write-Host '  [警告] CA 证书 30 天内到期，请用菜单 9 重签' -ForegroundColor Yellow }
  Write-Host ''
}

function Start-Relay {
  if ((Get-RelayProcs).Count) { Write-Host '  已在运行，无需启动。' -ForegroundColor Yellow; return }
  Start-Process -FilePath 'cmd.exe' -ArgumentList @('/c', ('start "" /b "' + $node + '" relay.mjs >> relay.stdout.log 2>> relay.stderr.log')) -WorkingDirectory $root -WindowStyle Hidden
  Start-Sleep -Seconds 6
  if ((Get-Port443).Count) { Write-Host '  服务已启动。' -ForegroundColor Green } else { Write-Host '  启动失败，请看菜单 5 的日志。' -ForegroundColor Red; return }
  try {
    foreach ($i in @(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses.Count -gt 0 })) {
      Set-DnsClientServerAddress -InterfaceAlias $i.InterfaceAlias -ServerAddresses $dnsPrimary -ErrorAction Stop
    }
    Clear-DnsClientCache
    Write-Host '  系统 DNS 已指向 127.0.0.1。' -ForegroundColor Green
  } catch {
    Write-Host '  改 DNS 失败（需要管理员权限）。请用桌面「GitHub加速器.bat」启动。' -ForegroundColor Red
  }
}

function Stop-Relay {
  $procs = Get-RelayProcs
  if (-not $procs.Count) { Write-Host '  本来就没在运行。' -ForegroundColor Yellow }
  foreach ($p in $procs) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
  Start-Sleep -Seconds 2
  try {
    foreach ($i in @(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses.Count -gt 0 })) {
      Set-DnsClientServerAddress -InterfaceAlias $i.InterfaceAlias -ServerAddresses $dnsFallback -ErrorAction Stop
    }
    Clear-DnsClientCache
    Write-Host '  已停止，DNS 已回退到 223.5.5.5（否则 GitHub 会解析失败）。' -ForegroundColor Green
  } catch {
    Write-Host '  进程已停，但 DNS 回退失败（需管理员）。当前 DNS 仍指向 127.0.0.1，GitHub 将无法解析！' -ForegroundColor Red
  }
}

function Show-LiveLog {
  if (-not (Test-Path $log)) { Write-Host '  还没有日志。' ; return }
  Write-Host '  （Ctrl+C 返回菜单）' -ForegroundColor DarkGray
  try { Get-Content $log -Encoding UTF8 -Tail 200 -Wait } catch {}
}

function Show-ProblemLog {
  if (-not (Test-Path $log)) { Write-Host '  还没有日志。'; return }
  $n = Read-Host '  看最近多少行（默认 2000）'
  if (-not $n) { $n = 2000 }
  $rows = Get-Content $log -Encoding UTF8 -Tail ([int]$n) | Select-String 'drop |uncaught|ECONNRESET|no working endpoint|attempts failed'
  if (-not $rows) { Write-Host '  这段时间没有异常记录。' -ForegroundColor Green; return }
  $rows | Select-Object -Last 40 | ForEach-Object { '  ' + $_.Line }
  Write-Host ('  共 ' + $rows.Count + ' 条异常。') -ForegroundColor Yellow
}

function Invoke-SelfTest {
  Write-Host '  正在测试（约 20 秒）…'
  $targets = @(
    @('DNS 解析 github.com', 'dns'),
    @('github.com', 'https://github.com/'),
    @('api.github.com', 'https://api.github.com/rate_limit'),
    @('codeload（10MB）', 'https://codeload.github.com/git/git/tar.gz/refs/tags/v2.43.0'),
    @('raw（MITM）', 'https://raw.githubusercontent.com/git/git/master/README.md')
  )
  foreach ($t in $targets) {
    if ($t[1] -eq 'dns') {
      $ip = (Resolve-DnsName github.com -Type A -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress } | Select-Object -First 1).IPAddress
      if ($ip -eq '127.0.0.1') { Write-Host ('  ' + $t[0] + '  → 通过 (127.0.0.1)') -ForegroundColor Green }
      else { Write-Host ('  ' + $t[0] + '  → 失败 (' + $ip + ')，DNS 没指向中继') -ForegroundColor Red }
      continue
    }
    $r = & curl.exe -sS --ssl-no-revoke -o NUL -w '%{http_code} %{time_total}' --max-time 40 $t[1] 2>&1
    $code = ($r -join ' ').Split(' ')[0]
    if ($code -eq '200') { Write-Host ('  ' + $t[0].PadRight(18) + ' → 通过  ' + ($r -join ' ')) -ForegroundColor Green }
    else { Write-Host ('  ' + $t[0].PadRight(18) + ' → 失败  ' + ($r -join ' ')) -ForegroundColor Red }
  }
}

function Show-Endpoints {
  if (-not (Test-Path $log)) { Write-Host '  还没有日志。'; return }
  Write-Host '  最近一次吞吐实测：'
  Get-Content $log -Encoding UTF8 -Tail 5000 | Select-String 'throughput ' | Select-Object -Last 3 | ForEach-Object { '    ' + $_.Line }
  Write-Host '  最近被驱逐/失败：'
  Get-Content $log -Encoding UTF8 -Tail 5000 | Select-String 'no working endpoint|attempts failed' | Select-Object -Last 5 | ForEach-Object { '    ' + $_.Line }
  $a = Read-Host '  要跑端点选择器回归测试吗？需要临时停服务（y/N）'
  if ($a -eq 'y') {
    Stop-Process -Id (Get-RelayProcs).ProcessId -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    & $node (Join-Path $root '_selftest_picker.mjs')
    Write-Host '  测完记得回菜单按 1 重新启动服务。' -ForegroundColor Yellow
  }
}

function Set-Autostart {
  $cur = Get-TaskState $TASK_AUTOSTART
  Write-Host ('  当前：' + $cur)
  $a = Read-Host '  [1] 启用  [2] 关闭  [0] 返回'
  if ($a -eq '1') {
    $act = New-ScheduledTaskAction -Execute $node -Argument 'relay.mjs' -WorkingDirectory $root
    $trg = New-ScheduledTaskTrigger -AtLogOn
    $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    Register-ScheduledTask -TaskName $TASK_AUTOSTART -Action $act -Trigger $trg -Settings $set -RunLevel Highest -Force | Out-Null
    $wact = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $root 'watchdog.ps1') + '"')
    $wtrg = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)
    Register-ScheduledTask -TaskName $TASK_WATCHDOG -Action $wact -Trigger $wtrg -Settings $set -RunLevel Highest -Force | Out-Null
    Write-Host '  已启用：登录自启 + 每 5 分钟看门狗。' -ForegroundColor Green
  } elseif ($a -eq '2') {
    Unregister-ScheduledTask -TaskName $TASK_AUTOSTART -Confirm:$false -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TASK_WATCHDOG -Confirm:$false -ErrorAction SilentlyContinue
    Write-Host '  已关闭自启与看门狗。' -ForegroundColor Yellow
  }
}

function Show-Cert {
  $c = Get-ChildItem Cert:\CurrentUser\Root -ErrorAction SilentlyContinue | Where-Object { $_.Subject -like '*DSH Relay Local CA*' } | Select-Object -First 1
  if (-not $c) { Write-Host '  未安装 CA（raw.githubusercontent.com 会不可用）' -ForegroundColor Yellow }
  else { Write-Host ('  CA：' + $c.Subject + '  到期 ' + $c.NotAfter + '  剩余 ' + [int]($c.NotAfter-(Get-Date)).TotalDays + ' 天') }
  Write-Host '  [1] 重签证书  [2] 移除 CA  [0] 返回'
  $a = Read-Host '  选择'
  if ($a -eq '1') { & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'setup-certs.ps1') }
  elseif ($a -eq '2') {
    $y = Read-Host '  移除后 raw 会失效，确定？(y/N)'
    if ($y -eq 'y') {
      Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Subject -like '*DSH Relay Local CA*' } | Remove-Item -Force
      Write-Host '  已移除。' -ForegroundColor Yellow
    }
  }
}

function Export-Diag {
  $out = Join-Path ([Environment]::GetFolderPath('Desktop')) ('GitHub加速诊断-' + (Get-Date -Format 'MMdd-HHmm') + '.zip')
  $tmp = Join-Path $env:TEMP ('accdiag-' + [guid]::NewGuid().ToString('N').Substring(0, 6))
  New-Item -ItemType Directory -Force -Path $tmp | Out-Null
  if (Test-Path $log) { Get-Content $log -Encoding UTF8 -Tail 2000 | Set-Content (Join-Path $tmp 'relay-tail.log') -Encoding UTF8 }
  $info = @()
  $info += 'time=' + (Get-Date)
  $info += 'procs=' + ((Get-RelayProcs) | ForEach-Object { $_.ProcessId } | Join-String -Separator ',')
  $info += 'dns=' + ((Get-DnsNow) -join ',')
  $info += 'port443=' + (Get-Port443).Count + ' port53=' + (Get-Port53).Count
  $info += 'certDays=' + (Get-CertDays)
  $info += 'autostart=' + (Get-TaskState $TASK_AUTOSTART)
  $info | Set-Content (Join-Path $tmp 'state.txt') -Encoding UTF8
  Copy-Item "$env:WINDIR\System32\drivers\etc\hosts" (Join-Path $tmp 'hosts.txt') -ErrorAction SilentlyContinue
  Compress-Archive -Path (Join-Path $tmp '*') -DestinationPath $out -Force
  Remove-Item $tmp -Recurse -Force
  Write-Host ('  已导出：' + $out) -ForegroundColor Green
}

function Reset-All {
  Write-Host '  将执行：停服务 → DNS 回退 → 关闭自启 → 可选移除 CA' -ForegroundColor Yellow
  $y = Read-Host '  确认？(y/N)'
  if ($y -ne 'y') { return }
  Stop-Relay
  Unregister-ScheduledTask -TaskName $TASK_AUTOSTART -Confirm:$false -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName $TASK_WATCHDOG -Confirm:$false -ErrorAction SilentlyContinue
  Write-Host '  自启已关闭。CA 需在菜单 9 里单独移除。'
}

while ($true) {
  Show-Status
  Write-Host '  [1] 启动服务     [2] 停止服务     [3] 重启服务'
  Write-Host '  [4] 实时日志     [5] 筛查日志     [6] 连通自检'
  Write-Host '  [7] 端点体检     [8] 开机自启     [9] 证书管理'
  Write-Host '  [10] 导出诊断包  [11] 恢复出厂    [0] 退出（不停止服务）'
  Write-Host ''
  $choice = Read-Host '  请选择'
  switch ($choice) {
    '1' { Start-Relay }
    '2' { Stop-Relay }
    '3' { Stop-Relay; Start-Relay }
    '4' { Show-LiveLog }
    '5' { Show-ProblemLog }
    '6' { Invoke-SelfTest }
    '7' { Show-Endpoints }
    '8' { Set-Autostart }
    '9' { Show-Cert }
    '10' { Export-Diag }
    '11' { Reset-All }
    '0' { break }
    default { Write-Host '  没这个选项。' -ForegroundColor Yellow }
  }
  if ($choice -eq '0') { break }
}

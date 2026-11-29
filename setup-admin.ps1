# 需要管理员权限：清理 hosts 死记录 + 把系统 DNS 指向本地中继
# 全程写入 setup-admin.log，便于失败后排查
$ErrorActionPreference = 'Stop'
$logPath = 'D:\thinking\dsh\github-relay\setup-admin.log'
function Write-Log($msg) {
  $line = "[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $msg
  Write-Host $line
  try { Add-Content -Path $logPath -Value $line -Encoding UTF8 } catch {}
}

try {
  Write-Log '=== 开始 ==='
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $pr = New-Object Security.Principal.WindowsPrincipal($id)
  if (-not $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Log '[中止] 没有管理员权限。请双击「启用GitHub加速.bat」，不要直接双击本 ps1。'
    exit 1
  }
  Write-Log '已获得管理员权限'

  $hosts = "$env:WINDIR\System32\drivers\etc\hosts"
  $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
  $backup = "$hosts.bak-$stamp"
  Copy-Item $hosts $backup -Force
  Write-Log "hosts 已备份 -> $backup"

  $lines = @(Get-Content $hosts)
  $kept = New-Object System.Collections.Generic.List[string]
  $removed = 0
  foreach ($line in $lines) {
    $isDead = $false
    if ($line -match '^\s*127\.0\.0\.1\s') {
      if ($line -match '#S302' -or $line -match 'github') { $isDead = $true }
    }
    if ($isDead) { $removed++; continue }
    $kept.Add($line)
  }
  # 先写临时文件再覆盖，避免编码/权限中途失败把 hosts 写坏
  $tmp = "$hosts.new"
  [IO.File]::WriteAllLines($tmp, $kept, (New-Object Text.UTF8Encoding($false)))
  Copy-Item $tmp $hosts -Force
  Remove-Item $tmp -Force
  Write-Log "hosts 清理完成：移除 $removed 条死记录，保留 $($kept.Count) 行"

  $ifaces = @(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses.Count -gt 0 })
  if (-not $ifaces.Count) { Write-Log '[警告] 没找到配置了 DNS 的网卡' }
  foreach ($i in $ifaces) {
    $old = ($i.ServerAddresses -join ',')
    Set-DnsClientServerAddress -InterfaceAlias $i.InterfaceAlias -ServerAddresses @('127.0.0.1', '223.5.5.5')
    Write-Log ("DNS 设置：{0}  {1} -> 127.0.0.1,223.5.5.5" -f $i.InterfaceAlias, $old)
  }
  Clear-DnsClientCache
  Write-Log 'DNS 缓存已清空'

  Write-Log '--- 解析验证 ---'
  foreach ($h in 'github.com', 'raw.githubusercontent.com', 'www.baidu.com') {
    try {
      $ips = @(Resolve-DnsName -Name $h -Type A -ErrorAction Stop | Where-Object { $_.IPAddress } | Select-Object -ExpandProperty IPAddress)
      Write-Log ("  {0,-30} -> {1}" -f $h, ($ips -join ', '))
    } catch {
      Write-Log ("  {0,-30} -> 解析失败: {1}" -f $h, $_.Exception.Message)
    }
  }

  Write-Log '--- 连通验证（经中继）---'
  foreach ($u in 'https://github.com/', 'https://raw.githubusercontent.com/git/git/master/README.md') {
    $out = & curl.exe -sS --ssl-no-revoke -o NUL -w "%{http_code} %{time_total}s" --max-time 20 $u 2>&1
    Write-Log ("  {0,-70} {1}" -f $u, ($out -join ' '))
  }

  Write-Log '=== 完成 ==='
} catch {
  Write-Log ("[错误] " + $_.Exception.Message)
  Write-Log ("[位置] " + $_.InvocationInfo.PositionMessage)
  exit 1
}

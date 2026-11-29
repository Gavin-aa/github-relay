# 注册看门狗计划任务（需管理员）。顺手修掉 install.ps1 里"不校验就记成功"的毛病。
$root = 'D:\thinking\dsh\github-relay'
$logFile = Join-Path $root 'watchdog-register.log'
function Log($m) {
  $line = '[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $m
  Write-Host $line
  Add-Content -Path $logFile -Value $line -Encoding UTF8
}
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$pr = New-Object Security.Principal.WindowsPrincipal($id)
if (-not $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Log '[中止] 需要管理员权限'
  exit 1
}
$act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $root 'watchdog.ps1') + '"')
$set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
$ok = $false
try {
  $trg = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Days 3650)
  Register-ScheduledTask -TaskName 'GitHubAccel-Watchdog' -Action $act -Trigger $trg -Settings $set -RunLevel Highest -Force -ErrorAction Stop | Out-Null
  $ok = $true
  Log '已注册（每 5 分钟，重复 10 年）'
} catch {
  Log ('带时长注册失败：' + $_.Exception.Message)
  try {
    $trg2 = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Minutes 5)
    Register-ScheduledTask -TaskName 'GitHubAccel-Watchdog' -Action $act -Trigger $trg2 -Settings $set -RunLevel Highest -Force -ErrorAction Stop | Out-Null
    $ok = $true
    Log '已注册（每 5 分钟，无限重复）'
  } catch {
    Log ('退一步也失败：' + $_.Exception.Message)
  }
}
$t = Get-ScheduledTask -TaskName 'GitHubAccel-Watchdog' -ErrorAction SilentlyContinue
if ($t) {
  $info = Get-ScheduledTaskInfo -TaskName 'GitHubAccel-Watchdog'
  Log ('校验：State=' + $t.State + '  下次运行=' + $info.NextRunTime)
  if ($t.State -ne 'Ready') { Log '[警告] 状态不是 Ready' }
} else {
  Log '[失败] 任务不存在，注册未生效'
  exit 1
}
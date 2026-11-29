# 修掉计划任务每次执行闪出的控制台窗口（需管理员）
$root = $PSScriptRoot
$logFile = Join-Path $root 'task-hidden-fix.log'
function Log($m) { $l = '[' + (Get-Date -Format 'HH:mm:ss') + '] ' + $m; Write-Host $l; Add-Content -Path $logFile -Value $l -Encoding UTF8 }
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Log '[中止] 需要管理员权限'; exit 1
}
$set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -Hidden

$node = 'C:\Program Files\nodejs\node.exe'
$actA = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument ('//nologo "' + (Join-Path $root 'run-relay-hidden.vbs') + '"') -WorkingDirectory $root
Register-ScheduledTask -TaskName 'GitHubAccel-Autostart' -Action $actA -Trigger (New-ScheduledTaskTrigger -AtLogOn) -Settings $set -RunLevel Highest -Force -ErrorAction Stop | Out-Null
$b = Get-ScheduledTask -TaskName 'GitHubAccel-Autostart' -ErrorAction SilentlyContinue
if (-not $b) { Log '[失败] 自启任务不存在' } else { Log ('自启任务已改为无窗口启动，State=' + $b.State) }

$actW = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument ('//nologo "' + (Join-Path $root 'run-watchdog-hidden.vbs') + '"') -WorkingDirectory $root
$trgW = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Days 3650)
Register-ScheduledTask -TaskName 'GitHubAccel-Watchdog' -Action $actW -Trigger $trgW -Settings $set -RunLevel Highest -Force -ErrorAction Stop | Out-Null
$w = Get-ScheduledTask -TaskName 'GitHubAccel-Watchdog' -ErrorAction SilentlyContinue
if (-not $w) { Log '[失败] 看门狗任务不存在' } else {
  $info = Get-ScheduledTaskInfo -TaskName 'GitHubAccel-Watchdog'
  Log ('看门狗已改为无窗口启动，State=' + $w.State + ' 下次=' + $info.NextRunTime)
}
Log '完成：之后每 5 分钟仍会静默探活，但不会再弹窗口'
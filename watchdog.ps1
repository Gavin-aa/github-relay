# 看门狗：每 5 分钟由计划任务调用，只在服务不在时拉起
$root = 'D:\thinking\dsh\github-relay'
$logFile = Join-Path $root 'watchdog.log'
$node = 'C:\Program Files\nodejs\node.exe'
function Log($m) { Add-Content -Path $logFile -Value ("[{0}] {1}" -f (Get-Date -Format 'MM-dd HH:mm:ss'), $m) -Encoding UTF8 }
$listening = @(Get-NetTCPConnection -LocalPort 443 -State Listen -ErrorAction SilentlyContinue).Count
if ($listening -gt 0) { exit 0 }
$procs = @(Get-CimInstance Win32_Process -Filter "Name='node.exe'" | Where-Object { $_.CommandLine -like '*relay.mjs*' })
foreach ($p in $procs) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 1
Start-Process -FilePath 'cmd.exe' -ArgumentList @('/c', ('start "" /b "' + $node + '" relay.mjs >> relay.stdout.log 2>> relay.stderr.log')) -WorkingDirectory $root -WindowStyle Hidden
Start-Sleep -Seconds 8
$after = @(Get-NetTCPConnection -LocalPort 443 -State Listen -ErrorAction SilentlyContinue).Count
Log ("看门狗拉起服务：443=" + $after)
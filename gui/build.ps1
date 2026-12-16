# 编 GitHub-relay.exe —— 只用 Windows 自带的 .NET Framework 4.x csc.exe，无第三方依赖
$ErrorActionPreference = 'Stop'
$csc = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { throw "找不到 csc.exe：$csc" }
$src  = Join-Path $PSScriptRoot 'RelayGui.cs'
$dist = Join-Path $PSScriptRoot 'dist'
if (-not (Test-Path $dist)) { New-Item -ItemType Directory -Path $dist | Out-Null }
$out  = Join-Path $dist 'GitHub-relay.exe'

& $csc /nologo /target:winexe /optimize+ /codepage:65001 "/out:$out" `
  /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.Net.Http.dll `
  $src
if ($LASTEXITCODE -ne 0) { throw "csc 编译失败，退出码 $LASTEXITCODE" }
if (-not (Test-Path $out)) { throw '编译没有产出 exe' }
$f = Get-Item $out
Write-Host ("已编译：{0}  {1:N0} 字节  {2}" -f $f.Name, $f.Length, $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))

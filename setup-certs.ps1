# 生成本地 CA + MITM 叶子证书，装 CA 到当前用户根存储（不需要管理员）
$ErrorActionPreference = 'Stop'
$dir = (Join-Path $PSScriptRoot 'certs')
New-Item -ItemType Directory -Force -Path $dir | Out-Null

$existingCa = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq 'CN=DSH Relay Local CA' -and $_.HasPrivateKey } | Select-Object -First 1
if ($existingCa) {
  Write-Output "复用已存在的 CA: $($existingCa.Thumbprint)"
  $ca = $existingCa
} else {
  $ca = New-SelfSignedCertificate `
    -Subject 'CN=DSH Relay Local CA' `
    -KeyAlgorithm RSA -KeyLength 3072 `
    -KeyExportPolicy Exportable -KeyUsageProperty Sign `
    -KeyUsage CertSign, CRLSign `
    -CertStoreLocation Cert:\CurrentUser\My `
    -NotAfter (Get-Date).AddYears(5) `
    -TextExtension @('2.5.29.19={critical}{text}ca=1')
  Write-Output "新建 CA: $($ca.Thumbprint)"
}

$dnsNames = @(
  'raw.githubusercontent.com',
  '*.githubusercontent.com',
  'gist.github.com',
  'gist.githubusercontent.com',
  # GitHub 主站：封锁是按 SNI 打的，只有本地终止 TLS 才能把 SNI 换掉，
  # 所以这张叶子证书必须覆盖 github.com 全域（含 assets 域）。
  'github.com',
  'www.github.com',
  '*.github.com',
  'github.githubassets.com',
  '*.githubassets.com',
  'alive.github.com',
  'avatars.githubusercontent.com',
  'codeload.github.com'
)
$leafSubject = 'CN=DSH Relay MITM'
# 复用条件：Subject 对、有私钥、且 SAN 里确实已经有 github.com（否则旧证书不能 MITM 主站）
$existingLeaf = Get-ChildItem Cert:\CurrentUser\My |
  Where-Object {
    $_.Subject -eq $leafSubject -and $_.HasPrivateKey -and
    ($_.DnsNameList.Unicode -contains 'github.com')
  } | Select-Object -First 1
if ($existingLeaf) {
  Write-Output "复用已存在的叶子证书: $($existingLeaf.Thumbprint)"
  $leaf = $existingLeaf
} else {
  $leaf = New-SelfSignedCertificate `
    -Subject $leafSubject `
    -DnsName $dnsNames `
    -Signer $ca `
    -KeyAlgorithm RSA -KeyLength 2048 `
    -KeyExportPolicy Exportable `
    -KeyUsage DigitalSignature, KeyEncipherment `
    -CertStoreLocation Cert:\CurrentUser\My `
    -NotAfter (Get-Date).AddYears(3) `
    -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.1')
  Write-Output "新建叶子证书: $($leaf.Thumbprint)"
}

# 导出私钥 PFX（node 直接吃 pfx）
# 注意：变量不能叫 $pwd —— 它是 PowerShell 的自动变量（当前目录），赋值会被吞掉，
# 结果 -Password 收到一个 PathInfo，导出直接失败（历史上就踩过，PFX 一直是旧的）。
$pfxPass = ConvertTo-SecureString -String 'dshrelay' -Force -AsPlainText
$pfxPath = Join-Path $dir 'mitm.pfx'
Export-PfxCertificate -Cert $leaf -FilePath $pfxPath -Password $pfxPass | Out-Null
Write-Output "PFX: $pfxPath ($((Get-Item $pfxPath).Length) bytes)"

# 装 CA 到当前用户「受信任的根证书颁发机构」
$caCer = Join-Path $dir 'ca.cer'
Export-Certificate -Cert $ca -FilePath $caCer | Out-Null
$already = Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Thumbprint -eq $ca.Thumbprint }
if ($already) {
  Write-Output 'CA 已在当前用户根存储中'
} else {
  Import-Certificate -FilePath $caCer -CertStoreLocation Cert:\CurrentUser\Root | Out-Null
  Write-Output 'CA 已导入当前用户根存储'
}

Write-Output '--- 校验 ---'
Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Subject -eq 'CN=DSH Relay Local CA' } | Select-Object Subject,Thumbprint,NotAfter | Format-List

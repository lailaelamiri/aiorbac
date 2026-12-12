#Requires -RunAsAdministrator
<#
  SOC onboarding for dc01 (generated 2026-12-12 14:51 UTC by admin)
  - trusts the SIEM web CA (LocalMachine\Root) so downloads are verified over TLS
  - trades a one-time token (expires 2026-12-13 14:51 UTC) for this host's shipper client cert
  - installs Winlogbeat 8.19.22 (logs -> 10.10.10.10:5044, mTLS)
  - installs the Velociraptor 0.77.3 client (endpoint response): yes
  Every installer comes from the SIEM itself and is hash-checked before use.
  Usage (elevated PowerShell): powershell -ExecutionPolicy Bypass -File .\soc-onboard-dc01.ps1 [-Force]
#>
param([switch]$Force)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$SocUrl   = 'https://10.10.10.10'
$Token    = 'LJgu6-60xuial-BWzluTkOI9drBxSc6CmBAnud1Cne0'
$Expected = 'dc01'
$InstallVelo = $true
$Wlb  = @{ Name = 'winlogbeat-8.19.22-windows-x86_64.zip';  Algo = 'SHA512';  Hash = '716b18af0c3d72e92ab7906acb1eae310f20685b779a8f8bbc849670a760f10c9fc55bbd628513b1d3de46791e0eb99d9443bccf8797cd0c3358063cc1345ee7' }
$Velo = @{ Name = 'velociraptor-v0.77.3-windows-amd64.msi'; Algo = 'SHA256'; Hash = '097dbfa7b0c15d90c051b4f58852cfbe427130d5a8387210833ccaaf86652ddc' }
$SiemCa = @'
-----BEGIN CERTIFICATE-----
MIIBpDCCAUqgAwIBAgIRAOwqo9o8vrKYPvkYHCbtVGswCgYIKoZIzj0EAwIwMDEu
MCwGA1UEAxMlQ2FkZHkgTG9jYWwgQXV0aG9yaXR5IC0gMjAyNiBFQ0MgUm9vdDAe
Fw0yNjExMTUyMDE0NDJaFw0zNjA5MjMyMDE0NDJaMDAxLjAsBgNVBAMTJUNhZGR5
IExvY2FsIEF1dGhvcml0eSAtIDIwMjYgRUNDIFJvb3QwWTATBgcqhkjOPQIBBggq
hkjOPQMBBwNCAATgweox5dtQtBZavhEGQEfIQxnfcvidQO2Ef7j4GnBa0GvyiaUJ
PkHoPXwtOxb69Eb66TUPhiCsj5gjP7oFf22Eo0UwQzAOBgNVHQ8BAf8EBAMCAQYw
EgYDVR0TAQH/BAgwBgEB/wIBATAdBgNVHQ4EFgQU8pSiRv7bNjGWh57qLSkE5U0O
yjowCgYIKoZIzj0EAwIDSAAwRQIgUBJ1i4FBZGLKSJvL4+PTXArN340ehNM/9IHG
6TywYsICIQDLL5/TLGaq0qJCqh0943HZOORMmcuOoTQps3zqtddZJg==
-----END CERTIFICATE-----
'@
$Base = 'C:\ProgramData\SOC'
$Utf8 = New-Object System.Text.UTF8Encoding($false)

function Step($m) { Write-Host "==> $m" -ForegroundColor Cyan }
function Report($status, $detail) {
  try {
    $b = @{ token = $Token; status = $status; detail = "$detail"; hostname = $script:Fqdn } | ConvertTo-Json
    Invoke-RestMethod -Method Post -Uri "$SocUrl/api/onboard/report" -ContentType 'application/json' -Body $b | Out-Null
  } catch { }
}
function Get-Verified($f) {
  $dst = Join-Path "$Base\downloads" $f.Name
  Invoke-WebRequest -UseBasicParsing -Uri "$SocUrl/onboard/files/$($f.Name)" -OutFile $dst
  $h = (Get-FileHash -Algorithm $f.Algo -Path $dst).Hash.ToLower()
  if ($h -ne $f.Hash) { Remove-Item $dst -Force; throw "hash mismatch for $($f.Name)" }
  return $dst
}

try {
  # 1. Right machine?
  $me = $env:COMPUTERNAME.ToLower()
  try { $script:Fqdn = ([System.Net.Dns]::GetHostEntry($env:COMPUTERNAME)).HostName.ToLower() } catch { $script:Fqdn = $me }
  $exp = $Expected.ToLower()
  if (-not $Force -and $exp -ne $me -and $exp -ne $script:Fqdn -and $exp.Split('.')[0] -ne $me) {
    throw "This script was generated for '$Expected' but this computer is '$me' ($script:Fqdn). Re-run with -Force to continue anyway."
  }

  # 2. Trust the SIEM web CA (public certificate only).
  Step 'Trusting the SIEM web CA'
  $tmp = [IO.Path]::GetTempFileName()
  [IO.File]::WriteAllText($tmp, $SiemCa, $Utf8)
  Import-Certificate -FilePath $tmp -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
  Remove-Item $tmp -Force

  # 3. Enrol: one-time token -> client certificate for this host.
  Step 'Enrolling with the SIEM (one-time token)'
  $body = @{ token = $Token; hostname = $script:Fqdn; os = 'windows' } | ConvertTo-Json
  $enr = Invoke-RestMethod -Method Post -Uri "$SocUrl/api/onboard/enroll" -ContentType 'application/json' -Body $body
  if ($enr.warning) { Write-Warning $enr.warning }
  New-Item -ItemType Directory -Force -Path "$Base\certs", "$Base\logs", "$Base\downloads" | Out-Null
  icacls "$Base\certs" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
  [IO.File]::WriteAllText("$Base\certs\ca.crt", $enr.ca_cert, $Utf8)
  [IO.File]::WriteAllText("$Base\certs\client.crt", $enr.client_cert, $Utf8)
  [IO.File]::WriteAllText("$Base\certs\client.key", $enr.client_key, $Utf8)

  # 4. Winlogbeat
  Step "Installing Winlogbeat $($Wlb.Name)"
  $zip = Get-Verified $Wlb
  $dir = 'C:\Program Files\Winlogbeat'
  if (Get-Service winlogbeat -ErrorAction SilentlyContinue) { Stop-Service winlogbeat -Force }
  $x = "$Base\downloads\winlogbeat"
  if (Test-Path $x) { Remove-Item -Recurse -Force $x }
  Expand-Archive -Path $zip -DestinationPath $x
  $inner = Get-ChildItem $x -Directory | Select-Object -First 1
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  Copy-Item -Recurse -Force "$($inner.FullName)\*" $dir
  [IO.File]::WriteAllText("$dir\winlogbeat.yml", $enr.winlogbeat_yml, $Utf8)
  & "$dir\winlogbeat.exe" test config -c "$dir\winlogbeat.yml" --path.home "$dir" | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'winlogbeat test config failed' }
  if (-not (Get-Service winlogbeat -ErrorAction SilentlyContinue)) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$dir\install-service-winlogbeat.ps1" | Out-Null
  }
  Start-Service winlogbeat
  $out = & "$dir\winlogbeat.exe" test output -c "$dir\winlogbeat.yml" --path.home "$dir" 2>&1 | Out-String
  if ($LASTEXITCODE -ne 0) { Write-Warning "Winlogbeat cannot reach the SIEM yet (firewall allowlist?):`n$out" } else { Write-Host '    shipping to the SIEM: OK' }

  # 5. Velociraptor client
  if ($InstallVelo) {
    Step "Installing the Velociraptor client $($Velo.Name)"
    $msi = Get-Verified $Velo
    $p = Start-Process msiexec.exe -ArgumentList "/i `"$msi`" /qn /norestart" -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Velociraptor MSI failed with exit code $($p.ExitCode)" }
    $vdir = 'C:\Program Files\Velociraptor'
    [IO.File]::WriteAllText("$vdir\client.config.yaml", $enr.velociraptor_config, $Utf8)
    Restart-Service Velociraptor
  }

  Report 'ok' "winlogbeat + $(if ($InstallVelo) { 'velociraptor' } else { 'no velociraptor' })"
  Step "Done. $script:Fqdn should appear in the SIEM within a few minutes (Log Search, Response > Endpoints)."
} catch {
  Report 'failed' $_.Exception.Message
  Write-Error "Onboarding failed: $($_.Exception.Message)"
  exit 1
}

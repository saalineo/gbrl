param(
    [string]$OutDir = "dist",
    [string]$CertThumbprint = ""
)

$ErrorActionPreference = "Stop"

$stage = Join-Path $OutDir "gbrl-windows-amd64"
New-Item -ItemType Directory -Force -Path $stage | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $stage "rules") | Out-Null

go build -o (Join-Path $stage "gbrl-watch.exe") ./cmd/gbrl-watch
go build -o (Join-Path $stage "gbrl-gate.exe") ./cmd/gbrl-gate
Copy-Item -Path "rules/*.yaml" -Destination (Join-Path $stage "rules") -Force
Copy-Item -Path "LICENSE","README.md" -Destination $stage -Force

if ($CertThumbprint -ne "") {
    signtool sign /sha1 $CertThumbprint /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 (Join-Path $stage "gbrl-watch.exe")
    signtool sign /sha1 $CertThumbprint /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 (Join-Path $stage "gbrl-gate.exe")
}

$zipPath = Join-Path $OutDir "gbrl-windows-amd64.zip"
if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
Compress-Archive -Path "$stage\*" -DestinationPath $zipPath
Write-Host "Packaged $zipPath"

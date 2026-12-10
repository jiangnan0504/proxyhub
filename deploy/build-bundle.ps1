<#
.SYNOPSIS
  Build a self-contained ProxyHub offline bundle for a fresh Debian VPS.

.DESCRIPTION
  Produces dist\proxyhub-bundle-<arch>-<tag>.tar.gz containing:
    compose.yaml, images.tar, install-debian13.sh, image-tag, VERSION

  Upload the bundle and the installer to the VPS, then run:
    bash install-debian13.sh --ip <public-ip> --bundle <bundle.tar.gz>

  This avoids building Node/Python on a small VPS and works with a private
  GitHub repository and private GHCR packages.
#>

param(
  [string]$Tag = "0.2.0",
  [ValidateSet("linux/amd64", "linux/arm64")]
  [string]$Platform = "linux/amd64",
  [string]$OutputDir = "dist",
  [switch]$NoBuild
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Arch = if ($Platform -eq "linux/arm64") { "arm64" } else { "amd64" }
$Stage = Join-Path $Root "$OutputDir\proxyhub-bundle-$Arch"
$Bundle = Join-Path $Root "$OutputDir\proxyhub-bundle-$Arch-$Tag.tar.gz"
$ImagesTar = Join-Path $Stage "images.tar"

function Invoke-Docker {
  param([string[]]$DockerArgs)
  & docker @DockerArgs
  if ($LASTEXITCODE -ne 0) { throw "docker $($DockerArgs -join ' ') failed with exit code $LASTEXITCODE" }
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
  throw "Docker is required. Install Docker Desktop or use the GitHub Actions workflow."
}

New-Item -ItemType Directory -Force -Path $Stage | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $Root $OutputDir) | Out-Null

if (-not $NoBuild) {
  Write-Host "[1/5] Building backend image ($Platform)"
  Invoke-Docker -DockerArgs @("build", "--platform", $Platform, "-t", "proxyhub-backend:$Tag", (Join-Path $Root "backend"))

  Write-Host "[2/5] Building frontend image ($Platform)"
  Invoke-Docker -DockerArgs @("build", "--platform", $Platform, "-t", "proxyhub-frontend:$Tag", (Join-Path $Root "frontend"))
} else {
  Write-Host "[1/5] Skipping image build (-NoBuild)"
}

Write-Host "[3/5] Saving images"
Invoke-Docker -DockerArgs @("save", "-o", $ImagesTar, "proxyhub-backend:$Tag", "proxyhub-frontend:$Tag")

Write-Host "[4/5] Staging bundle"
Copy-Item (Join-Path $Root "compose.prebuilt.yaml") (Join-Path $Stage "compose.yaml") -Force
Copy-Item (Join-Path $PSScriptRoot "install-debian13.sh") (Join-Path $Stage "install-debian13.sh") -Force
Set-Content -Path (Join-Path $Stage "image-tag") -Value $Tag -Encoding ascii
Set-Content -Path (Join-Path $Stage "VERSION") -Value "tag=$Tag`nplatform=$Platform`nbuilt=$((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))" -Encoding ascii

$Readme = @"
ProxyHub offline bundle

1. Upload this directory (or the .tar.gz) to the VPS.
2. Run:
   bash install-debian13.sh --ip <public-ip> --bundle <bundle.tar.gz>
3. Open http://<public-ip>/ and log in with the printed credentials.

The bundle contains prebuilt Docker images. No Node/Python build is needed.
"@
Set-Content -Path (Join-Path $Stage "README.txt") -Value $Readme -Encoding ascii

Write-Host "[5/5] Creating $Bundle"
$TarExe = (Get-Command tar.exe -ErrorAction SilentlyContinue).Source
if (-not $TarExe) { throw "tar.exe is required (included with Windows 10+)." }
& $TarExe -czf $Bundle -C $Stage .
if ($LASTEXITCODE -ne 0) { throw "tar failed with exit code $LASTEXITCODE" }

$Hash = (Get-FileHash -Algorithm SHA256 -Path $Bundle).Hash.ToLowerInvariant()
Set-Content -Path "$Bundle.sha256" -Value "$Hash  $(Split-Path -Leaf $Bundle)" -Encoding ascii
$SizeMb = [math]::Round((Get-Item $Bundle).Length / 1MB, 1)
Write-Host ""
Write-Host "Bundle : $Bundle"
Write-Host "Size   : $SizeMb MB"
Write-Host "SHA256 : $Hash"
Write-Host ""
Write-Host "Upload:"
Write-Host "  scp `"$Bundle`" root@VPS:/root/"
Write-Host "  ssh root@VPS `"bash /root/install-debian13.sh --ip <public-ip> --bundle /root/$(Split-Path -Leaf $Bundle)`""

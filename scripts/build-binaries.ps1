# Build the Linux/ARMv7 binaries of the LG VPN service.
#
# Requirements: Go 1.26 toolchain (portable copy is fine) on Windows or Linux.
# sing-box is built separately from its own source tree; see README.
#
# All binaries are fully static: CGO is disabled, so they carry no glibc
# dependency and run on the TV's glibc 2.19 without touching system libraries.

param(
  [string]$Go = "",
  [string]$Out = ""
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
if (-not $Out) { $Out = Join-Path $root "build\artifacts" }
New-Item -ItemType Directory -Force -Path $Out | Out-Null

if (-not $Go) {
  if ($env:LGVPN_GO) { $Go = $env:LGVPN_GO }
  elseif (Test-Path "C:\Temp\tools\go\bin\go.exe") { $Go = "C:\Temp\tools\go\bin\go.exe" }
  elseif (Test-Path "C:\Temp\go126\go\bin\go.exe") { $Go = "C:\Temp\go126\go\bin\go.exe" }
  else { $Go = "go" }
}
$goRoot = Split-Path -Parent (Split-Path -Parent $Go)
if (-not $env:GOROOT -and (Test-Path (Join-Path $goRoot "bin\go.exe"))) { $env:GOROOT = $goRoot }
if (-not $env:GOPATH) { $env:GOPATH = "C:\Temp\tools\gopath" }
if (-not $env:GOCACHE) { $env:GOCACHE = "C:\Temp\tools\gocache" }
if (-not $env:GOMODCACHE) { $env:GOMODCACHE = "C:\Temp\tools\gomodcache" }
New-Item -ItemType Directory -Force -Path $env:GOPATH, $env:GOCACHE, $env:GOMODCACHE | Out-Null

$env:GOOS = "linux"
$env:GOARCH = "arm"
$env:GOARM = "7"
$env:CGO_ENABLED = "0"

Push-Location (Join-Path $root "backend")
try {
  & $Go vet ./...
  if ($LASTEXITCODE -ne 0) { throw "go vet failed" }
  & $Go build -trimpath -buildvcs=false -ldflags "-s -w" -o (Join-Path $Out "lgvpnd-armv7") ./cmd/lgvpnd
  if ($LASTEXITCODE -ne 0) { throw "build lgvpnd failed" }
  & $Go build -trimpath -buildvcs=false -ldflags "-s -w" -o (Join-Path $Out "lgvpncfg-armv7") ./cmd/lgvpncfg
  if ($LASTEXITCODE -ne 0) { throw "build lgvpncfg failed" }
} finally {
  Pop-Location
}

Get-ChildItem $Out | Select-Object Name, Length

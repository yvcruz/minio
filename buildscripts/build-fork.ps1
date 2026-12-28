param(
    [string]$TargetOS = "linux",
    [string]$TargetArch = "amd64",
    [string]$OutDir = "build"
)

$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$env:GOPROXY = "https://proxy.golang.org,direct"
$env:GOTOOLCHAIN = "go1.26.12"
$env:CGO_ENABLED = "0"
$env:MINIO_RELEASE = "RELEASE"

# Generate ldflags on the host OS before setting cross-compilation GOOS/GOARCH.
$ldflags = go run buildscripts/gen-ldflags.go
if ($LASTEXITCODE -ne 0) { throw "gen-ldflags.go failed" }

$ext = if ($TargetOS -eq "windows") { ".exe" } else { "" }
$outFile = Join-Path $OutDir "minio-$TargetOS-$TargetArch$ext"
if (Test-Path $outFile) { Remove-Item -Force $outFile }

$env:GOOS = $TargetOS
$env:GOARCH = $TargetArch

Write-Host "Building $outFile ..."
go build -tags kqueue -trimpath -ldflags "$ldflags" -o $outFile .
if ($LASTEXITCODE -ne 0) { throw "go build failed" }

$hash = (Get-FileHash $outFile -Algorithm SHA256).Hash.ToLowerInvariant()
$shaFile = "$outFile.sha256"
"$hash  $(Split-Path -Leaf $outFile)" | Set-Content -NoNewline -Path $shaFile
Write-Host "Built $outFile successfully (sha256: $hash)."

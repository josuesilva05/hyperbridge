<#
.SYNOPSIS
  Baixa (se preciso) e verifica a imagem AOSP arm64 pinada em
  assets/aosp-image/manifest.toml (tamanho + SHA-1).

.EXAMPLE
  pwsh tools/aosp-image-prep/verify.ps1 -Api 30 -Dest "$env:LOCALAPPDATA\hyperbridge\aosp-30"
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet(30, 36)]
    [int]$Api,
    [Parameter(Mandatory = $true)]
    [string]$Dest,
    [switch]$NoDownload
)

$ErrorActionPreference = "Stop"
# Invoke-WebRequest do PowerShell 5.1 é ordens de grandeza mais lento com a
# barra de progresso ativa; e o curl.exe nativo (Win10+) é bem mais rápido.
$ProgressPreference = "SilentlyContinue"
$manifestPath = Join-Path $PSScriptRoot "..\..\assets\aosp-image\manifest.toml"

# Parser mínimo do nosso TOML (só [seção] e chave = valor string/inteiro).
function Read-ManifestEntry([string]$path, [string]$section) {
    $entry = @{}
    $inSection = $false
    foreach ($raw in Get-Content -LiteralPath $path) {
        $line = $raw.Trim()
        if ($line -eq "" -or $line.StartsWith("#")) { continue }
        if ($line -match '^\[([^\]]+)\]$') {
            $inSection = ($Matches[1] -eq $section)
            continue
        }
        if (-not $inSection) { continue }
        if ($line -match '^(\w+)\s*=\s*"([^"]*)"\s*$') {
            $entry[$Matches[1]] = $Matches[2]
        }
        elseif ($line -match '^(\w+)\s*=\s*(\d+)\s*$') {
            $entry[$Matches[1]] = [int64]$Matches[2]
        }
    }
    return $entry
}

$section = "android-$Api"
$entry = Read-ManifestEntry $manifestPath $section
if (-not $entry.ContainsKey("file") -or -not $entry.ContainsKey("sha1")) {
    throw "secao [$section] ausente ou incompleta em $manifestPath"
}

New-Item -ItemType Directory -Force $Dest | Out-Null
$zipPath = Join-Path $Dest $entry["file"]

if (-not (Test-Path -LiteralPath $zipPath)) {
    if ($NoDownload) { throw "arquivo ausente (e -NoDownload): $zipPath" }
    Write-Host "baixando $($entry['url']) -> $zipPath"
    $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
    if ($curl) {
        & $curl.Source -s -L -C - -o $zipPath $entry["url"]
        if ($LASTEXITCODE -ne 0) { throw "curl falhou (exit $LASTEXITCODE)" }
    }
    else {
        Invoke-WebRequest -UseBasicParsing -Uri $entry["url"] -OutFile $zipPath
    }
}

$size = (Get-Item -LiteralPath $zipPath).Length
if ($entry.ContainsKey("size") -and $size -ne $entry["size"]) {
    throw "tamanho divergente para $($entry['file']): $size (esperado $($entry['size']))"
}
$sha1 = (Get-FileHash -Algorithm SHA1 -LiteralPath $zipPath).Hash.ToLowerInvariant()
if ($sha1 -ne $entry["sha1"]) {
    throw "SHA-1 divergente para $($entry['file']): $sha1 (esperado $($entry['sha1']))"
}
Write-Host "OK: $($entry['file']) size=$size sha1=$sha1"
Write-Host "proximo passo: extrair system.img do ZIP e montar o sysroot do G3 (ver README)."

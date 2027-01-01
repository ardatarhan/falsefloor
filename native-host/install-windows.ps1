<#
.SYNOPSIS
  Falsefloor Native Messaging Host Installer (Windows 10/11 - No admin required)
.DESCRIPTION
  Creates HKCU registry entries and a stdio .bat launcher for Firefox, Chrome, Edge, and Brave.
  Encrypted vault is stored at %LOCALAPPDATA%\NullVault\vault.bin.
#>

param(
    [string]$ChromeExtensionId = "",
    [string]$FirefoxAddonId = ""
)

$ErrorActionPreference = "Stop"
$OutputEncoding = [System.Text.Encoding]::UTF8
$HostName = "com.nullvault.host"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$HostPy = Join-Path $ScriptDir "nullvault_host.py"
$BuildPy = Join-Path $ScriptDir "..\scripts\build.py"

$InstallDir = Join-Path $env:LOCALAPPDATA "NullVault"

# Resolve the actual interpreter, not a launcher or a PATH alias. JSON escapes
# non-ASCII characters even when Windows PowerShell decodes stdout as OEM.
$PythonCmd = $null
foreach ($cand in @("py.exe", "python.exe", "python3.exe")) {
    $found = Get-Command $cand -CommandType Application -ErrorAction SilentlyContinue
    if (-not $found) { continue }
    $opts = @()
    if ($cand -eq "py.exe") { $opts = @("-3") }
    try {
        $result = & $found.Source @opts -c 'import json,sys; assert sys.version_info.major == 3; print(json.dumps(sys.executable))' 2>$null
        if ($LASTEXITCODE -ne 0 -or -not $result) { continue }
        $exe = $result | ConvertFrom-Json
        if (Test-Path -LiteralPath $exe -PathType Leaf) {
            $PythonCmd = $exe
            break
        }
    } catch { continue }
}
if (-not $PythonCmd) {
    throw "Python 3 not found! Install Python 3 from https://www.python.org and retry."
}

$idArgs = @("--print-id")
if (-not [string]::IsNullOrWhiteSpace($FirefoxAddonId)) {
    $idArgs += "--firefox-id=$FirefoxAddonId"
}
$idOut = & $PythonCmd $BuildPy @idArgs
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($idOut)) {
    throw "Could not resolve the Firefox ID. Check the build and any ID overrides."
}
$FirefoxAddonId = ($idOut -split "`t")[0].Trim()

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
# cmd reads the first line before chcp, so it must be ASCII without a BOM.
$BatPath = Join-Path $InstallDir "nullvault_host.bat"
$BatContent = "@echo off`r`nsetlocal DisableDelayedExpansion`r`nchcp 65001 >nul`r`n`"$($PythonCmd.Replace('%','%%'))`" -u `"$($HostPy.Replace('%','%%'))`" %*`r`n"
$Utf8NoBom = [System.Text.UTF8Encoding]::new($false)
[System.IO.File]::WriteAllText($BatPath, $BatContent, $Utf8NoBom)

if ([string]::IsNullOrWhiteSpace($ChromeExtensionId)) {
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host " Falsefloor Native Host Installer (Windows)" -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host "Firefox will be registered for '$FirefoxAddonId'."
    Write-Host "For Chrome/Edge/Brave, enter the Extension ID from chrome://extensions (optional)."
    $ChromeExtensionId = Read-Host "Chrome/Edge/Brave Extension ID (optional)"
}

# 1. Firefox Native Messaging Manifest + HKCU Registry
$AllowedFirefox = @("falsefloor@local.offline", "keystone@local.offline", "nullvault@local.offline")
if (-not [string]::IsNullOrWhiteSpace($FirefoxAddonId)) {
    $AllowedFirefox = @($FirefoxAddonId) + ($AllowedFirefox | Where-Object { $_ -ne $FirefoxAddonId })
}
$FirefoxManifestPath = Join-Path $InstallDir "$HostName.firefox.json"
$FirefoxJson = @{
    name = $HostName
    description = "Falsefloor Local Encrypted Disk Vault Host"
    path = $BatPath
    type = "stdio"
    allowed_extensions = $AllowedFirefox
} | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText($FirefoxManifestPath, $FirefoxJson, $Utf8NoBom)

$FirefoxReg = "HKCU:\Software\Mozilla\NativeMessagingHosts\$HostName"
New-Item -Path $FirefoxReg -Force | Out-Null
Set-ItemProperty -Path $FirefoxReg -Name "(Default)" -Value $FirefoxManifestPath
Write-Host "[OK] Firefox Native Host registered." -ForegroundColor Green

# 2. Chromium-based Browsers (Chrome, Edge, Brave)
if (-not [string]::IsNullOrWhiteSpace($ChromeExtensionId)) {
    $ChromiumManifestPath = Join-Path $InstallDir "$HostName.chromium.json"
    $ChromiumJson = @{
        name = $HostName
        description = "Falsefloor Local Encrypted Disk Vault Host"
        path = $BatPath
        type = "stdio"
        allowed_origins = @("chrome-extension://$ChromeExtensionId/")
    } | ConvertTo-Json -Depth 4
    [System.IO.File]::WriteAllText($ChromiumManifestPath, $ChromiumJson, $Utf8NoBom)

    $ChromiumRegPaths = @(
        "HKCU:\Software\Google\Chrome\NativeMessagingHosts\$HostName",
        "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\$HostName",
        "HKCU:\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\$HostName"
    )
    foreach ($regPath in $ChromiumRegPaths) {
        New-Item -Path $regPath -Force | Out-Null
        Set-ItemProperty -Path $regPath -Name "(Default)" -Value $ChromiumManifestPath
    }
    Write-Host "[OK] Chrome / Edge / Brave Native Host registered." -ForegroundColor Green
}

Write-Host ""
Write-Host "Platform features:" -ForegroundColor Cyan
Write-Host " - Quick unlock uses the built-in Windows Hello prompt (PIN, fingerprint, or face)."
Write-Host " - Device binding uses the built-in Microsoft Platform Crypto Provider (TPM 2.0) when present."
Write-Host "   If this PC has no TPM 2.0, device binding stays disabled with an explicit message."
Write-Host ""
Write-Host "Installation complete!" -ForegroundColor Green
Write-Host "Encrypted vault path: $InstallDir\vault.bin" -ForegroundColor Yellow
Write-Host "Restart your browser and open Falsefloor."

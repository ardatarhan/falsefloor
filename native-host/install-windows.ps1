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
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

# Locate Python 3 executable
$PythonCmd = $null
foreach ($cand in @("python", "python3", "py")) {
    $found = Get-Command $cand -ErrorAction SilentlyContinue
    if ($found) {
        $PythonCmd = $found.Source
        break
    }
}
if (-not $PythonCmd) {
    Write-Error "Python 3 not found! Install Python 3 from https://www.python.org and retry."
    exit 1
}

# Create Windows .bat wrapper for stdio native messaging; chcp 65001 keeps UTF-8 argv/stdio.
$BatPath = Join-Path $InstallDir "nullvault_host.bat"
if ($PythonCmd -like "*py.exe") {
    $BatContent = "@echo off`r`nchcp 65001 >nul`r`n`"$PythonCmd`" -3 -u `"$HostPy`" %*`r`n"
} else {
    $BatContent = "@echo off`r`nchcp 65001 >nul`r`n`"$PythonCmd`" -u `"$HostPy`" %*`r`n"
}
[System.IO.File]::WriteAllText($BatPath, $BatContent, (New-Object System.Text.UTF8Encoding $true))

# Resolve Firefox addon id via build.py so signer and installer always agree.
# Highest priority: explicit -FirefoxAddonId parameter. Lowest: built-in defaults.
if ([string]::IsNullOrWhiteSpace($FirefoxAddonId) -and (Test-Path $BuildPy)) {
    try {
        $idOut = & $PythonCmd $BuildPy --print-id 2>$null
        if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($idOut)) {
            $FirefoxAddonId = ($idOut -split "`t")[0].Trim()
        }
    } catch {
        # Silently ignore; fall through to defaults below.
    }
}

if ([string]::IsNullOrWhiteSpace($ChromeExtensionId)) {
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host " Falsefloor Native Host Installer (Windows)" -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host "Firefox is registered automatically for 'falsefloor@local.offline'."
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
[System.IO.File]::WriteAllText($FirefoxManifestPath, $FirefoxJson, [System.Text.Encoding]::UTF8)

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
    [System.IO.File]::WriteAllText($ChromiumManifestPath, $ChromiumJson, [System.Text.Encoding]::UTF8)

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
Write-Host "Installation complete!" -ForegroundColor Green
Write-Host "Encrypted vault path: $InstallDir\vault.bin" -ForegroundColor Yellow
Write-Host "Restart your browser and open Falsefloor."

# SPDX-License-Identifier: MIT
# Copyright (c) 2026 TechshareVN
#Requires -Version 5.1
#Requires -RunAsAdministrator

<#
.SYNOPSIS
    Installs, pairs, and hardens the Family MCP Parental Control Windows Agent (Session 0 SYSTEM Service).
.DESCRIPTION
    1. Verifies SHA-256 checksum against SHA256SUMS before installation.
    2. Runs built-in --selftest on the binary.
    3. Locks NTFS ACLs on C:\ProgramData\FamilyMCP to NT AUTHORITY\SYSTEM and BUILTIN\Administrators ONLY.
    4. Pairs the endpoint (when -ServerUrl and -PairingCode are provided) using DPAPI credential sealing.
    5. Registers Windows Service FamilyMCPAgent with automatic SCM recovery actions.
    6. Explicitly prompts the parent before adding an optional Windows Defender exclusion (defaults to No).
#>

[CmdletBinding()]
param(
    [string]$BinaryPath = ".\fmp-agent-windows-amd64.exe",
    [string]$Sha256SumsPath = ".\SHA256SUMS",
    [string]$ServerUrl = "",
    [string]$PairingCode = "",
    [string]$InstallDir = "C:\Program Files\FamilyMCP",
    [string]$DataDir = "C:\ProgramData\FamilyMCP",
    [switch]$SkipChecksum,
    [switch]$Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ServiceName = "FamilyMCPAgent"
$InstalledExe = Join-Path $InstallDir "fmp-agent.exe"

function Test-BinarySha256 {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][string]$ManifestPath
    )
    if (-not (Test-Path $ManifestPath)) {
        throw "Khong tim thay tep SHA256SUMS tai '$ManifestPath'. Dat SHA256SUMS cung thu muc hoac dung -Sha256SumsPath."
    }
    $targetName = Split-Path -Leaf $FilePath
    $expectedHash = $null
    foreach ($line in Get-Content -Path $ManifestPath) {
        $trimmed = $line.Trim()
        if (-not $trimmed -or $trimmed.StartsWith("#")) { continue }
        $parts = $trimmed -split "\s+", 2
        if ($parts.Length -lt 2) { continue }
        $entryName = $parts[1].TrimStart("*")
        if ((Split-Path -Leaf $entryName) -ieq $targetName) {
            $expectedHash = $parts[0].ToLowerInvariant()
            break
        }
    }
    if (-not $expectedHash) {
        throw "Khong tim thay ma bam SHA-256 cho '$targetName' trong '$ManifestPath'."
    }
    $actualHash = (Get-FileHash -Path $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) {
        throw "SAI MA BAM SHA-256! Ky vong: $expectedHash | Thuc te: $actualHash. Huy cai dat de bao ve may tinh."
    }
    Write-Host "[OK] Xac minh SHA-256 thanh cong: $actualHash" -ForegroundColor Green
}

function Set-HardenedDataDirAcl {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path $Path)) {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }
    # Lock C:\ProgramData\FamilyMCP strictly to SYSTEM + BUILTIN\Administrators ONLY (remove Users).
    & icacls.exe $Path /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Khong the khoa quyen NTFS ACL cho '$Path' (icacls exit=$LASTEXITCODE)."
    }
    Write-Host "[OK] Da khoa quyen NTFS ACL cho $Path (chi SYSTEM va Administrators)." -ForegroundColor Green
}

if ($Uninstall) {
    Write-Host "=== Go cai dat Family MCP Windows Agent ===" -ForegroundColor Yellow
    if (Test-Path $InstalledExe) {
        & $InstalledExe --uninstall
    } else {
        $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if ($svc) {
            Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
            & sc.exe delete $ServiceName | Out-Null
        }
    }
    Write-Host "[OK] Da go bo dich vu $ServiceName." -ForegroundColor Green
    Write-Host "Luu y: Du lieu cau hinh tai $DataDir duoc giu lai; xoa thu cong neu khong can dung nua."
    exit 0
}

Write-Host "=== Cai dat Family MCP Windows Agent ===" -ForegroundColor Cyan

if (-not (Test-Path $BinaryPath)) {
    throw "Khong tim thay tep thuc thi '$BinaryPath'."
}
$ResolvedBin = (Resolve-Path $BinaryPath).Path

if (-not $SkipChecksum) {
    Test-BinarySha256 -FilePath $ResolvedBin -ManifestPath $Sha256SumsPath
} else {
    Write-Warning "Da bo qua kiem tra SHA256SUMS theo co -SkipChecksum (chi dung khi phat trien noi bo)."
}

# Stop existing service before replacing binary if upgrading.
$existingSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existingSvc) {
    Write-Host "[INFO] Dung dich vu hien co de nang cap..."
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
}

if (-not (Test-Path $InstallDir)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}
Copy-Item -Path $ResolvedBin -Destination $InstalledExe -Force

# Verify built-in deterministic self-test before registering service.
& $InstalledExe --selftest
if ($LASTEXITCODE -ne 0) {
    throw "Kiem tra --selftest that bai (exit=$LASTEXITCODE). Huy cai dat."
}
Write-Host "[OK] --selftest PASS." -ForegroundColor Green

# Lock NTFS ACL on C:\ProgramData\FamilyMCP before writing DPAPI credentials.
Set-HardenedDataDirAcl -Path $DataDir

if ($ServerUrl -and $PairingCode) {
    Write-Host "[INFO] Dang ghep noi thiet bi voi $ServerUrl ..."
    & $InstalledExe --pair --server $ServerUrl --code $PairingCode --data-dir $DataDir
    if ($LASTEXITCODE -ne 0) {
        throw "Ghep noi (--pair) that bai (exit=$LASTEXITCODE)."
    }
    Write-Host "[OK] Ghep noi thanh cong va da ma hoa token bang Windows DPAPI." -ForegroundColor Green
} else {
    Write-Host "[INFO] Chua truyen -ServerUrl/-PairingCode. Ban co the ghep noi sau bang lenh:" -ForegroundColor Yellow
    Write-Host "       `"$InstalledExe`" --pair --server https://<portal> --code XXXX-XXXX"
}

if (-not $existingSvc) {
    & $InstalledExe --install
    if ($LASTEXITCODE -ne 0) {
        throw "Dang ky Windows Service that bai (exit=$LASTEXITCODE)."
    }
}

# Enforce SCM failure recovery policy (restart after 5s, 15s, 30s; reset counter after 24h).
& sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/15000/restart/30000 | Out-Null
& sc.exe failureflag $ServiceName 1 | Out-Null

# Explicit opt-in prompt for Windows Defender exclusion (NEVER silent).
Write-Host ""
Write-Host "Ghi chu Windows Defender: File .exe Go chua ky EV/Azure Trusted Signing doi khi bi SmartScreen/Defender canh bao nham." -ForegroundColor Yellow
$confirmDef = Read-Host "Ban co muon them '$InstallDir' vao danh sach ngoai le Windows Defender khong? [y/N]"
if ($confirmDef -match "^(?i:y|yes)$") {
    try {
        Add-MpPreference -ExclusionPath $InstallDir
        Write-Host "[OK] Da them '$InstallDir' vao Windows Defender Exclusion theo xac nhan cua phu huynh." -ForegroundColor Green
    } catch {
        Write-Warning "Khong the them Defender Exclusion tu dong: $_"
    }
} else {
    Write-Host "[INFO] Khong thay doi cau hinh Windows Defender."
}

$cfgFile = Join-Path $DataDir "config.json"
if (Test-Path $cfgFile) {
    Start-Service -Name $ServiceName
    Write-Host "[OK] Da khoi dong dich vu $ServiceName." -ForegroundColor Green
} else {
    Write-Host "[INFO] Dich vu $ServiceName da cai dat (cho ghep noi --pair truoc khi Start-Service)." -ForegroundColor Yellow
}

Write-Host ""
Write-Host "=========================================================================" -ForegroundColor Cyan
Write-Host "KHUYEN NGHI BAO MAT CHO PHU HUYNH:" -ForegroundColor Cyan
Write-Host "Hay dam bao tai khoan Windows cua be la 'Standard User' (khong phai Administrator)" -ForegroundColor White
Write-Host "de be khong the dung dich vu hoac chinh sua quyen he thong." -ForegroundColor White
Write-Host "Neu tai khoan be thuoc nhom Administrators, Agent se gui canh bao 'admin_user_detected' ve Telegram." -ForegroundColor White
Write-Host "=========================================================================" -ForegroundColor Cyan

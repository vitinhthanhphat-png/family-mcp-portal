# SPDX-License-Identifier: MIT
# Copyright (c) 2026 TechshareVN
#Requires -Version 5.1
#Requires -RunAsAdministrator

<#
.SYNOPSIS
    Installs, pairs, and hardens the Family MCP Parental Control Windows Agent (Session 0 SYSTEM Service).
.DESCRIPTION
    1. Rejects NTFS junctions/symlinks (ReparsePoints) on InstallDir and DataDir (HIGH-08).
    2. Locks NTFS ownership and ACLs on InstallDir BEFORE copying any binary (HIGH-08 TOCTOU fix).
    3. Stages the candidate binary inside locked InstallDir, verifies SHA-256 against SHA256SUMS,
       and runs built-in --selftest BEFORE replacing the active executable.
    4. Locks NTFS ownership and ACLs on C:\ProgramData\FamilyMCP strictly to SYSTEM and Administrators (CRIT-03).
    5. Pairs the endpoint via --code-stdin (never exposing pairing codes in process command lines).
    6. Registers Windows Service FamilyMCPAgent with automatic SCM recovery actions.
    7. Explicitly prompts the parent before adding an optional file-scoped Defender exclusion (LOW-01).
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
$StagingExe = Join-Path $InstallDir "fmp-agent.staging.exe"

function Assert-NotReparsePoint {
    param([Parameter(Mandatory)][string]$Path)
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "CANH BAO BAO MAT: '$Path' la NTFS Junction/Symlink (ReparsePoint)! Huy cai dat de tranh leo thang dac quyen."
        }
    }
}

function Test-BinarySha256 {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][string]$ManifestPath,
        [string]$ExpectedFileName = ""
    )
    if (-not (Test-Path -LiteralPath $ManifestPath)) {
        throw "Khong tim thay tep SHA256SUMS tai '$ManifestPath'. Dat SHA256SUMS cung thu muc hoac dung -Sha256SumsPath."
    }
    $targetName = if ($ExpectedFileName) { $ExpectedFileName } else { Split-Path -Leaf $FilePath }
    $expectedHash = $null
    foreach ($line in Get-Content -LiteralPath $ManifestPath) {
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
    $actualHash = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) {
        throw "SAI MA BAM SHA-256! Ky vong: $expectedHash | Thuc te: $actualHash. Huy cai dat de bao ve may tinh."
    }
    Write-Host "[OK] Xac minh SHA-256 thanh cong: $actualHash" -ForegroundColor Green
}

function Set-HardenedInstallDirAcl {
    param([Parameter(Mandatory)][string]$Path)
    Assert-NotReparsePoint -Path $Path
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }
    Assert-NotReparsePoint -Path $Path

    & icacls.exe $Path /setowner "BUILTIN\Administrators" /T /C | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Khong the dat chu so huu BUILTIN\Administrators cho '$Path' (icacls exit=$LASTEXITCODE)."
    }
    & icacls.exe $Path /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" "BUILTIN\Users:(OI)(CI)RX" /T /C | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Khong the khoa quyen NTFS ACL cho '$Path' (icacls exit=$LASTEXITCODE)."
    }
    Write-Host "[OK] Da khoa quyen NTFS ACL cho $Path (SYSTEM/Admins:F, Users:RX)." -ForegroundColor Green
}

function Set-HardenedDataDirAcl {
    param([Parameter(Mandatory)][string]$Path)
    Assert-NotReparsePoint -Path $Path
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }
    Assert-NotReparsePoint -Path $Path

    # Lock C:\ProgramData\FamilyMCP ownership and ACL strictly to SYSTEM + BUILTIN\Administrators ONLY (remove Users).
    & icacls.exe $Path /setowner "NT AUTHORITY\SYSTEM" /T /C | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Khong the dat chu so huu NT AUTHORITY\SYSTEM cho '$Path' (icacls exit=$LASTEXITCODE)."
    }
    & icacls.exe $Path /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" /T /C | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Khong the khoa quyen NTFS ACL cho '$Path' (icacls exit=$LASTEXITCODE)."
    }
    Write-Host "[OK] Da khoa quyen NTFS ACL cho $Path (chi SYSTEM va Administrators)." -ForegroundColor Green
}

if ($Uninstall) {
    Write-Host "=== Go cai dat Family MCP Windows Agent ===" -ForegroundColor Yellow
    if (Test-Path -LiteralPath $InstalledExe) {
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

if (-not (Test-Path -LiteralPath $BinaryPath)) {
    throw "Khong tim thay tep thuc thi '$BinaryPath'."
}
$ResolvedBin = (Resolve-Path -LiteralPath $BinaryPath).Path
$SourceFileName = Split-Path -Leaf $ResolvedBin

# HIGH-08: Reject NTFS junctions/symlinks and harden InstallDir BEFORE copying any binary (eliminates TOCTOU).
Set-HardenedInstallDirAcl -Path $InstallDir
Assert-NotReparsePoint -Path $StagingExe
Assert-NotReparsePoint -Path $InstalledExe

Copy-Item -LiteralPath $ResolvedBin -Destination $StagingExe -Force
Assert-NotReparsePoint -Path $StagingExe

try {
    if (-not $SkipChecksum) {
        Test-BinarySha256 -FilePath $StagingExe -ManifestPath $Sha256SumsPath -ExpectedFileName $SourceFileName
    } else {
        Write-Warning "Da bo qua kiem tra SHA256SUMS theo co -SkipChecksum (chi dung khi phat trien noi bo)."
    }

    # Verify built-in deterministic self-test on staged binary inside the locked directory.
    & $StagingExe --selftest
    if ($LASTEXITCODE -ne 0) {
        throw "Kiem tra --selftest that bai (exit=$LASTEXITCODE). Huy cai dat."
    }
    Write-Host "[OK] --selftest PASS." -ForegroundColor Green

    # Stop existing service before atomically replacing the binary if upgrading.
    $existingSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($existingSvc) {
        Write-Host "[INFO] Dung dich vu hien co de nang cap..."
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
    }

    Move-Item -LiteralPath $StagingExe -Destination $InstalledExe -Force
    # Ensure final binary inherits locked InstallDir ACL (never preserving source directory ACLs).
    Set-HardenedInstallDirAcl -Path $InstallDir
} catch {
    Remove-Item -LiteralPath $StagingExe -Force -ErrorAction SilentlyContinue
    throw
}

# Lock NTFS ACL on C:\ProgramData\FamilyMCP before writing DPAPI credentials (CRIT-03 / HIGH-08).
Set-HardenedDataDirAcl -Path $DataDir

if ($ServerUrl -and $PairingCode) {
    Write-Host "[INFO] Dang ghep noi thiet bi voi $ServerUrl ..."
    # Pass pairing code via stdin (--code-stdin) so it never appears in process command-line logs.
    $PairingCode | & $InstalledExe --pair --server $ServerUrl --code-stdin --data-dir $DataDir
    if ($LASTEXITCODE -ne 0) {
        throw "Ghep noi (--pair) that bai (exit=$LASTEXITCODE)."
    }
    Set-HardenedDataDirAcl -Path $DataDir
    Write-Host "[OK] Ghep noi thanh cong va da ma hoa token bang Windows DPAPI." -ForegroundColor Green
} else {
    Write-Host "[INFO] Chua truyen -ServerUrl/-PairingCode. Ban co the ghep noi sau bang lenh:" -ForegroundColor Yellow
    Write-Host "       echo XXXX-XXXX | `"$InstalledExe`" --pair --server https://<portal> --code-stdin"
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

# Explicit opt-in prompt for file-scoped Windows Defender exclusion (NEVER whole directory, NEVER silent) (LOW-01).
Write-Host ""
Write-Host "Ghi chu Windows Defender: File .exe Go chua ky EV/Azure Trusted Signing doi khi bi SmartScreen/Defender canh bao nham." -ForegroundColor Yellow
$confirmDef = Read-Host "Ban co muon them tep '$InstalledExe' vao danh sach ngoai le Windows Defender khong? [y/N]"
if ($confirmDef -match "^(?i:y|yes)$") {
    try {
        Add-MpPreference -ExclusionPath $InstalledExe
        Write-Host "[OK] Da them tep '$InstalledExe' vao Windows Defender Exclusion theo xac nhan cua phu huynh." -ForegroundColor Green
    } catch {
        Write-Warning "Khong the them Defender Exclusion tu dong: $_"
    }
} else {
    Write-Host "[INFO] Khong thay doi cau hinh Windows Defender."
}

$cfgFile = Join-Path $DataDir "config.json"
if (Test-Path -LiteralPath $cfgFile) {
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

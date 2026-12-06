
# mayur.sus - Windows Environment Checker
# Read-only diagnostic. Does not install or modify software.

$ErrorActionPreference = "Stop"

Write-Host ""
Write-Host "========================================"
Write-Host "     MAYUR.SUS WINDOWS ENVIRONMENT"
Write-Host "========================================"

try {
    $OS = Get-CimInstance Win32_OperatingSystem
    $Computer = Get-CimInstance Win32_ComputerSystem

    if ($OS.ProductType -ne 1) {
        Write-Host "[ERROR] Windows client OS required."
        exit 1
    }

    Write-Host ""
    Write-Host "[SYSTEM INFORMATION]"
    Write-Host "OS           : $($OS.Caption)"
    Write-Host "Version      : $($OS.Version)"
    Write-Host "Architecture : $($OS.OSArchitecture)"
    Write-Host "RAM          : $([math]::Round($Computer.TotalPhysicalMemory / 1GB, 2)) GB"

    Write-Host ""
    Write-Host "[POWERSHELL]"
    Write-Host "Version      : $($PSVersionTable.PSVersion)"

    $Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $Principal = New-Object Security.Principal.WindowsPrincipal($Identity)
    $IsAdmin = $Principal.IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator
    )

    if ($IsAdmin) {
        Write-Host "Administrator: Yes"
    }
    else {
        Write-Host "Administrator: No"
    }

    $Tools = @(
        "git",
        "python",
        "py",
        "node",
        "npm",
        "docker"
    )

    Write-Host ""
    Write-Host "[DEVELOPMENT TOOLS]"

    foreach ($Tool in $Tools) {
        if (Get-Command $Tool -ErrorAction SilentlyContinue) {
            Write-Host "[FOUND] $Tool"
        }
        else {
            Write-Host "[MISSING] $Tool"
        }
    }

    $SOCTools = @(
        "suricata",
        "yara",
        "clamscan",
        "osqueryi",
        "snort"
    )

    Write-Host ""
    Write-Host "[SOC TOOLS]"

    foreach ($Tool in $SOCTools) {
        if (Get-Command $Tool -ErrorAction SilentlyContinue) {
            Write-Host "[FOUND] $Tool"
        }
        else {
            Write-Host "[MISSING] $Tool"
        }
    }

    Write-Host ""
    Write-Host "[DISK SPACE]"

    $SystemDrive = $env:SystemDrive
    $Drive = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($SystemDrive)'"

    if ($Drive) {
        Write-Host "$SystemDrive Free Space: $([math]::Round($Drive.FreeSpace / 1GB, 2)) GB"
    }
    else {
        Write-Host "[WARNING] System drive information unavailable."
    }

    Write-Host ""
    Write-Host "========================================"
    Write-Host "Environment check completed."
    Write-Host "No software was installed or modified."
    Write-Host "========================================"
}
catch {
    Write-Host "[ERROR] Environment check failed: $($_.Exception.Message)"
    exit 1
}

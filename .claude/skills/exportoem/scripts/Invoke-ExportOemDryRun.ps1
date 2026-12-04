<#
.SYNOPSIS
    Runs the driver export part of scripts/exportoem.ps1 on this machine without admin rights,
    telemetry, a transcript or Explorer.
.DESCRIPTION
    `pnputil /export-driver` needs elevation, so it is replaced by a function that copies the
    driver's real package from the Windows driver store (readable without admin). Sizes, .sys
    detection and the reports are therefore real. Every other pnputil call (/enum-devices,
    /enum-drivers) runs for real.

    Output goes to $env:TEMP\exportoem-dryrun\ExportOEM. It is deleted at the end unless
    -KeepOutput is given; with -KeepOutput the report paths are printed so they can be opened
    or screenshotted.
.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .claude\skills\exportoem\scripts\Invoke-ExportOemDryRun.ps1 -ScriptPath scripts\exportoem.ps1 -KeepOutput
#>
[CmdletBinding()]
param (
    [Parameter(Mandatory = $true)]
    [string]
    $ScriptPath,

    [switch]
    $KeepOutput
)
$ScriptPath = (Resolve-Path -Path $ScriptPath).Path

# Variables the export region expects from the earlier parts of exportoem.ps1
$startTime = Get-Date
$uiRule = [string][char]0x2500
$uiDot = [string][char]0x00B7
$scriptName = 'exportoem.osdcloud.live'
$transcriptPath = 'C:\Windows\Temp\exportoem-dryrun.log'
$computerSystem = Get-CimInstance -ClassName Win32_ComputerSystem
$deviceManufacturer = ([string]$computerSystem.Manufacturer).Trim()
$deviceModel = ([string]$computerSystem.Model).Trim()
$deviceModelId = ([string]$computerSystem.SystemSKUNumber).Trim()
$computerInfo = [pscustomobject]@{ BiosSMBIOSBIOSVersion = (Get-CimInstance -ClassName Win32_BIOS).SMBIOSBIOSVersion }

$dryRoot = Join-Path -Path $env:TEMP -ChildPath 'exportoem-dryrun'
if (Test-Path -Path $dryRoot) { Remove-Item -Path $dryRoot -Recurse -Force }
$null = New-Item -Path $dryRoot -ItemType Directory -Force
$realTemp = $env:TEMP
$env:TEMP = $dryRoot
$env:Temp = $dryRoot

# Published name (oemNN.inf) to original INF name, to find the package in the driver store
$global:DryRunOriginalName = @{}
$published = $null
foreach ($line in (& "$env:SystemRoot\System32\pnputil.exe" /enum-drivers)) {
    if ($line -match '^\s*Published Name:\s+(\S+)') { $published = $Matches[1] }
    elseif ($line -match '^\s*Original Name:\s+(\S+)' -and $published) { $global:DryRunOriginalName[$published] = $Matches[1] }
}

function pnputil.exe {
    if ($args[0] -eq '/export-driver') {
        $originalName = $global:DryRunOriginalName[$args[1]]
        $package = Get-ChildItem -Path "$env:SystemRoot\System32\DriverStore\FileRepository" -Directory -Filter "$($originalName)_*" -ErrorAction SilentlyContinue |
            Sort-Object -Property LastWriteTime -Descending | Select-Object -First 1
        if (-not $package) { $global:LASTEXITCODE = 1; return }
        Copy-Item -Path (Join-Path $package.FullName '*') -Destination $args[2] -Recurse -Force
        $global:LASTEXITCODE = 0
        return
    }
    & "$env:SystemRoot\System32\pnputil.exe" @args
}
function explorer { Write-Host -ForegroundColor DarkGray "(dry run: explorer $args)" }
function Stop-Transcript {}

try {
    $text = [System.IO.File]::ReadAllText($ScriptPath)
    $start = $text.IndexOf('#region Device OEM Driver Export')
    if ($start -lt 0) { throw "'#region Device OEM Driver Export' not found in $ScriptPath" }
    Invoke-Expression -Command $text.Substring($start)
}
finally {
    $env:TEMP = $realTemp
    $env:Temp = $realTemp
}

$reports = @(Get-ChildItem -Path $dryRoot -Recurse -Include 'drivers.html', 'drivers.csv' -File -ErrorAction SilentlyContinue)
Write-Host ''
if ($KeepOutput) {
    Write-Host 'Dry run output kept:'
    $reports | ForEach-Object { Write-Host "  $($_.FullName)" }
}
else {
    Remove-Item -Path $dryRoot -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "Dry run produced $($reports.Count) report files (deleted; use -KeepOutput to inspect them)"
}

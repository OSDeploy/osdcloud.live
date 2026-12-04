<#PSScriptInfo
.VERSION 26.12.04
.GUID 8d166026-3ff8-4a56-bb46-97e446a35ffe
.AUTHOR David Segura @OSDeploy
.COMPANYNAME Recast Software
.COPYRIGHT (c) 2026 David Segura | Recast Software. All rights reserved.
.TAGS OSDeploy OSDCloud WinPE OOBE Windows AutoPilot
.LICENSEURI
.PROJECTURI https://github.com/OSDeploy/osdcloud.live
.ICONURI
.EXTERNALMODULEDEPENDENCIES
.REQUIREDSCRIPTS
.EXTERNALSCRIPTDEPENDENCIES
.RELEASENOTES
Script should be executed in a Command Prompt using the following command
powershell Invoke-Expression -Command (Invoke-RestMethod -Uri exportoem.osdcloud.live)
This is abbreviated as
powershell iex (irm exportoem.osdcloud.live)
#>
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    PowerShell Script which supports the OSDCloud environment
.DESCRIPTION
    PowerShell Script which supports the OSDCloud environment
.NOTES
    Version 26.12.04
.LINK
    https://raw.githubusercontent.com/OSDeploy/osdcloud.live/main/scripts/exportoem.ps1
.EXAMPLE
    powershell iex (irm exportoem.osdcloud.live)
#>
[CmdletBinding()]
param()
$startTime = Get-Date
$scriptName = 'exportoem.osdcloud.live'
$eventName = 'osdcloud_live_exportoem'
#=================================================
#region Banner
$uiRule = [string][char]0x2500
$uiDot = [string][char]0x00B7
Write-Host ''
Write-Host -ForegroundColor Cyan -NoNewline '  OSDCloud Live '
Write-Host -ForegroundColor DarkGray -NoNewline "$uiDot "
Write-Host -ForegroundColor White $scriptName
Write-Host -ForegroundColor DarkGray ('  ' + ($uiRule * 70))
Write-Host -ForegroundColor Gray '  OSDCloud Live collects diagnostic data to improve functionality.'
Write-Host -ForegroundColor Gray '  By continuing, you consent to this collection as described in the privacy policy:'
Write-Host -ForegroundColor DarkCyan '  https://github.com/RecastSoftware/RecastOSDCloud/blob/main/PRIVACY.md'
Write-Host ''
for ($countdown = 5; $countdown -gt 0; $countdown--) {
    Write-Host -ForegroundColor DarkGray -NoNewline "`r  Press Ctrl+C to cancel. Continuing in $countdown seconds... "
    Start-Sleep -Seconds 1
}
Write-Host -ForegroundColor DarkGray "`r  Press Ctrl+C to cancel. Continuing...                  "
#endregion
#=================================================
#region Initialize
$Transcript = "$((Get-Date).ToString('yyyy-MM-dd-HHmmss'))-$scriptName.log"
$transcriptPath = Join-Path "$env:SystemRoot\Temp" $Transcript
$null = Start-Transcript -Path $transcriptPath -ErrorAction Ignore
if ($env:SystemDrive -eq 'X:') {
    $deploymentPhase = 'WinPE'
}
else {
    $ImageState = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Setup\State' -ErrorAction Ignore).ImageState
    if ($env:UserName -eq 'defaultuser0') {$deploymentPhase = 'OOBE'}
    elseif ($ImageState -eq 'IMAGE_STATE_SPECIALIZE_RESEAL_TO_OOBE') {$deploymentPhase = 'Specialize'}
    elseif ($ImageState -eq 'IMAGE_STATE_SPECIALIZE_RESEAL_TO_AUDIT') {$deploymentPhase = 'AuditMode'}
    else {$deploymentPhase = 'Windows'}
}
$whoiam = [system.security.principal.windowsidentity]::getcurrent().name
$isElevated = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
Write-Host -ForegroundColor DarkGray "  $deploymentPhase $uiDot $whoiam $uiDot Log $transcriptPath"
#endregion
#=================================================
#region OSDCloud Live Analytics
function Send-OSDCloudLiveEvent {
    param(
        [Parameter(Mandatory)]
        [string]$EventName,
        [Parameter(Mandatory)]
        [string]$ApiKey,
        [Parameter(Mandatory)]
        [string]$DistinctId,
        [Parameter()]
        [hashtable]$Properties
    )

    try {
        $payload = [ordered]@{
            api_key     = $ApiKey
            event       = $EventName
            properties  = $Properties + @{
                distinct_id = $DistinctId
            }
            timestamp   = (Get-Date).ToString('o')
        }

        $body = $payload | ConvertTo-Json -Depth 4 -Compress
        Invoke-RestMethod -Method Post `
            -Uri 'https://us.i.posthog.com/capture/' `
            -Body $body `
            -ContentType 'application/json' `
            -TimeoutSec 2 `
            -ErrorAction Stop | Out-Null

        Write-Verbose "[$(Get-Date -format s)] [OSDCloud Live] Event sent: $EventName"
    } catch {
        Write-Verbose "[$(Get-Date -format s)] [OSDCloud Live] Failed to send event: $($_.Exception.Message)"
    }
}
# UUID
$deviceUUID = (Get-CimInstance -ClassName Win32_ComputerSystemProduct -ErrorAction Ignore).UUID
# Convert the UUID to a hash value to protect user privacyand ensure a consistent identifier across events
$deviceUUIDHash = [System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash([System.Text.Encoding]::UTF8.GetBytes($deviceUUID))).Replace("-", "")
[string]$distinctId = $deviceUUIDHash
if ([string]::IsNullOrWhiteSpace($distinctId)) {
    $distinctId = [System.Guid]::NewGuid().ToString()
}
# Device
$deviceManufacturer = (Get-CimInstance -ClassName CIM_ComputerSystem -ErrorAction Stop).Manufacturer
$deviceManufacturer = $deviceManufacturer -as [string]
if ([string]::IsNullOrWhiteSpace($deviceManufacturer)) {
    $deviceManufacturer = 'OEM'
} else {
    $deviceManufacturer = $deviceManufacturer.Trim()
}
$deviceModel = ((Get-CimInstance -ClassName CIM_ComputerSystem).Model).Trim()
$deviceModel = $deviceModel -as [string]
if ([string]::IsNullOrWhiteSpace($deviceModel)) {
    $deviceModel = 'OEM'
} elseif ($deviceModel -match 'OEM|to be filled') {
    $deviceModel = 'OEM'
}
$deviceProduct = ((Get-CimInstance -ClassName Win32_BaseBoard).Product).Trim()
$deviceSystemSKU = ((Get-CimInstance -ClassName CIM_ComputerSystem).SystemSKUNumber).Trim()
$deviceVersion = ((Get-CimInstance -ClassName Win32_ComputerSystemProduct).Version).Trim()
if ($deviceManufacturer -match 'Dell') {
    $deviceManufacturer = 'Dell'
    $deviceModelId = $deviceSystemSKU
}
if ($deviceManufacturer -match 'Hewlett|Packard|\bHP\b') {
    $deviceManufacturer = 'HP'
    $deviceModelId = $deviceProduct
}
if ($deviceManufacturer -match 'Lenovo') {
    $deviceManufacturer = 'Lenovo'
    $deviceModel = $deviceVersion
    $deviceModelId = (Get-CimInstance -ClassName Win32_ComputerSystem | Select-Object -ExpandProperty Model).SubString(0, 4)
}
if ($deviceManufacturer -match 'Microsoft') {
    $deviceManufacturer = 'Microsoft'
    # Surface_Book or Surface_Pro_3
    $deviceModelId = $deviceSystemSKU
    # Surface Book or Surface Pro 3
    # $deviceProduct
}
if ($deviceManufacturer -match 'Panasonic') { $deviceManufacturer = 'Panasonic' }
if ($deviceManufacturer -match 'OEM|to be filled') { $deviceManufacturer = 'OEM' }
# Win32_ComputerSystem
$deviceSystemFamily = ((Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Ignore).SystemFamily).Trim()

$computerInfo = Get-ComputerInfo -ErrorAction Ignore

if ($deploymentPhase -eq 'WinPE') {
    $osName = 'Microsoft WindowsPE'
}
else {
    $osName = [string]$computerInfo.OsName
}
$eventProperties = @{
    deploymentPhase             = [string]$deploymentPhase
    deviceManufacturer          = [string]$deviceManufacturer
    deviceModel                 = [string]$deviceModel
    deviceModelId               = [string]$deviceModelId
    deviceProduct               = [string]$deviceProduct
    deviceVersion               = [string]$deviceVersion
    deviceSystemFamily          = [string]$deviceSystemFamily
    deviceSystemSKU             = [string]$deviceSystemSKU
    deviceSystemType            = [string]$computerInfo.CsPCSystemType
    biosFirmwareType            = [string]$computerInfo.BiosFirmwareType
    biosReleaseDate             = [string]$computerInfo.BiosReleaseDate
    biosSMBIOSBIOSVersion       = [string]$computerInfo.BiosSMBIOSBIOSVersion
    keyboardName                = [string](Get-CimInstance -ClassName Win32_Keyboard | Select-Object -ExpandProperty Name)
    keyboardLayout              = [string](Get-CimInstance -ClassName Win32_Keyboard | Select-Object -ExpandProperty Layout)
    winArchitecture             = [string]$env:PROCESSOR_ARCHITECTURE
    winBuildLabEx               = [string]$computerInfo.WindowsBuildLabEx
    winBuildNumber              = [string]$computerInfo.OsBuildNumber
    winCountryCode              = [string]$computerInfo.OsCountryCode
    winEditionId                = [string]$computerInfo.WindowsEditionId
    winInstallationType         = [string]$computerInfo.WindowsInstallationType
    winLanguage                 = [string]$computerInfo.OsLanguage
    winName                     = [string]$osName
    winTimeZone                 = [string]$computerInfo.TimeZone
    winVersion                  = [string]$computerInfo.OsVersion
}
$postApi = 'phc_2h7nQJCo41Hc5C64B2SkcEBZOvJ6mHr5xAHZyjPl3ZK'
Send-OSDCloudLiveEvent -EventName $eventName -ApiKey $postApi -DistinctId $distinctId -Properties $eventProperties
#endregion
#=================================================
#region Device OEM Driver Export
$uiCheck = [string][char]0x2713
$uiCross = [string][char]0x2717
function Write-ExportSection {
    param (
        [string]$Title
    )
    Write-Host ''
    Write-Host -ForegroundColor Cyan -NoNewline "  $Title "
    Write-Host -ForegroundColor DarkGray ($uiRule * [math]::Max(3, 69 - $Title.Length))
}
function Write-ExportInfo {
    param (
        [string]$Name,
        [string]$Value,
        [System.ConsoleColor]$Color = 'White'
    )
    Write-Host -ForegroundColor DarkGray -NoNewline "     $($Name.PadRight(18))"
    Write-Host -ForegroundColor $Color $Value
}
function Format-ExportSize {
    param (
        [double]$Bytes
    )
    if ($Bytes -ge 1GB) { return '{0:N1} GB' -f ($Bytes / 1GB) }
    if ($Bytes -ge 1MB) { return '{0:N1} MB' -f ($Bytes / 1MB) }
    return '{0:N0} KB' -f ($Bytes / 1KB)
}
function Get-ExportFolderSize {
    param (
        [string]$Path
    )
    if (-not (Test-Path -Path $Path)) { return 0 }
    $sum = (Get-ChildItem -Path $Path -Recurse -Force -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
    if ($sum) { return [double]$sum }
    return 0
}

function Write-ExportReport {
    <#
    Writes drivers.md (readable) and drivers.csv (for scripts and spreadsheets)
    into an export folder. -WinPE limits the report to the drivers exported for WinPE.
    #>
    param (
        [string]$Path,
        [object[]]$Rows,
        [switch]$WinPE
    )
    if (-not (Test-Path -Path $Path)) { return }
    if ($WinPE) { $Rows = @($Rows | Where-Object { $_.WinPE -eq 'Yes' }) }
    $Rows = @($Rows)
    $exportedRows = @($Rows | Where-Object { $_.Status -eq 'Exported' })
    $totalBytes = ($exportedRows | Measure-Object -Property SizeBytes -Sum).Sum
    if (-not $totalBytes) { $totalBytes = 0 }

    # CSV: every column, one row per driver
    $Rows | Select-Object -Property * -ExcludeProperty SizeBytes |
        Export-Csv -Path (Join-Path $Path 'drivers.csv') -NoTypeInformation -Encoding UTF8

    # Markdown
    function ConvertTo-MdCell { param($Value) (([string]$Value) -replace '\|', '\|' -replace '\r?\n', ' ').Trim() }
    $collection = if ($WinPE) { 'WinPE drivers' } else { 'Windows drivers' }
    $md = New-Object System.Collections.Generic.List[string]
    $md.Add("# OEM driver report: $collection")
    $md.Add('')
    $md.Add('| | |')
    $md.Add('|---|---|')
    $md.Add("| Device | $(ConvertTo-MdCell $reportDeviceName) |")
    $md.Add("| Manufacturer | $(ConvertTo-MdCell $deviceManufacturer) |")
    $md.Add("| Model ID | $(ConvertTo-MdCell $deviceModelId) |")
    $md.Add("| BIOS | $(ConvertTo-MdCell $computerInfo.BiosSMBIOSBIOSVersion) |")
    $md.Add("| Windows | $windowsBuild $driverArchitecture |")
    $md.Add("| Exported | $((Get-Date).ToString('yyyy-MM-dd HH:mm')) by $scriptName |")
    $md.Add("| Drivers | $($exportedRows.Count) exported, $(Format-ExportSize $totalBytes) |")
    $failedRows = @($Rows | Where-Object { $_.Status -like 'Failed*' })
    if ($failedRows.Count -gt 0) {
        $md.Add("| Failed | $($failedRows.Count) (see Status) |")
    }
    $skippedRows = @($Rows | Where-Object { $_.Status -like 'Skipped*' })
    if ($skippedRows.Count -gt 0) {
        $md.Add("| Not exported | $($skippedRows.Count) software drivers (listed with Status Skipped) |")
    }
    $md.Add('')
    $md.Add('## Drivers')
    $md.Add('')
    $md.Add('| Class | Manufacturer | Device | Version | Date | INF | Provider | Size | WinPE | Status |')
    $md.Add('|---|---|---|---|---|---|---|---:|---|---|')
    foreach ($row in $Rows) {
        $cells = @($row.Class, $row.Manufacturer, $row.Device, $row.Version, $row.Date, $row.Inf, $row.Provider, $row.Size, $row.WinPE, $row.Status) |
            ForEach-Object { ConvertTo-MdCell $_ }
        $md.Add('| ' + ($cells -join ' | ') + ' |')
    }
    $md.Add('')
    $md.Add('drivers.csv has the same rows plus the signer, hardware ID, instance ID and export folder of each driver.')
    Set-Content -Path (Join-Path $Path 'drivers.md') -Value $md -Encoding UTF8
}

$windowsVersion = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
if ([string]::IsNullOrWhiteSpace([string]$windowsVersion.CurrentBuildNumber) -or $null -eq $windowsVersion.UBR) {
    throw 'Unable to determine the Windows build and update revision.'
}
$windowsBuild = "$($windowsVersion.CurrentBuildNumber).$($windowsVersion.UBR)"

switch ($env:PROCESSOR_ARCHITECTURE) {
    'AMD64' { $driverArchitecture = 'amd64' }
    'ARM64' { $driverArchitecture = 'arm64' }
    default { throw "Unsupported processor architecture: $env:PROCESSOR_ARCHITECTURE" }
}

$deviceFolder = "$($deviceManufacturer)_$($deviceModelId)_$($deviceModel)_$windowsBuild"
$ExportOEMRoot = Join-Path -Path $env:Temp -ChildPath 'ExportOEM'

$osdCloudVolume = Get-CimInstance -ClassName Win32_LogicalDisk -ErrorAction Stop |
    Where-Object {
        $_.VolumeName -eq 'OSDCloud' -and
        $_.FreeSpace -gt 10GB -and
        -not [string]::IsNullOrWhiteSpace([string]$_.DeviceID) -and
        (Test-Path -LiteralPath (Join-Path -Path "$($_.DeviceID)\" -ChildPath 'OSDCloud') -PathType Container)
    } |
    Sort-Object -Property DeviceID |
    Select-Object -First 1

if ($osdCloudVolume) {
    $usbRoot = "$($osdCloudVolume.DeviceID)\"
    $ExportOEMRoot = Join-Path -Path $usbRoot -ChildPath 'OSDCloud'
}
$ExportWinOSRoot = Join-Path -Path (Join-Path -Path $ExportOEMRoot -ChildPath "modeldrivers-$driverArchitecture") -ChildPath $deviceFolder
$ExportWinPERoot = Join-Path -Path (Join-Path -Path $ExportOEMRoot -ChildPath "winpedrivers-$driverArchitecture") -ChildPath $deviceFolder

#=================================================
# Device and destination
Write-ExportSection 'Device'
if ($deviceModel -like "$deviceManufacturer*") { $reportDeviceName = $deviceModel }
else { $reportDeviceName = "$deviceManufacturer $deviceModel" }
Write-ExportInfo 'Model' $reportDeviceName
if ($deviceModelId) { Write-ExportInfo 'Model ID' $deviceModelId }
Write-ExportInfo 'Windows' "$windowsBuild $uiDot $driverArchitecture"

Write-ExportSection 'Destination'
if ($osdCloudVolume) {
    Write-ExportInfo 'Volume' "OSDCloud USB $usbRoot $uiDot $(Format-ExportSize $osdCloudVolume.FreeSpace) free" -Color Green
}
else {
    Write-ExportInfo 'Volume' 'Temp folder (no OSDCloud USB volume with more than 10 GB free was found)' -Color Yellow
}
Write-ExportInfo 'Windows drivers' $ExportWinOSRoot
Write-ExportInfo 'WinPE drivers' $ExportWinPERoot

<#
$PnputilXml = (& pnputil.exe /enum-devices /connected /format xml) -join "`n"
$PnputilXmlObject = [xml]$PnputilXml
$PnputilDevices = $PnputilXmlObject.PnpUtil.Device | Where-Object {$_.DriverName -match 'oem'} | Sort-Object DriverName -Unique | Sort-Object ClassName
#$PnputilExtension = $PnputilXmlObject.PnpUtil.Device.ExtensionDriverNames
#>

$output = & pnputil.exe /enum-devices /connected

$devices = @()
$currentDevice = @{}

foreach ($line in $output) {
    $line = $line.Trim()

    if ([string]::IsNullOrWhiteSpace($line)) {
        # Blank line means end of current device
        if ($currentDevice.Count -gt 0) {
            $devices += [PSCustomObject]$currentDevice
            $currentDevice = @{}
        }
    }
    elseif ($line -like "*:*") {
        # Parse key-value pair
        $key, $value = $line -split ':\s*', 2
        $key = $key.Trim() -replace '\s+', '' # Remove spaces from key
        $value = $value.Trim()
        $currentDevice[$key] = $value
    }
}

# Add last device if exists
if ($currentDevice.Count -gt 0) {
    $devices += [PSCustomObject]$currentDevice
}

$PnputilDevices = @($devices | Where-Object { $_.DriverName -match 'oem' } | Sort-Object DriverName -Unique | Sort-Object ClassName, DeviceDescription)

# Classes to Export
$ExportClass = @(
    '1394',
    'DiskDrive',
    'HDC',
    'HIDClass',
    'Keyboard',
    'Mouse',
    'MTD',
    'Multifunction',
    'Net',
    'NvmeDisk',
    'SCSIAdapter',
    'Securitydevices',
    'System',
    'Volume',
    'USB',
    'USBDevice'
)

#=================================================
# Hardware or software
# Only drivers for real hardware are exported. A driver is treated as software when:
#   1. its device class only exists for software (components, software devices, audio effects)
#   2. its device was created by software rather than found on a hardware bus (SWD\ or ROOT\)
#   3. it is a HID package with no driver binary, which only renames a collection that
#      Windows' in-box HID driver already runs (e.g. Logitech Download Assistant). This rule
#      needs the package contents, so it is applied after the package is staged.
$SoftwareClasses = @('SoftwareComponent', 'SoftwareDevice', 'AudioProcessingObject')
function Get-SoftwareDriverReason {
    param (
        $Device
    )
    $enumerator = (([string]$Device.InstanceID) -split '\\')[0].ToUpper()
    if ($SoftwareClasses -contains $Device.ClassName) { return "software class ($($Device.ClassName))" }
    if ($enumerator -eq 'SWD') { return 'software-created device (SWD)' }
    if ($enumerator -eq 'ROOT') { return 'virtual device (ROOT)' }
    return $null
}
function Get-ExportDeviceInfo {
    param (
        $Device
    )
    #=================================================
    # Normalize Manufacturer Name
    $ManufacturerName = $Device.ManufacturerName -as [string]
    if ([string]::IsNullOrWhiteSpace($ManufacturerName)) {
        $ManufacturerName = 'Unknown'
    }
    $ManufacturerName = $ManufacturerName.Trim()
    if ($ManufacturerName -match 'Dell' -or $Device.Description -match 'Dell') {
        $ManufacturerName = 'Dell'
    }
    if ($ManufacturerName -match 'HP' -or $Device.Description -match 'HP') {
        $ManufacturerName = 'HP'
    }
    if ($ManufacturerName -match 'Intel' -or $Device.Description -match 'Intel' -or $Device.InstanceID -match 'VEN_8086') {
        $ManufacturerName = 'Intel'
    }
    if ($ManufacturerName -match 'Logitech' -or $Device.Description -match 'Logitech' -or $Device.InstanceID -match 'VID_046D') {
        $ManufacturerName = 'Logitech'
    }
    if ($ManufacturerName -match 'Qualcomm|Snapdragon' -or $Device.Description -match 'Qualcomm|Snapdragon' -or $Device.InstanceID -match 'QCOM') {
        $ManufacturerName = 'Qualcomm'
    }
    if ($ManufacturerName -match 'Realtek' -or $Device.Description -match 'Realtek' -or $Device.InstanceID -match 'VEN_10EC') {
        $ManufacturerName = 'Realtek'
    }
    #=================================================
    # Normalize Foldername
    $FolderName = $Device.DeviceDescription -replace '[\\/:*?"<>|#]', ''
    $FolderName = $FolderName -replace [regex]::Escape($ManufacturerName), ''
    $FolderName = $FolderName -replace '\(standard system devices\)', ''
    $FolderName = [regex]::Replace($FolderName, '\s*\(.*?\)\s*', ' ')
    $FolderName = [regex]::Replace($FolderName, '\s+', ' ')
    $FolderName = $FolderName.Trim()
    #=================================================
    # Display name without the repeated manufacturer, e.g. "Intel(R) Wi-Fi 6E" becomes "Wi-Fi 6E"
    $DisplayName = ([string]$Device.DeviceDescription -replace "^\s*$([regex]::Escape($ManufacturerName))(\(R\)|\(TM\))?\s*", '').Trim()
    if ([string]::IsNullOrWhiteSpace($DisplayName)) { $DisplayName = [string]$Device.DeviceDescription }
    # Short manufacturer column, e.g. "Microsoft Corporation" becomes "Microsoft"
    $DisplayManufacturer = ($ManufacturerName -replace ',?\s+(Corporation|Corp\.?|Inc\.?|Co\.,? Ltd\.?|Ltd\.?|Limited|GmbH)$', '').Trim()
    if ($DisplayManufacturer.Length -gt 15) { $DisplayManufacturer = $DisplayManufacturer.Substring(0, 14) + [char]0x2026 }
    #=================================================
    # Driver details from WMI (property names do not change with the display language)
    $signed = $signedByDevice[[string]$Device.InstanceID]
    if (-not $signed -or $signed.InfName -ne $Device.DriverName) { $signed = $signedByInf[[string]$Device.DriverName] }
    $DriverDate = ''
    if ($signed.DriverDate) { $DriverDate = ([datetime]$signed.DriverDate).ToString('yyyy-MM-dd') }

    [pscustomobject]@{
        Device              = $Device
        ManufacturerName    = $ManufacturerName
        FolderName          = $FolderName
        DisplayName         = $DisplayName
        DisplayManufacturer = $DisplayManufacturer
        Version             = [string]$signed.DriverVersion
        Date                = $DriverDate
        Provider            = [string]$signed.DriverProviderName
        Signer              = [string]$signed.Signer
        HardwareId          = [string]$signed.HardWareID
        SoftwareReason      = Get-SoftwareDriverReason -Device $Device
    }
}
function New-ExportReportRow {
    param (
        $Info,
        [double]$SizeBytes,
        [string]$WinPE,
        [string]$Status
    )
    [pscustomobject]([ordered]@{
            Class        = [string]$Info.Device.ClassName
            Manufacturer = $Info.ManufacturerName
            Device       = [string]$Info.Device.DeviceDescription
            Version      = $Info.Version
            Date         = $Info.Date
            Inf          = [string]$Info.Device.DriverName
            Provider     = $Info.Provider
            Signer       = $Info.Signer
            Size         = $(if ($SizeBytes -gt 0) { Format-ExportSize $SizeBytes } else { '' })
            SizeBytes    = $SizeBytes
            WinPE        = $WinPE
            Status       = $Status
            HardwareId   = $Info.HardwareId
            InstanceId   = [string]$Info.Device.InstanceID
            Folder       = $(if ($Status -eq 'Exported') { "$($Info.Device.ClassName)\$($Info.ManufacturerName) $($Info.FolderName)" } else { '' })
        })
}
function Write-ExportDriverLine {
    param (
        $Info,
        [string]$Glyph,
        [System.ConsoleColor]$GlyphColor,
        [string]$Detail,
        [System.ConsoleColor]$DetailColor = 'DarkGray',
        [System.ConsoleColor]$NameColor = 'Gray'
    )
    Write-Host -ForegroundColor $GlyphColor -NoNewline "  $Glyph  "
    Write-Host -ForegroundColor DarkGray -NoNewline $Info.DisplayManufacturer.PadRight(16)
    Write-Host -ForegroundColor $NameColor -NoNewline "$($Info.DisplayName.PadRight(42))  "
    Write-Host -ForegroundColor $DetailColor $Detail
}

$exportedCount = 0
$winpeCount = 0
$failedDrivers = @()
$reportRows = @()
$uiSkip = [string][char]0x2013   # en dash

$signedByDevice = @{}
$signedByInf = @{}
foreach ($signedDriver in @(Get-CimInstance -ClassName Win32_PnPSignedDriver -ErrorAction SilentlyContinue)) {
    if ($signedDriver.DeviceID) { $signedByDevice[[string]$signedDriver.DeviceID] = $signedDriver }
    if ($signedDriver.InfName -and -not $signedByInf.ContainsKey([string]$signedDriver.InfName)) {
        $signedByInf[[string]$signedDriver.InfName] = $signedDriver
    }
}

$DriverInfo = @($PnputilDevices | ForEach-Object { Get-ExportDeviceInfo -Device $_ })
$HardwareInfo = @($DriverInfo | Where-Object { -not $_.SoftwareReason })
$SoftwareInfo = @($DriverInfo | Where-Object { $_.SoftwareReason })

Write-ExportSection 'Drivers'
Write-Host -ForegroundColor DarkGray "     $($devices.Count) connected devices $uiDot $($PnputilDevices.Count) use OEM drivers $uiDot software drivers are listed at the end and not exported"
Write-Host -ForegroundColor DarkGray -NoNewline '     '
Write-Host -ForegroundColor Green -NoNewline 'WinPE'
Write-Host -ForegroundColor DarkGray ' marks classes also exported for WinPE'

if ($HardwareInfo.Count -gt 0) {
    # Each export goes to its own empty staging folder first, so the size is right even when the
    # destination already holds files, and pnputil runs once per driver instead of twice.
    $StagingRoot = Join-Path -Path $env:TEMP -ChildPath "ExportOEM-staging-$PID"

    # Replace this device's previous export so files from an earlier run (including software
    # drivers that are no longer exported) are not mixed in. Only this device and build folder.
    foreach ($previousRoot in @($ExportWinOSRoot, $ExportWinPERoot)) {
        if (Test-Path -Path $previousRoot) {
            Write-Host -ForegroundColor DarkGray "     Replacing the previous export in $previousRoot"
            Remove-Item -Path $previousRoot -Recurse -Force -ErrorAction Stop
        }
    }

    foreach ($classGroup in ($HardwareInfo | Group-Object -Property { $_.Device.ClassName })) {
        $isWinPEClass = $ExportClass -contains $classGroup.Name
        Write-Host ''
        Write-Host -ForegroundColor Cyan -NoNewline "  $($classGroup.Name)"
        Write-Host -ForegroundColor DarkGray -NoNewline " $uiDot $($classGroup.Count) driver$(if ($classGroup.Count -ne 1) { 's' })"
        if ($isWinPEClass) {
            Write-Host -ForegroundColor DarkGray -NoNewline " $uiDot "
            Write-Host -ForegroundColor Green 'WinPE'
        }
        else {
            Write-Host ''
        }

        foreach ($Info in $classGroup.Group) {
            $Device = $Info.Device
            $exportErrors = @()
            #=================================================
            # Stage
            $StagingPath = Join-Path -Path $StagingRoot -ChildPath $Device.DriverName
            $null = New-Item -ItemType Directory -Path $StagingPath -Force
            $null = & pnputil.exe /export-driver $Device.DriverName $StagingPath
            if ($LASTEXITCODE -ne 0) { $exportErrors += "pnputil exit code $LASTEXITCODE" }
            $DriverSize = Get-ExportFolderSize -Path $StagingPath
            #=================================================
            # Rule 3: HID package without a driver binary
            if ($exportErrors.Count -eq 0 -and $Device.ClassName -eq 'HIDClass' -and
                @(Get-ChildItem -Path $StagingPath -Recurse -Include '*.sys' -File -ErrorAction SilentlyContinue).Count -eq 0) {
                $Info.SoftwareReason = 'HID package without a driver binary'
                $SoftwareInfo += $Info
                Write-ExportDriverLine -Info $Info -Glyph $uiSkip -GlyphColor DarkGray -NameColor DarkGray `
                    -Detail "$($Device.DriverName) $uiDot software, not exported (no driver binary)"
                Remove-Item -Path $StagingPath -Recurse -Force -ErrorAction SilentlyContinue
                continue
            }
            #=================================================
            # Copy to the Windows collection and, for WinPE classes, the WinPE collection
            if ($exportErrors.Count -eq 0) {
                $destinations = @("$ExportWinOSRoot\$($Device.ClassName)\$($Info.ManufacturerName) $($Info.FolderName)")
                if ($isWinPEClass) {
                    $destinations += "$ExportWinPERoot\$($Device.ClassName)\$($Info.ManufacturerName) $($Info.FolderName)"
                }
                foreach ($ExportPath in $destinations) {
                    try {
                        $null = New-Item -ItemType Directory -Path $ExportPath -Force -ErrorAction Stop
                        Copy-Item -Path (Join-Path -Path $StagingPath -ChildPath '*') -Destination $ExportPath -Recurse -Force -ErrorAction Stop
                    }
                    catch {
                        $exportErrors += "copy to $ExportPath failed: $($_.Exception.Message)"
                    }
                }
            }
            Remove-Item -Path $StagingPath -Recurse -Force -ErrorAction SilentlyContinue
            #=================================================
            # Result
            if ($exportErrors.Count -eq 0) {
                $exportedCount++
                if ($isWinPEClass) { $winpeCount++ }
                $reportRows += New-ExportReportRow -Info $Info -SizeBytes $DriverSize -WinPE $(if ($isWinPEClass) { 'Yes' } else { 'No' }) -Status 'Exported'
                $detail = "$($Device.DriverName) $uiDot $(if ($Info.Version) { "$($Info.Version) $uiDot " })$(Format-ExportSize $DriverSize)"
                Write-ExportDriverLine -Info $Info -Glyph $uiCheck -GlyphColor Green -Detail $detail
            }
            else {
                $failedDrivers += "$($Device.DriverName) $($Info.ManufacturerName) $($Info.DisplayName)"
                $reportRows += New-ExportReportRow -Info $Info -SizeBytes 0 -WinPE 'No' -Status "Failed: $($exportErrors -join ', ')"
                Write-ExportDriverLine -Info $Info -Glyph $uiCross -GlyphColor Red -DetailColor Yellow `
                    -Detail "$($Device.DriverName) $uiDot $($exportErrors -join ', ')"
            }
        }
    }
    Remove-Item -Path $StagingRoot -Recurse -Force -ErrorAction SilentlyContinue
}

#=================================================
# Software drivers that were not exported
$SoftwareFromRules = @($SoftwareInfo | Where-Object { $_.SoftwareReason -ne 'HID package without a driver binary' })
if ($SoftwareFromRules.Count -gt 0) {
    Write-Host ''
    Write-Host -ForegroundColor DarkGray -NoNewline "  Software"
    Write-Host -ForegroundColor DarkGray " $uiDot $($SoftwareFromRules.Count) not exported"
    foreach ($Info in ($SoftwareFromRules | Sort-Object { $_.Device.ClassName }, DisplayName)) {
        Write-ExportDriverLine -Info $Info -Glyph $uiSkip -GlyphColor DarkGray -NameColor DarkGray `
            -Detail "$($Info.Device.DriverName) $uiDot $($Info.SoftwareReason)"
    }
}
foreach ($Info in $SoftwareInfo) {
    $reportRows += New-ExportReportRow -Info $Info -SizeBytes 0 -WinPE 'No' -Status "Skipped: $($Info.SoftwareReason)"
}

if ($PnputilDevices.Count -eq 0) {
    Write-Host ''
    Write-Host -ForegroundColor Yellow '     No OEM drivers were found on this device. Nothing was exported.'
}
elseif ($exportedCount -gt 0) {
    $PnputilDevices | Out-File -FilePath "$ExportWinOSRoot\pnputil.txt" -Encoding utf8
    if (Test-Path -Path $ExportWinPERoot) {
        $PnputilDevices | Out-File -FilePath "$ExportWinPERoot\pnputil.txt" -Encoding utf8
    }
    Write-ExportReport -Path $ExportWinOSRoot -Rows $reportRows
    Write-ExportReport -Path $ExportWinPERoot -Rows $reportRows -WinPE
}
else {
    Write-Host ''
    Write-Host -ForegroundColor Yellow '     No hardware drivers were exported.'
}
#endregion
#=================================================
#region Summary
$separator = "  $uiDot  "
$totalSeconds = [math]::Round(((Get-Date) - $startTime).TotalSeconds, 1)
Write-Host ''
Write-Host -ForegroundColor DarkGray ('  ' + ($uiRule * 70))
Write-Host -NoNewline '  '
Write-Host -ForegroundColor Green -NoNewline "$exportedCount exported"
Write-Host -ForegroundColor DarkGray -NoNewline $separator
Write-Host -ForegroundColor Green -NoNewline "$winpeCount for WinPE"
if ($SoftwareInfo.Count -gt 0) {
    Write-Host -ForegroundColor DarkGray -NoNewline "$separator$($SoftwareInfo.Count) software skipped"
}
if ($failedDrivers.Count -gt 0) {
    Write-Host -ForegroundColor DarkGray -NoNewline $separator
    Write-Host -ForegroundColor Red -NoNewline "$($failedDrivers.Count) failed"
}
Write-Host -ForegroundColor DarkGray "$separator$totalSeconds s"
foreach ($item in $failedDrivers) {
    Write-Host -ForegroundColor Red "  $uiCross $item"
}
if ($exportedCount -gt 0) {
    Write-ExportInfo 'Windows drivers' "$(Format-ExportSize (Get-ExportFolderSize -Path $ExportWinOSRoot)) $uiDot $ExportWinOSRoot"
    if ($winpeCount -gt 0) {
        Write-ExportInfo 'WinPE drivers' "$(Format-ExportSize (Get-ExportFolderSize -Path $ExportWinPERoot)) $uiDot $ExportWinPERoot"
    }
    Write-ExportInfo 'Report' 'drivers.md and drivers.csv in each folder above'
}
Write-ExportInfo 'Log' $transcriptPath -Color DarkGray
Write-Host ''
$null = Stop-Transcript -ErrorAction Ignore
if ($exportedCount -gt 0) {
    explorer $ExportOEMRoot
}
#endregion
#=================================================

<#PSScriptInfo
.VERSION 26.12.04
.GUID 6f1ad863-b4de-4272-93b5-4aff0b4eb00a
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
powershell Invoke-Expression -Command (Invoke-RestMethod -Uri deploy.osdcloud.live)
This is abbreviated as
powershell iex (irm deploy.osdcloud.live)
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
    https://raw.githubusercontent.com/OSDeploy/osdcloud.live/main/scripts/deploy.osdcloud.live.ps1
.EXAMPLE
    powershell iex (irm deploy.osdcloud.live)
#>
[CmdletBinding()]
param()
$startTime = Get-Date
$scriptName = 'deploy.osdcloud.live'
$eventName = 'osdcloud_live_deploy'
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
# Win32_OperatingSystem
$osCaption = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Ignore).Caption
$osVersion = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Ignore).Version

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
#region WinPE
if ($deploymentPhase -eq 'WinPE') {
    Invoke-Expression -Command (Invoke-RestMethod -Uri 'https://raw.githubusercontent.com/OSDeploy/osdcloud.live/main/modules/winpe.psm1')
    Write-WinpeDeviceSummary
    Write-WinpeSection 'Requirements'
    $Dism = Test-WinpePowerShellModuleDism -Interactive
    $Storage = Test-WinpePowerShellModuleStorage -Interactive
    if ($Dism -ne $true -or $Storage -ne $true) {
        Write-Host ''
        Write-Host -ForegroundColor Red '  OSDCloud deployment cannot continue without the DISM and Storage PowerShell modules.'
        Write-WinpeSummary -StartTime $startTime -LogPath $transcriptPath
        $null = Stop-Transcript -ErrorAction Ignore
        Break
    }
    Write-WinpeSection 'Network'
    $null = Test-WinpeInternetConnection -Interactive
    Write-WinpeSection 'PowerShell environment'
    Repair-WinpeUserShellFolders -Interactive
    Repair-WinpeRegistryEnvironment -Interactive
    Repair-WinpeSessionEnvironment -Interactive
    # Windows PowerShell 5.1 is always in WinPE, PowerShell 7 is optional. Each has its own settings.
    foreach ($engine in @(Get-WinpePowerShellEngine -IncludeMissing)) {
        Write-WinpeSection $engine.Name
        if (-not $engine.Installed) {
            Write-WinpeResult Info 'pwsh.exe' 'not installed (optional)'
            continue
        }
        Repair-WinpeExecutionPolicyBypass -Engine $engine -Interactive
        Repair-WinpePowerShellFolders -Engine $engine -Interactive
        Repair-WinpePowerShellProfilePaths -Engine $engine -Interactive
        if (-not $engine.IsCore) {
            # The OSD profile.ps1 is only required for Windows PowerShell
            Repair-WinpePowerShellProfile -Interactive
        }
    }
    Write-WinpeSection 'Time'
    Repair-WinpeRealTimeClockUTC -Interactive
    Repair-WinpeTimeService -Interactive
    $null = Test-WinpeNetworkTime -Interactive
    Write-WinpeSection 'Tools and package management'
    Repair-WinpeFileCurlExe -Interactive
    Repair-WinpePackageManagement -Interactive
    Repair-WinpeNugetPackageProvider -Interactive
    Repair-WinpeFileNugetExe -Interactive
    Update-WinpePackageManagementVersion -Interactive
    Update-WinpePowerShellGetVersion -Interactive
    Repair-WinpePSGalleryTrust -Interactive
    Repair-WinpeFileAzcopyExe -Interactive
    Write-WinpeSection 'OSDCloud'
    winpe-InstallPowerShellModule -Name OSDCloud
    Write-WinpeSummary -StartTime $startTime -LogPath $transcriptPath
    $null = Stop-Transcript -ErrorAction Ignore
    Write-Host -ForegroundColor Cyan "  Starting Deploy-OSDCloud $uiDot $((Get-Date).ToString('HH:mm:ss'))"
    Write-Host ''
    Deploy-OSDCloud
}
else {
    Write-Host ''
    Write-Host -ForegroundColor Yellow "  $scriptName runs in WinPE. There is nothing to do in the $deploymentPhase phase."
    Write-Host ''
    $null = Stop-Transcript -ErrorAction Ignore
}
#endregion

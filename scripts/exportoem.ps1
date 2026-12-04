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
    Writes drivers.html (a self-contained report to open in a browser) and drivers.csv
    (for spreadsheets and scripts) into an export folder.
    -WinPE limits the report to the drivers exported for WinPE.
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
    $failedRows = @($Rows | Where-Object { $_.Status -like 'Failed*' })
    $skippedRows = @($Rows | Where-Object { $_.Status -like 'Skipped*' })
    $winpeRows = @($exportedRows | Where-Object { $_.WinPE -eq 'Yes' })
    $totalBytes = ($exportedRows | Measure-Object -Property SizeBytes -Sum).Sum
    if (-not $totalBytes) { $totalBytes = 0 }

    # CSV: every column, one row per driver
    $Rows | Select-Object -Property * -ExcludeProperty SizeBytes |
        Export-Csv -Path (Join-Path $Path 'drivers.csv') -NoTypeInformation -Encoding UTF8

    # HTML
    function ConvertTo-HtmlText { param($Value) [System.Net.WebUtility]::HtmlEncode([string]$Value) }
    if ($WinPE) { $collection = 'WinPE drivers' } else { $collection = 'Windows drivers' }
    $exportedAt = (Get-Date).ToString('yyyy-MM-dd HH:mm')

    $facts = [ordered]@{
        'Device'       = $reportDeviceName
        'Manufacturer' = $deviceManufacturer
        'Model ID'     = $deviceModelId
        'BIOS'         = $computerInfo.BiosSMBIOSBIOSVersion
        'Windows'      = "$windowsBuild $driverArchitecture"
        'Exported'     = "$exportedAt by $scriptName"
    }
    $factHtml = ($facts.GetEnumerator() | ForEach-Object {
            "<div class=`"fact`"><span>$(ConvertTo-HtmlText $_.Key)</span><strong>$(ConvertTo-HtmlText $_.Value)</strong></div>"
        }) -join "`n"

    $stats = @(
        "<div class=`"stat ok`"><strong>$($exportedRows.Count)</strong><span>exported</span></div>"
        "<div class=`"stat`"><strong>$(ConvertTo-HtmlText (Format-ExportSize $totalBytes))</strong><span>total size</span></div>"
    )
    if (-not $WinPE) {
        $stats += "<div class=`"stat pe`"><strong>$($winpeRows.Count)</strong><span>also in WinPE</span></div>"
        $stats += "<div class=`"stat muted`"><strong>$($skippedRows.Count)</strong><span>software, not exported</span></div>"
    }
    if ($failedRows.Count -gt 0) {
        $stats += "<div class=`"stat bad`"><strong>$($failedRows.Count)</strong><span>failed</span></div>"
    }

    $rowHtml = foreach ($row in $Rows) {
        if ($row.Status -eq 'Exported') { $state = 'exported'; $badge = 'Exported' }
        elseif ($row.Status -like 'Failed*') { $state = 'failed'; $badge = 'Failed' }
        else { $state = 'skipped'; $badge = 'Software' }
        $reason = ($row.Status -replace '^(Skipped|Failed):\s*', '')
        $winpeCell = ''
        if ($row.WinPE -eq 'Yes') { $winpeCell = '<span class="tag pe">WinPE</span>' }
        $search = "$($row.Class) $($row.Manufacturer) $($row.Device) $($row.Version) $($row.Inf) $($row.Provider) $($row.HardwareId) $($row.Status)".ToLower()
        @"
<tr data-state="$state" data-winpe="$($row.WinPE)" data-search="$(ConvertTo-HtmlText $search)">
<td><span class="badge $state" title="$(ConvertTo-HtmlText $reason)">$badge</span></td>
<td>$(ConvertTo-HtmlText $row.Class)</td>
<td>$(ConvertTo-HtmlText $row.Manufacturer)</td>
<td><div class="dev">$(ConvertTo-HtmlText $row.Device)</div><div class="sub">$(ConvertTo-HtmlText $row.HardwareId)</div>$(if ($state -ne 'exported') { "<div class=`"sub why`">$(ConvertTo-HtmlText $reason)</div>" })</td>
<td class="mono">$(ConvertTo-HtmlText $row.Version)</td>
<td class="mono">$(ConvertTo-HtmlText $row.Date)</td>
<td class="mono">$(ConvertTo-HtmlText $row.Inf)</td>
<td>$(ConvertTo-HtmlText $row.Provider)</td>
<td class="num" data-sort="$([long]$row.SizeBytes)">$(ConvertTo-HtmlText $row.Size)</td>
<td>$winpeCell</td>
</tr>
"@
    }

    # The WinPE report only holds exported WinPE drivers, so it gets the search box without filters
    $filterButtons = ''
    if (-not $WinPE) {
        $filterButtons = '<button data-filter="all" class="on">All</button><button data-filter="exported">Exported</button>' +
            '<button data-filter="winpe">WinPE</button><button data-filter="skipped">Software</button>'
        if ($failedRows.Count -gt 0) { $filterButtons += '<button data-filter="failed">Failed</button>' }
    }

    $style = @'
:root{--bg:#f6f7f9;--card:#fff;--text:#1b1f24;--muted:#667085;--line:#e4e7ec;--accent:#0b63ce;--ok:#067647;--okbg:#ecfdf3;--pe:#175cd3;--pebg:#eff8ff;--bad:#b42318;--badbg:#fef3f2;--skip:#667085;--skipbg:#f2f4f7}
@media (prefers-color-scheme:dark){:root{--bg:#0f1115;--card:#171a21;--text:#e6e8eb;--muted:#98a2b3;--line:#2a2f3a;--accent:#5aa2ff;--ok:#47cd89;--okbg:#0b2a1c;--pe:#84caff;--pebg:#0b2240;--bad:#f97066;--badbg:#3a1412;--skip:#98a2b3;--skipbg:#232833}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.45 "Segoe UI",system-ui,sans-serif}
main{max-width:1400px;margin:0 auto;padding:32px 24px 48px}
header h1{margin:0;font-size:22px;font-weight:600}header p{margin:4px 0 0;color:var(--muted)}
.facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:1px;background:var(--line);border:1px solid var(--line);border-radius:10px;overflow:hidden;margin:20px 0}
.fact{background:var(--card);padding:12px 16px}.fact span{display:block;color:var(--muted);font-size:12px}.fact strong{font-weight:600;word-break:break-word}
.stats{display:flex;flex-wrap:wrap;gap:12px;margin-bottom:20px}
.stat{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 18px;min-width:140px}
.stat strong{display:block;font-size:22px;font-weight:600}.stat span{color:var(--muted);font-size:12px}
.stat.ok strong{color:var(--ok)}.stat.pe strong{color:var(--pe)}.stat.bad strong{color:var(--bad)}.stat.muted strong{color:var(--skip)}
.tools{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:12px}
.tools input{flex:1;min-width:220px;padding:8px 12px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--text);font:inherit}
.tools button{padding:7px 14px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--text);font:inherit;cursor:pointer}
.tools button.on{background:var(--accent);border-color:var(--accent);color:#fff}
.count{color:var(--muted);font-size:12px;margin-left:auto}
.wrap{background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:auto}
table{width:100%;border-collapse:collapse}
th{position:sticky;top:0;background:var(--card);text-align:left;font-size:12px;font-weight:600;color:var(--muted);padding:10px 12px;border-bottom:1px solid var(--line);cursor:pointer;white-space:nowrap;user-select:none}
th.sorted::after{content:" \25B4"}th.sorted.desc::after{content:" \25BE"}
td{padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top}tr:last-child td{border-bottom:0}
tr[data-state=skipped] td{color:var(--muted)}
.dev{font-weight:500}.sub{color:var(--muted);font-size:12px;word-break:break-all}.why{font-style:italic}
.mono{font-family:Consolas,"Cascadia Mono",monospace;font-size:13px;white-space:nowrap}.num{text-align:right;white-space:nowrap}
.badge,.tag{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600;white-space:nowrap}
.badge.exported{color:var(--ok);background:var(--okbg)}.badge.failed{color:var(--bad);background:var(--badbg)}.badge.skipped{color:var(--skip);background:var(--skipbg)}
.tag.pe{color:var(--pe);background:var(--pebg)}
footer{margin-top:16px;color:var(--muted);font-size:12px}
'@
    $scriptJs = @'
(function(){
var rows=[].slice.call(document.querySelectorAll('tbody tr')),q=document.getElementById('q'),filter='all',count=document.getElementById('count');
function apply(){var t=q.value.trim().toLowerCase(),n=0;rows.forEach(function(r){var s=r.dataset.state,ok=filter==='all'||(filter==='winpe'?(r.dataset.winpe==='Yes'&&s==='exported'):s===filter);ok=ok&&(!t||r.dataset.search.indexOf(t)>=0);r.style.display=ok?'':'none';if(ok)n++});count.textContent=n+' of '+rows.length+' drivers'}
q.addEventListener('input',apply);
[].forEach.call(document.querySelectorAll('.tools button'),function(b){b.addEventListener('click',function(){[].forEach.call(document.querySelectorAll('.tools button'),function(x){x.classList.remove('on')});b.classList.add('on');filter=b.dataset.filter;apply()})});
[].forEach.call(document.querySelectorAll('th'),function(th,i){th.addEventListener('click',function(){var desc=th.classList.contains('sorted')&&!th.classList.contains('desc');[].forEach.call(document.querySelectorAll('th'),function(x){x.classList.remove('sorted','desc')});th.classList.add('sorted');if(desc)th.classList.add('desc');var body=document.querySelector('tbody');rows.sort(function(a,b){var x=a.children[i],y=b.children[i],v=x.dataset.sort!==undefined?(+x.dataset.sort-+y.dataset.sort):x.textContent.localeCompare(y.textContent,undefined,{numeric:true});return desc?-v:v});rows.forEach(function(r){body.appendChild(r)})})});
apply()})();
'@

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>$(ConvertTo-HtmlText "$collection - $reportDeviceName")</title>
<style>
$style
</style>
</head>
<body>
<main>
<header>
<h1>OEM driver report: $(ConvertTo-HtmlText $collection)</h1>
<p>$(ConvertTo-HtmlText $reportDeviceName)</p>
</header>
<section class="facts">
$factHtml
</section>
<section class="stats">
$($stats -join "`n")
</section>
<div class="tools">
<input id="q" type="search" placeholder="Filter by device, class, version, INF or hardware ID">
$filterButtons
<span class="count" id="count"></span>
</div>
<div class="wrap">
<table>
<thead><tr><th>Status</th><th>Class</th><th>Manufacturer</th><th>Device</th><th>Version</th><th>Date</th><th>INF</th><th>Provider</th><th>Size</th><th>WinPE</th></tr></thead>
<tbody>
$($rowHtml -join "`n")
</tbody>
</table>
</div>
<footer>drivers.csv in this folder has the same rows plus the signer, device instance ID and export folder of each driver. Click a column heading to sort.</footer>
</main>
<script>
$scriptJs
</script>
</body>
</html>
"@
    Set-Content -Path (Join-Path $Path 'drivers.html') -Value $html -Encoding UTF8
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
    Write-ExportInfo 'Report' 'drivers.html and drivers.csv in each folder above'
}
Write-ExportInfo 'Log' $transcriptPath -Color DarkGray
Write-Host ''
$null = Stop-Transcript -ErrorAction Ignore
if ($exportedCount -gt 0) {
    explorer $ExportOEMRoot
}
#endregion
#=================================================

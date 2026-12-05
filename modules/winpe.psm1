<#
.SYNOPSIS
WinPE environment setup and configuration functions.

.DESCRIPTION
Functions for configuring the Windows PE environment, including execution policy,
environment variables, package management, and tool installation.

Every Test-* function returns $true or $false. With -Interactive it also writes one
aligned status line. Every Repair-*/Update-* function tests first and repairs only
when needed. With -Interactive it writes the current state, the repair action taken,
and the result.

Console output helpers:
    - Write-WinpeSection        section heading
    - Write-WinpeResult         status line (pass, fail, warn, info, repair)
    - Write-WinpeInfo           label/value line
    - Write-WinpeDeviceSummary  device, firmware, disk and network overview
    - Write-WinpeSummary        totals, elapsed time, next step and log path

Additional functions (can be run after the core setup):
    - winpe-InstallPowerShellModule -Name <ModuleName>
    - winpe-InstallDotNetCore
    - winpe-InstallZip

.NOTES
Functions are designed to be idempotent and can be safely re-run.
Most functions will skip if the target is already configured/installed.
This file is kept ASCII only. Non-ASCII glyphs are built from [char] codes so the
output is the same however the file is downloaded or saved.
#>

#region Console Output
$script:WinpeGlyph = @{
    Pass   = [string][char]0x2713   # check mark
    Fail   = [string][char]0x2717   # ballot x
    Warn   = '!'
    Info   = 'i'
    Repair = [string][char]0x2192   # right arrow
}
$script:WinpeDot = [string][char]0x00B7      # middle dot
$script:WinpeRule = [string][char]0x2500     # box drawing horizontal
$script:WinpeWidth = 72
$script:WinpeLabelWidth = 30
$script:WinpeResults = New-Object -TypeName System.Collections.Generic.List[object]
$script:WinpeSection = ''

function Write-WinpeSection {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Title
    )
    # Results are recorded with the section they appear in, so the summary can tell apart
    # items that appear in more than one section (one per PowerShell engine)
    $script:WinpeSection = $Title
    $ruleLength = [math]::Max(3, $script:WinpeWidth - $Title.Length - 3)
    Write-Host ''
    Write-Host -ForegroundColor Cyan -NoNewline "  $Title "
    Write-Host -ForegroundColor DarkGray ($script:WinpeRule * $ruleLength)
}

function Write-WinpeResult {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true, Position = 0)]
        [ValidateSet('Pass', 'Fail', 'Warn', 'Info', 'Repair')]
        [string]
        $Status,

        [Parameter(Mandatory = $true, Position = 1)]
        [string]
        $Name,

        [Parameter(Position = 2)]
        [string]
        $Detail,

        [string[]]
        $Hint,

        [System.Management.Automation.SwitchParameter]
        $NoRecord
    )
    switch ($Status) {
        'Pass'   { $glyphColor = 'Green';    $detailColor = 'DarkGray' }
        'Fail'   { $glyphColor = 'Red';      $detailColor = 'Yellow' }
        'Warn'   { $glyphColor = 'Yellow';   $detailColor = 'Yellow' }
        'Info'   { $glyphColor = 'DarkGray'; $detailColor = 'DarkGray' }
        'Repair' { $glyphColor = 'Cyan';     $detailColor = 'DarkCyan' }
    }
    Write-Host -ForegroundColor $glyphColor -NoNewline "  $($script:WinpeGlyph[$Status])  "
    if ([string]::IsNullOrWhiteSpace($Detail)) {
        Write-Host -ForegroundColor Gray $Name
    }
    else {
        Write-Host -ForegroundColor Gray -NoNewline $Name.PadRight($script:WinpeLabelWidth)
        Write-Host -ForegroundColor $detailColor $Detail
    }
    foreach ($line in $Hint) {
        if (-not [string]::IsNullOrWhiteSpace($line)) {
            Write-Host -ForegroundColor DarkGray "     $(' ' * $script:WinpeLabelWidth)$line"
        }
    }
    if (-not $NoRecord -and $Status -ne 'Info') {
        $script:WinpeResults.Add([pscustomobject]@{
                Status  = $Status
                Name    = $Name
                Detail  = $Detail
                Section = $script:WinpeSection
            })
    }
}

function Write-WinpeInfo {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true, Position = 0)]
        [string]
        $Name,

        [Parameter(Position = 1)]
        [AllowEmptyString()]
        [AllowNull()]
        [string]
        $Value,

        [System.ConsoleColor]
        $Color = 'White'
    )
    if ([string]::IsNullOrWhiteSpace($Value)) {
        $Value = 'Unknown'
        $Color = 'DarkGray'
    }
    Write-Host -ForegroundColor DarkGray -NoNewline "     $($Name.PadRight($script:WinpeLabelWidth))"
    Write-Host -ForegroundColor $Color $Value
}

function Write-WinpeError {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Name,

        $ErrorRecord
    )
    Write-Host -ForegroundColor Red "  $($script:WinpeGlyph.Fail)  $Name failed"
    if ($ErrorRecord) {
        Write-Host -ForegroundColor DarkGray "     $ErrorRecord"
    }
}

function Write-WinpeSummary {
    [CmdletBinding()]
    param (
        [datetime]
        $StartTime,

        # Log file to show at the end
        [string]
        $LogPath,

        # Command to suggest when checks failed
        [string]
        $NextStep
    )
    $passed = @($script:WinpeResults | Where-Object { $_.Status -eq 'Pass' }).Count
    $failed = @($script:WinpeResults | Where-Object { $_.Status -eq 'Fail' }).Count
    $warned = @($script:WinpeResults | Where-Object { $_.Status -eq 'Warn' }).Count
    $repaired = @($script:WinpeResults | Where-Object { $_.Status -eq 'Repair' }).Count
    $separator = "  $($script:WinpeDot)  "

    Write-Host ''
    Write-Host -ForegroundColor DarkGray ('  ' + ($script:WinpeRule * ($script:WinpeWidth - 2)))
    Write-Host -NoNewline '  '
    Write-Host -ForegroundColor Green -NoNewline "$passed passed"
    if ($warned -gt 0) {
        Write-Host -ForegroundColor DarkGray -NoNewline $separator
        Write-Host -ForegroundColor Yellow -NoNewline "$warned warning$(if ($warned -ne 1) { 's' })"
    }
    Write-Host -ForegroundColor DarkGray -NoNewline $separator
    if ($failed -gt 0) {
        Write-Host -ForegroundColor Red -NoNewline "$failed failed"
    }
    else {
        Write-Host -ForegroundColor DarkGray -NoNewline '0 failed'
    }
    if ($repaired -gt 0) {
        Write-Host -ForegroundColor DarkGray -NoNewline $separator
        Write-Host -ForegroundColor Cyan -NoNewline "$repaired repaired"
    }
    if ($StartTime) {
        $elapsed = [math]::Round(((Get-Date) - $StartTime).TotalSeconds, 1)
        Write-Host -ForegroundColor DarkGray -NoNewline "$separator$elapsed s"
    }
    Write-Host ''
    if ($failed -gt 0) {
        foreach ($item in ($script:WinpeResults | Where-Object { $_.Status -eq 'Fail' })) {
            Write-Host -ForegroundColor DarkGray -NoNewline "  $($script:WinpeGlyph.Fail) "
            Write-Host -ForegroundColor Gray -NoNewline $item.Name
            if ($item.Section) {
                Write-Host -ForegroundColor DarkGray -NoNewline "$separator$($item.Section)"
            }
            Write-Host ''
        }
        if ($NextStep) {
            Write-Host -ForegroundColor DarkGray -NoNewline '  Next  '
            Write-Host -ForegroundColor Cyan $NextStep
        }
    }
    if ($LogPath) {
        Write-Host -ForegroundColor DarkGray "  Log   $LogPath"
    }
    Write-Host ''
}

function Format-WinpeText {
    param (
        $Value
    )
    if ($null -eq $Value) { return '' }
    return ([string]$Value -replace '\s+', ' ').Trim()
}

function Get-WinpeCimInstance {
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $ClassName,

        [string]
        $Namespace = 'root/cimv2',

        [string]
        $Filter
    )
    try {
        if ($Filter) {
            Get-CimInstance -ClassName $ClassName -Namespace $Namespace -Filter $Filter -ErrorAction Stop
        }
        else {
            Get-CimInstance -ClassName $ClassName -Namespace $Namespace -ErrorAction Stop
        }
    }
    catch {
        $null
    }
}

function Format-WinpeTimeSpan {
    param (
        [double]
        $Seconds
    )
    $span = [timespan]::FromSeconds([math]::Abs($Seconds))
    if ($span.TotalDays -ge 1) { return '{0}d {1}h' -f [math]::Floor($span.TotalDays), $span.Hours }
    if ($span.TotalHours -ge 1) { return '{0}h {1}m' -f [math]::Floor($span.TotalHours), $span.Minutes }
    if ($span.TotalMinutes -ge 1) { return '{0}m {1}s' -f [math]::Floor($span.TotalMinutes), $span.Seconds }
    return '{0}s' -f [math]::Round($span.TotalSeconds)
}
#endregion

#region Helpers
function Invoke-WinpeDownload {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Uri,

        [Parameter(Mandatory = $true)]
        [string]
        $Destination,

        [System.Management.Automation.SwitchParameter]
        $AllowCurlFallback
    )

    $curlPath = Join-Path $env:SystemRoot 'System32\\curl.exe'
    if (Test-Path $curlPath) {
        & $curlPath --fail --location --silent --show-error `
            $Uri `
            --output $Destination
        if ($LASTEXITCODE -eq 0 -and (Test-Path $Destination)) {
            return
        }
        Write-Host -ForegroundColor DarkYellow "     curl download failed with exit code $LASTEXITCODE, retrying"
    }

    $bitsDllPath = Join-Path $env:SystemRoot 'System32\QMgr.dll'
    $bitsCommand = $null
    if (Test-Path $bitsDllPath) {
        $bitsCommand = Get-Command -Name Start-BitsTransfer -Module BitsTransfer -ErrorAction SilentlyContinue
    }
    if ($bitsCommand) {
        try {
            Start-BitsTransfer -Source $Uri -Destination $Destination -ErrorAction Stop
            return
        }
        catch {
            Write-Host -ForegroundColor DarkYellow "     Start-BitsTransfer failed, retrying with Invoke-WebRequest"
        }
    }
    $progressPreferenceSaved = $ProgressPreference
    $ProgressPreference = 'SilentlyContinue'
    try {
        Invoke-WebRequest -UseBasicParsing -Uri $Uri -OutFile $Destination -ErrorAction Stop
    }
    finally {
        $ProgressPreference = $progressPreferenceSaved
    }
}

function Invoke-WinpeWebProbe {
    <#
    Sends a HEAD request and reports whether the host answered, how long it took,
    and the server time from the Date header. Any HTTP response counts as reachable.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Uri,

        [int]
        $TimeoutMs = 5000
    )
    $response = $null
    $errorMessage = $null
    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $request = [System.Net.HttpWebRequest]::Create($Uri)
        $request.Method = 'HEAD'
        $request.Timeout = $TimeoutMs
        $request.AllowAutoRedirect = $false
        $response = $request.GetResponse()
    }
    catch {
        $exception = $_.Exception
        if ($exception.InnerException) { $exception = $exception.InnerException }
        if ($exception -is [System.Net.WebException] -and $exception.Response) {
            $response = $exception.Response
        }
        else {
            $errorMessage = $exception.Message
        }
    }
    $stopwatch.Stop()

    $serverTimeUtc = $null
    if ($response) {
        $dateHeader = $response.Headers['Date']
        if ($dateHeader) {
            try {
                $serverTimeUtc = [DateTimeOffset]::Parse($dateHeader, [System.Globalization.CultureInfo]::InvariantCulture).UtcDateTime
            }
            catch {
                $serverTimeUtc = $null
            }
        }
        $response.Close()
    }

    [pscustomobject]@{
        Uri           = $Uri
        Reachable     = [bool]$response
        Milliseconds  = $stopwatch.ElapsedMilliseconds
        ServerTimeUtc = $serverTimeUtc
        LocalTimeUtc  = [DateTime]::UtcNow
        Error         = $errorMessage
    }
}
#endregion

#region PowerShell engines
$script:WinpeCorePolicyName = 'Microsoft.PowerShell:ExecutionPolicy'

function Get-WinpePowerShellEngine {
    <#
    WinPE always has Windows PowerShell 5.1 (powershell.exe). PowerShell 7 (pwsh.exe) is optional.
    The two engines keep separate settings: execution policy, profile paths, profile.ps1 and the
    PowerShell folders (Documents\WindowsPowerShell or Documents\PowerShell, Program Files\...).
    Returns one object per installed engine, Windows PowerShell first, whichever engine is running.
      -Current         only the running engine
      -IncludeMissing  also return PowerShell 7 (Installed = $false) when it is not installed
    #>
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Current,

        [System.Management.Automation.SwitchParameter]
        $IncludeMissing
    )
    $isCore = ($PSVersionTable.PSEdition -eq 'Core')
    #=================================================
    # Windows PowerShell 5.1
    $desktopHome = "$env:SystemRoot\System32\WindowsPowerShell\v1.0"
    if ($isCore) {
        $desktopVersion = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\PowerShell\3\PowerShellEngine' -Name PowerShellVersion -ErrorAction SilentlyContinue).PowerShellVersion
        if (-not $desktopVersion) { $desktopVersion = '5.1' }
        $desktopInstalled = Test-Path -Path "$desktopHome\powershell.exe"
    }
    else {
        $desktopHome = $PSHOME
        $desktopVersion = [string]$PSVersionTable.PSVersion
        $desktopInstalled = $true
    }
    $desktop = [pscustomobject]@{
        Key        = 'Desktop'
        Label      = 'Windows PowerShell'
        Name       = 'Windows PowerShell 5.1'
        Version    = [string]$desktopVersion
        Home       = $desktopHome
        Path       = Join-Path -Path $desktopHome -ChildPath 'powershell.exe'
        FolderName = 'WindowsPowerShell'
        IsCore     = $false
        IsCurrent  = (-not $isCore)
        Installed  = [bool]$desktopInstalled
    }
    #=================================================
    # PowerShell 7 (optional)
    $coreHome = $null
    $coreVersion = $null
    if ($isCore) {
        $coreHome = $PSHOME
        $coreVersion = [string]$PSVersionTable.PSVersion
    }
    else {
        $pwsh = Get-Item -Path "$env:ProgramFiles\PowerShell\7\pwsh.exe" -ErrorAction SilentlyContinue
        if (-not $pwsh) {
            $pwsh = Get-ChildItem -Path "$env:ProgramFiles\PowerShell\*\pwsh.exe" -ErrorAction SilentlyContinue |
                Sort-Object FullName -Descending | Select-Object -First 1
        }
        if ($pwsh) {
            $coreHome = $pwsh.DirectoryName
            # ProductVersion is '7.4.6 SHA: ...'
            $coreVersion = (([string]$pwsh.VersionInfo.ProductVersion) -split ' ')[0]
            if (-not $coreVersion) { $coreVersion = [string]$pwsh.VersionInfo.FileVersion }
        }
    }
    if ($coreHome) { $coreName = "PowerShell $coreVersion" } else { $coreName = 'PowerShell 7' }
    $core = [pscustomobject]@{
        Key        = 'Core'
        Label      = 'PowerShell 7'
        Name       = $coreName
        Version    = $coreVersion
        Home       = $coreHome
        Path       = $(if ($coreHome) { Join-Path -Path $coreHome -ChildPath 'pwsh.exe' })
        FolderName = 'PowerShell'
        IsCore     = $true
        IsCurrent  = $isCore
        Installed  = [bool]$coreHome
    }
    #=================================================
    foreach ($engine in @($desktop, $core)) {
        if ($Current) {
            if ($engine.IsCurrent) { $engine }
        }
        elseif ($engine.Installed -or $IncludeMissing) {
            $engine
        }
    }
}

function Get-WinpeJsonValue {
    # Reads one top-level value from a JSON file, or nothing
    [CmdletBinding()]
    param (
        [string]
        $Path,

        [string]
        $Name
    )
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -Path $Path)) { return }
    try {
        $json = Get-Content -Path $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        if ($json) { $json.$Name }
    }
    catch {
    }
}

function Set-WinpeJsonValue {
    # Sets one top-level value in a JSON file and keeps the rest of the file
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Path,

        [Parameter(Mandatory = $true)]
        [string]
        $Name,

        $Value
    )
    $json = $null
    if (Test-Path -Path $Path) {
        $json = Get-Content -Path $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    }
    if (-not $json) { $json = New-Object -TypeName psobject }
    $json | Add-Member -MemberType NoteProperty -Name $Name -Value $Value -Force
    $text = $json | ConvertTo-Json -Depth 10
    [System.IO.File]::WriteAllText($Path, $text, (New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false))
}

function Get-WinpeExecutionPolicy {
    <#
    Returns the effective execution policy of an engine (Policy) and the scope it comes from (Scope).
    The running engine answers with Get-ExecutionPolicy. The other engine's policy is read from where
    it stores it, in the same order of precedence, without starting it:
      Windows PowerShell  Group Policy, HKCU then HKLM ShellIds\Microsoft.PowerShell, default Restricted
      PowerShell 7        Group Policy (PowerShellCore), the CurrentUser then the $PSHOME
                          powershell.config.json, default RemoteSigned
    #>
    [CmdletBinding()]
    param (
        $Engine
    )
    if (-not $Engine) { $Engine = Get-WinpePowerShellEngine -Current }
    if ($Engine.IsCurrent) {
        $policy = [string](Get-ExecutionPolicy -ErrorAction Stop)
        $scope = 'Default'
        foreach ($item in @(Get-ExecutionPolicy -List -ErrorAction SilentlyContinue)) {
            if ([string]$item.ExecutionPolicy -ne 'Undefined') {
                $scope = [string]$item.Scope
                break
            }
        }
        return [pscustomobject]@{ Policy = $policy; Scope = $scope }
    }
    if ($Engine.IsCore) {
        $policyKey = 'SOFTWARE\Policies\Microsoft\PowerShellCore'
    }
    else {
        $policyKey = 'SOFTWARE\Policies\Microsoft\Windows\PowerShell'
    }
    foreach ($hive in @(@('HKLM', 'MachinePolicy'), @('HKCU', 'UserPolicy'))) {
        $gpo = Get-ItemProperty -Path "$($hive[0]):\$policyKey" -ErrorAction SilentlyContinue
        if ($gpo -and $null -ne $gpo.EnableScripts) {
            if ($gpo.EnableScripts -eq 1 -and $gpo.ExecutionPolicy) { $policy = [string]$gpo.ExecutionPolicy } else { $policy = 'Restricted' }
            return [pscustomobject]@{ Policy = $policy; Scope = $hive[1] }
        }
    }
    if ($Engine.IsCore) {
        $documents = [Environment]::GetFolderPath('MyDocuments')
        if ($documents) {
            $policy = Get-WinpeJsonValue -Path "$documents\PowerShell\powershell.config.json" -Name $script:WinpeCorePolicyName
            if ($policy) { return [pscustomobject]@{ Policy = [string]$policy; Scope = 'CurrentUser' } }
        }
        $policy = Get-WinpeJsonValue -Path "$($Engine.Home)\powershell.config.json" -Name $script:WinpeCorePolicyName
        if ($policy) { return [pscustomobject]@{ Policy = [string]$policy; Scope = 'LocalMachine' } }
        return [pscustomobject]@{ Policy = 'RemoteSigned'; Scope = 'Default' }
    }
    foreach ($hive in @(@('HKCU', 'CurrentUser'), @('HKLM', 'LocalMachine'))) {
        $policy = (Get-ItemProperty -Path "$($hive[0]):\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell" -Name ExecutionPolicy -ErrorAction SilentlyContinue).ExecutionPolicy
        if ($policy) { return [pscustomobject]@{ Policy = [string]$policy; Scope = $hive[1] } }
    }
    [pscustomobject]@{ Policy = 'Restricted'; Scope = 'Default' }
}

function Get-WinpeWindowsPowerShellModule {
    <#
    Lists a module the way Windows PowerShell 5.1 finds it, whichever engine runs this.
    OSDCloud's package management (PackageManagement, PowerShellGet, NuGet, PSGallery) is checked
    for Windows PowerShell. PowerShell 7 has its own copies in $PSHOME\Modules.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Name
    )
    $roots = @(
        "$env:UserProfile\Documents\WindowsPowerShell\Modules",
        "$env:ProgramFiles\WindowsPowerShell\Modules",
        "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules"
    )
    foreach ($root in $roots) {
        $path = Join-Path -Path $root -ChildPath $Name
        if (Test-Path -Path $path) {
            Get-Module -ListAvailable -Name $path -ErrorAction SilentlyContinue
        }
    }
}

function Get-WinpeWindowsPowerShellPolicy {
    # Execution policy of Windows PowerShell, for the package management checks
    $desktop = Get-WinpePowerShellEngine | Where-Object { $_.Key -eq 'Desktop' } | Select-Object -First 1
    try {
        (Get-WinpeExecutionPolicy -Engine $desktop).Policy
    }
    catch {
        'Unknown'
    }
}
#endregion

#region Device Summary
function Write-WinpeDeviceSummary {
    <#
    Writes a read-only overview of the device and the WinPE session.
    Nothing here is recorded as a pass or a failure.
    #>
    [CmdletBinding()]
    param ()
    $dot = " $($script:WinpeDot) "
    $computerSystem = Get-WinpeCimInstance -ClassName Win32_ComputerSystem
    $computerSystemProduct = Get-WinpeCimInstance -ClassName Win32_ComputerSystemProduct
    $bios = Get-WinpeCimInstance -ClassName Win32_BIOS
    $baseBoard = Get-WinpeCimInstance -ClassName Win32_BaseBoard
    $processor = Get-WinpeCimInstance -ClassName Win32_Processor | Select-Object -First 1
    $tpm = Get-WinpeCimInstance -ClassName Win32_Tpm -Namespace 'root/cimv2/Security/MicrosoftTpm'
    #=================================================
    Write-WinpeSection 'Device'
    $manufacturer = Format-WinpeText $computerSystem.Manufacturer
    $model = Format-WinpeText $computerSystem.Model
    $productVersion = Format-WinpeText $computerSystemProduct.Version
    if ($manufacturer -match 'Lenovo' -and $productVersion) {
        # Lenovo reports the machine type in Model and the friendly name in Version
        $model = "$productVersion ($model)"
    }
    Write-WinpeInfo 'Model' ("$manufacturer $model".Trim())

    $productParts = @()
    $boardProduct = Format-WinpeText $baseBoard.Product
    $systemSku = Format-WinpeText $computerSystem.SystemSKUNumber
    if ($boardProduct) { $productParts += $boardProduct }
    if ($systemSku -and $systemSku -ne 'None') { $productParts += "SKU $systemSku" }
    Write-WinpeInfo 'Product' ($productParts -join $dot)
    Write-WinpeInfo 'Serial number' (Format-WinpeText $bios.SerialNumber)

    $biosText = Format-WinpeText $bios.SMBIOSBIOSVersion
    if ($bios.ReleaseDate) {
        $biosText = "$biosText ($(([datetime]$bios.ReleaseDate).ToString('yyyy-MM-dd')))"
    }
    Write-WinpeInfo 'BIOS' $biosText

    $firmwareType = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control' -Name PEFirmwareType -ErrorAction SilentlyContinue).PEFirmwareType
    switch ($firmwareType) {
        1 { $firmwareText = 'BIOS (Legacy)' }
        2 { $firmwareText = 'UEFI' }
        default {
            # PEFirmwareType only exists in WinPE. In full Windows the SecureBoot key only exists on UEFI.
            if (Test-Path -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State') { $firmwareText = 'UEFI' }
            else { $firmwareText = 'Unknown firmware' }
        }
    }
    $secureBoot = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -Name UEFISecureBootEnabled -ErrorAction SilentlyContinue).UEFISecureBootEnabled
    if ($secureBoot -eq 1) { $firmwareText += "${dot}Secure Boot on" }
    elseif ($secureBoot -eq 0) { $firmwareText += "${dot}Secure Boot off" }
    Write-WinpeInfo 'Firmware' $firmwareText

    if ($tpm) {
        $tpmSpec = (([string]$tpm.SpecVersion) -split ',')[0].Trim()
        $tpmText = "TPM $tpmSpec"
        if ($tpm.ManufacturerIdTxt) { $tpmText += "$dot$(Format-WinpeText $tpm.ManufacturerIdTxt)" }
        Write-WinpeInfo 'TPM' $tpmText
    }
    else {
        Write-WinpeInfo 'TPM' 'Not detected' -Color Yellow
    }

    if ($processor) {
        $processorText = Format-WinpeText $processor.Name
        if ($processor.NumberOfCores) {
            $processorText += "$dot$($processor.NumberOfCores) cores / $($processor.NumberOfLogicalProcessors) threads"
        }
        Write-WinpeInfo 'Processor' $processorText
    }
    if ($computerSystem.TotalPhysicalMemory) {
        Write-WinpeInfo 'Memory' ('{0} GB' -f [math]::Round($computerSystem.TotalPhysicalMemory / 1GB, 1))
    }

    $disks = @(Get-WinpeCimInstance -ClassName Win32_DiskDrive | Sort-Object -Property Index)
    if ($disks.Count -eq 0) {
        Write-WinpeInfo 'Disks' 'No disks detected' -Color Yellow
    }
    foreach ($disk in $disks) {
        $diskText = Format-WinpeText $disk.Model
        if ($disk.Size) { $diskText += "$dot$([math]::Round($disk.Size / 1GB)) GB" }
        if ($disk.InterfaceType) { $diskText += "$dot$($disk.InterfaceType)" }
        Write-WinpeInfo "Disk $($disk.Index)" $diskText
    }
    #=================================================
    Write-WinpeSection 'Session'
    $currentVersion = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $osText = ''
    if ($currentVersion) {
        $osText = "$($currentVersion.CurrentMajorVersionNumber).$($currentVersion.CurrentMinorVersionNumber).$($currentVersion.CurrentBuildNumber).$($currentVersion.UBR)"
    }
    if ($env:SystemDrive -eq 'X:') { $osText = "WinPE $osText" }
    Write-WinpeInfo 'Windows' "$osText$dot$($env:PROCESSOR_ARCHITECTURE)"
    foreach ($engine in @(Get-WinpePowerShellEngine -IncludeMissing)) {
        if (-not $engine.Installed) {
            Write-WinpeInfo $engine.Label 'not installed (optional)' -Color DarkGray
            continue
        }
        if ($engine.IsCurrent) {
            Write-WinpeInfo $engine.Label "$($engine.Version)${dot}running this script"
        }
        else {
            Write-WinpeInfo $engine.Label "$($engine.Version)$dot$($engine.Path)"
        }
    }
    Write-WinpeInfo 'Local time' "$((Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))$dot$([System.TimeZoneInfo]::Local.Id)"

    $adapters = @(Get-WinpeCimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = TRUE')
    $hasAddress = $false
    foreach ($adapter in $adapters) {
        $ipv4 = @($adapter.IPAddress | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' -and $_ -notmatch '^169\.254\.' })
        if ($ipv4.Count -eq 0) { continue }
        $hasAddress = $true
        $networkText = "$($ipv4 -join ', ')$dot$(Format-WinpeText $adapter.Description)"
        if ($adapter.DHCPEnabled) { $networkText += "${dot}DHCP" }
        Write-WinpeInfo 'Network' $networkText
    }
    if (-not $hasAddress) {
        Write-WinpeInfo 'Network' 'No IPv4 address assigned' -Color Yellow
    }
}
#endregion

#region PowerShell Modules
function Test-WinpePowerShellModuleDism {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Test
    $module = Get-Module -ListAvailable -Name 'Dism' | Sort-Object Version -Descending | Select-Object -First 1
    $success = [bool]$module
    #=================================================
    # Results
    if ($Interactive) {
        if ($success) {
            Write-WinpeResult Pass 'DISM PowerShell module' "available [$($module.Version)]"
        }
        else {
            Write-WinpeResult Fail 'DISM PowerShell module' 'missing (cannot be repaired online)' `
                -Hint 'Add the ADK Optional Component WinPE-DismCmdlets to the boot image'
        }
    }
    return $success
    #=================================================
}
function Test-WinpePowerShellModuleStorage {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Test
    $module = Get-Module -ListAvailable -Name 'Storage' | Sort-Object Version -Descending | Select-Object -First 1
    $success = [bool]$module
    #=================================================
    # Results
    if ($Interactive) {
        if ($success) {
            Write-WinpeResult Pass 'Storage PowerShell module' "available [$($module.Version)]"
        }
        else {
            Write-WinpeResult Fail 'Storage PowerShell module' 'missing (cannot be repaired online)' `
                -Hint 'Add the ADK Optional Component WinPE-StorageWMI to the boot image'
        }
    }
    return $success
    #=================================================
}
#endregion

#region WinpeNetwork
function Test-WinpeInternetConnection {
    <#
    Checks that the hosts OSDCloud downloads from answer over HTTPS.
    This cannot be repaired from a script.
    #>
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    $endpoints = [ordered]@{
        'PowerShell Gallery' = 'https://www.powershellgallery.com'
        'GitHub'             = 'https://raw.githubusercontent.com'
    }
    $success = $true
    foreach ($endpoint in $endpoints.GetEnumerator()) {
        $probe = Invoke-WinpeWebProbe -Uri $endpoint.Value
        if (-not $probe.Reachable) {
            $success = $false
        }
        if ($Interactive) {
            if ($probe.Reachable) {
                Write-WinpeResult Pass $endpoint.Key "reachable $($script:WinpeDot) $($probe.Milliseconds) ms"
            }
            else {
                Write-WinpeResult Fail $endpoint.Key 'unreachable' -Hint @($endpoint.Value, $probe.Error)
            }
        }
    }
    return $success
}

function Test-WinpeNetworkTime {
    <#
    Compares the device clock with the Date header of a trusted HTTPS host.
    A clock that is wrong by more than 5 minutes breaks TLS, Autopilot and activation.
    This is reported as a warning because it is not repaired automatically.
    #>
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive,

        [int]
        $ToleranceSeconds = 300
    )
    $probe = Invoke-WinpeWebProbe -Uri 'https://www.powershellgallery.com'
    if (-not $probe.ServerTimeUtc) {
        if ($Interactive) {
            Write-WinpeResult Warn 'Clock accuracy' 'could not read network time'
        }
        return $false
    }
    $offsetSeconds = ($probe.LocalTimeUtc - $probe.ServerTimeUtc).TotalSeconds
    $success = [math]::Abs($offsetSeconds) -le $ToleranceSeconds
    if ($Interactive) {
        if ($success) {
            Write-WinpeResult Pass 'Clock accuracy' "in sync with network time $($script:WinpeDot) offset $(Format-WinpeTimeSpan $offsetSeconds)"
        }
        else {
            if ($offsetSeconds -gt 0) { $direction = 'ahead of' } else { $direction = 'behind' }
            Write-WinpeResult Warn 'Clock accuracy' "$(Format-WinpeTimeSpan $offsetSeconds) $direction network time" `
                -Hint 'TLS, Autopilot and activation can fail when the clock is wrong'
        }
    }
    return $success
}
#endregion

#region WinpeExecutionPolicyBypass
function Test-WinpeExecutionPolicyBypass {
    [CmdletBinding()]
    param (
        # An engine from Get-WinpePowerShellEngine. Defaults to the running engine.
        $Engine,

        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Requirements
    if (-not $Engine) { $Engine = Get-WinpePowerShellEngine -Current }
    #=================================================
    # Test
    try {
        $state = Get-WinpeExecutionPolicy -Engine $Engine
    }
    catch {
        Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
        throw
    }
    $success = ($state.Policy -eq 'Bypass')
    #=================================================
    # Results
    if ($Interactive) {
        if ($success) {
            Write-WinpeResult Pass 'Execution policy' "Bypass $($script:WinpeDot) $($state.Scope)"
        }
        else {
            $hint = @()
            if ($state.Scope -match 'Policy$') {
                $hint += 'Set by Group Policy, so it cannot be repaired here'
            }
            Write-WinpeResult Fail 'Execution policy' "$($state.Policy) (expected Bypass) $($script:WinpeDot) $($state.Scope)" -Hint $hint
        }
    }
    return $success
    #=================================================
}
function Repair-WinpeExecutionPolicyBypass {
    [CmdletBinding()]
    param (
        # An engine from Get-WinpePowerShellEngine. Defaults to the running engine.
        $Engine,

        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Requirements
    if (-not $Engine) { $Engine = Get-WinpePowerShellEngine -Current }
    #=================================================
    # Test
    $results = Test-WinpeExecutionPolicyBypass -Engine $Engine
    #=================================================
    # Success
    if ($results -eq $true) {
        if ($Interactive) { $null = Test-WinpeExecutionPolicyBypass -Engine $Engine -Interactive }
        return
    }
    #=================================================
    # Repair
    if ($Interactive) { Write-WinpeResult Repair 'Execution policy' 'Setting LocalMachine to Bypass' }
    try {
        if ($Engine.IsCurrent) {
            Set-ExecutionPolicy -ExecutionPolicy Bypass -Force -ErrorAction Stop
        }
        elseif ($Engine.IsCore) {
            # PowerShell 7 keeps the LocalMachine policy in $PSHOME\powershell.config.json
            Set-WinpeJsonValue -Path "$($Engine.Home)\powershell.config.json" -Name $script:WinpeCorePolicyName -Value 'Bypass'
        }
        else {
            $registryPath = 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell'
            if (-not (Test-Path -Path $registryPath)) {
                $null = New-Item -Path $registryPath -Force -ErrorAction Stop
            }
            Set-ItemProperty -Path $registryPath -Name ExecutionPolicy -Value 'Bypass' -Force -ErrorAction Stop
        }
    }
    catch {
        Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
        throw
    }
    #=================================================
    # Test Again
    if ($Interactive) {
        $results = Test-WinpeExecutionPolicyBypass -Engine $Engine -Interactive
    }
    else {
        $results = Test-WinpeExecutionPolicyBypass -Engine $Engine
    }
    #=================================================
}
#endregion

#region WinpeUserShellFolders
function Get-WinpeUserShellFolderList {
    # Folders every engine needs. The PowerShell folders are per engine, see Get-WinpePowerShellFolderList.
    @(
        "$env:UserProfile\AppData\Local",
        "$env:UserProfile\AppData\Roaming",
        "$env:UserProfile\Desktop"
    )
}
function Test-WinpeUserShellFolders {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Requirements
    $requiredFolders = Get-WinpeUserShellFolderList
    #=================================================
    # Test
    $missingFolders = @($requiredFolders | Where-Object { -not (Test-Path -Path $_) })
    $success = ($missingFolders.Count -eq 0)
    #=================================================
    # Results
    if ($Interactive) {
        $present = $requiredFolders.Count - $missingFolders.Count
        if ($success) {
            Write-WinpeResult Pass 'User shell folders' "$present of $($requiredFolders.Count) present"
        }
        else {
            Write-WinpeResult Fail 'User shell folders' "$present of $($requiredFolders.Count) present, missing:" -Hint $missingFolders
        }
    }
    return $success
    #=================================================
}
function Repair-WinpeUserShellFolders {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Requirements
    $requiredFolders = Get-WinpeUserShellFolderList
    #=================================================
    # Test
    $results = Test-WinpeUserShellFolders
    #=================================================
    # Success
    if ($results -eq $true) {
        if ($Interactive) { $null = Test-WinpeUserShellFolders -Interactive }
        return
    }
    #=================================================
    # Repair
    $missingFolders = @($requiredFolders | Where-Object { -not (Test-Path -Path $_) })
    if ($Interactive) { Write-WinpeResult Repair 'User shell folders' "Creating $($missingFolders.Count) folder(s)" }
    foreach ($item in $missingFolders) {
        try {
            $null = New-Item -Path $item -ItemType Directory -Force -ErrorAction Stop
        }
        catch {
            Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
            throw
        }
    }
    #=================================================
    # Test Again
    if ($Interactive) {
        $results = Test-WinpeUserShellFolders -Interactive
    }
    else {
        $results = Test-WinpeUserShellFolders
    }
    #=================================================
}
#endregion

#region WinpePowerShellFolders
function Get-WinpePowerShellFolderList {
    # Scripts and user folders of one engine (WindowsPowerShell for 5.1, PowerShell for 7)
    param (
        $Engine
    )
    if (-not $Engine) { $Engine = Get-WinpePowerShellEngine -Current }
    $folders = @(
        "$env:ProgramFiles\$($Engine.FolderName)\Scripts",
        "$env:UserProfile\Documents\$($Engine.FolderName)"
    )
    if (-not $Engine.IsCore) {
        $folders += "$env:SystemRoot\system32\WindowsPowerShell\v1.0\Scripts"
    }
    $folders
}
function Test-WinpePowerShellFolders {
    [CmdletBinding()]
    param (
        # An engine from Get-WinpePowerShellEngine. Defaults to the running engine.
        $Engine,

        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Requirements
    $requiredFolders = @(Get-WinpePowerShellFolderList -Engine $Engine)
    #=================================================
    # Test
    $missingFolders = @($requiredFolders | Where-Object { -not (Test-Path -Path $_) })
    $success = ($missingFolders.Count -eq 0)
    #=================================================
    # Results
    if ($Interactive) {
        $present = $requiredFolders.Count - $missingFolders.Count
        if ($success) {
            Write-WinpeResult Pass 'PowerShell folders' "$present of $($requiredFolders.Count) present"
        }
        else {
            Write-WinpeResult Fail 'PowerShell folders' "$present of $($requiredFolders.Count) present, missing:" -Hint $missingFolders
        }
    }
    return $success
    #=================================================
}
function Repair-WinpePowerShellFolders {
    [CmdletBinding()]
    param (
        # An engine from Get-WinpePowerShellEngine. Defaults to the running engine.
        $Engine,

        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Test
    $results = Test-WinpePowerShellFolders -Engine $Engine
    #=================================================
    # Success
    if ($results -eq $true) {
        if ($Interactive) { $null = Test-WinpePowerShellFolders -Engine $Engine -Interactive }
        return
    }
    #=================================================
    # Repair
    $missingFolders = @(Get-WinpePowerShellFolderList -Engine $Engine | Where-Object { -not (Test-Path -Path $_) })
    if ($Interactive) { Write-WinpeResult Repair 'PowerShell folders' "Creating $($missingFolders.Count) folder(s)" }
    foreach ($item in $missingFolders) {
        try {
            $null = New-Item -Path $item -ItemType Directory -Force -ErrorAction Stop
        }
        catch {
            Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
            throw
        }
    }
    #=================================================
    # Test Again
    if ($Interactive) {
        $results = Test-WinpePowerShellFolders -Engine $Engine -Interactive
    }
    else {
        $results = Test-WinpePowerShellFolders -Engine $Engine
    }
    #=================================================
}
#endregion

#region WinpeRegistryEnvironment
function Get-WinpeRequiredEnvironment {
    [ordered]@{
        'APPDATA'      = "$env:UserProfile\AppData\Roaming"
        'HOMEDRIVE'    = "$env:SystemDrive"
        'HOMEPATH'     = "\windows\system32\config\systemprofile"
        'LOCALAPPDATA' = "$env:UserProfile\AppData\Local"
    }
}
function Test-WinpeRegistryEnvironment {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Requirements
    $registryPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
    $requiredEnvironment = Get-WinpeRequiredEnvironment
    #=================================================
    # Test
    $mismatch = @()
    foreach ($item in $requiredEnvironment.GetEnumerator()) {
        $currentValue = (Get-ItemProperty -Path $registryPath -Name $item.Key -ErrorAction SilentlyContinue).($item.Key)
        if ($currentValue -ne $item.Value) {
            $mismatch += "$($item.Key) = $($item.Value)"
        }
    }
    $success = ($mismatch.Count -eq 0)
    #=================================================
    # Results
    if ($Interactive) {
        $names = @($requiredEnvironment.Keys) -join ', '
        if ($success) {
            Write-WinpeResult Pass 'Environment (registry)' $names
        }
        else {
            Write-WinpeResult Fail 'Environment (registry)' "$($mismatch.Count) of $($requiredEnvironment.Count) not set, expected:" -Hint $mismatch
        }
    }
    return $success
    #=================================================
}
function Repair-WinpeRegistryEnvironment {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Requirements
    $registryPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
    $requiredEnvironment = Get-WinpeRequiredEnvironment
    #=================================================
    # Test
    $results = Test-WinpeRegistryEnvironment
    #=================================================
    # Success
    if ($results -eq $true) {
        if ($Interactive) { $null = Test-WinpeRegistryEnvironment -Interactive }
        return
    }
    #=================================================
    # Repair
    if ($Interactive) { Write-WinpeResult Repair 'Environment (registry)' 'Writing variables to HKLM Session Manager' }
    foreach ($item in $requiredEnvironment.GetEnumerator()) {
        $name = $item.Key
        $value = $item.Value
        $currentValue = (Get-ItemProperty -Path $registryPath -Name $name -ErrorAction SilentlyContinue).$name

        if ($currentValue -ne $value) {
            try {
                Set-ItemProperty -Path $registryPath -Name $name -Value $value -Force -ErrorAction Stop
            }
            catch {
                Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
                throw
            }
        }
    }
    #=================================================
    # Test Again
    if ($Interactive) {
        $results = Test-WinpeRegistryEnvironment -Interactive
    }
    else {
        $results = Test-WinpeRegistryEnvironment
    }
    #=================================================
}
#endregion

#region WinpeSessionEnvironment
function Test-WinpeSessionEnvironment {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Requirements
    $requiredEnvironment = Get-WinpeRequiredEnvironment
    #=================================================
    # Test
    $mismatch = @()
    foreach ($item in $requiredEnvironment.GetEnumerator()) {
        $currentValue = [System.Environment]::GetEnvironmentVariable($item.Key, 'Process')
        if ($currentValue -ne $item.Value) {
            $mismatch += "$($item.Key) = $($item.Value)"
        }
    }
    $success = ($mismatch.Count -eq 0)
    #=================================================
    # Results
    if ($Interactive) {
        $names = @($requiredEnvironment.Keys) -join ', '
        if ($success) {
            Write-WinpeResult Pass 'Environment (session)' $names
        }
        else {
            Write-WinpeResult Fail 'Environment (session)' "$($mismatch.Count) of $($requiredEnvironment.Count) not set, expected:" -Hint $mismatch
        }
    }
    return $success
    #=================================================
}
function Repair-WinpeSessionEnvironment {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Requirements
    $requiredEnvironment = Get-WinpeRequiredEnvironment
    #=================================================
    # Test
    $results = Test-WinpeSessionEnvironment
    #=================================================
    # Success
    if ($results -eq $true) {
        if ($Interactive) { $null = Test-WinpeSessionEnvironment -Interactive }
        return
    }
    #=================================================
    # Repair
    if ($Interactive) { Write-WinpeResult Repair 'Environment (session)' 'Setting variables in this session' }
    foreach ($item in $requiredEnvironment.GetEnumerator()) {
        $name = $item.Key
        $value = $item.Value
        $currentValue = [System.Environment]::GetEnvironmentVariable($name, 'Process')
        if ($currentValue -ne $value) {
            try {
                Set-Item -Path "env:$name" -Value $value -ErrorAction Stop
            }
            catch {
                Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
                throw
            }
        }
    }
    #=================================================
    # Test Again
    if ($Interactive) {
        $results = Test-WinpeSessionEnvironment -Interactive
    }
    else {
        $results = Test-WinpeSessionEnvironment
    }
    #=================================================
}
#endregion

#region WinpePowerShellProfilePaths
function Test-WinpePowerShellProfilePaths {
    <#
    The running engine is checked through $PROFILE, which repair can correct for this session.
    Another engine works out $PROFILE from the Documents folder each time it starts, so for that
    engine this checks where Documents resolves to. Repair cannot change that from here, so it is
    a warning.
    #>
    [CmdletBinding()]
    param (
        # An engine from Get-WinpePowerShellEngine. Defaults to the running engine.
        $Engine,

        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Requirements
    if (-not $Engine) { $Engine = Get-WinpePowerShellEngine -Current }
    $profileFolder = "$Home\Documents\$($Engine.FolderName)"
    $expectedAllHosts = "$profileFolder\profile.ps1"
    $expectedCurrentHost = "$profileFolder\Microsoft.PowerShell_profile.ps1"
    #=================================================
    # Test
    $mismatch = @()
    if ($Engine.IsCurrent) {
        if ($PROFILE.CurrentUserAllHosts -ne $expectedAllHosts) {
            $mismatch += "CurrentUserAllHosts = [$($PROFILE.CurrentUserAllHosts)]"
        }
        if ($PROFILE.CurrentUserCurrentHost -ne $expectedCurrentHost) {
            $mismatch += "CurrentUserCurrentHost = [$($PROFILE.CurrentUserCurrentHost)]"
        }
    }
    else {
        $documents = [Environment]::GetFolderPath('MyDocuments')
        if ($documents -ne "$Home\Documents") {
            $mismatch += "Documents resolves to [$documents], expected [$Home\Documents]"
            $mismatch += "$($Engine.Name) sets `$PROFILE when it starts. Run repair from $($Engine.Label) to fix it for that session."
        }
    }
    $success = ($mismatch.Count -eq 0)
    #=================================================
    # Results
    if ($Interactive) {
        if ($success) {
            Write-WinpeResult Pass 'Profile paths (CurrentUser)' $profileFolder
        }
        elseif ($Engine.IsCurrent) {
            Write-WinpeResult Fail 'Profile paths (CurrentUser)' 'not configured' -Hint $mismatch
        }
        else {
            Write-WinpeResult Warn 'Profile paths (CurrentUser)' 'not configured' -Hint $mismatch
        }
    }
    return $success
    #=================================================
}

function Repair-WinpePowerShellProfilePaths {
    [CmdletBinding()]
    param (
        # An engine from Get-WinpePowerShellEngine. Defaults to the running engine.
        $Engine,

        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Requirements
    if (-not $Engine) { $Engine = Get-WinpePowerShellEngine -Current }
    #=================================================
    # Test
    $results = Test-WinpePowerShellProfilePaths -Engine $Engine
    #=================================================
    # Success, or another engine (its $PROFILE cannot be set from this session)
    if ($results -eq $true -or -not $Engine.IsCurrent) {
        if ($Interactive) { $null = Test-WinpePowerShellProfilePaths -Engine $Engine -Interactive }
        return
    }
    #=================================================
    # Repair
    $profileFolder = "$Home\Documents\$($Engine.FolderName)"
    if ($Interactive) { Write-WinpeResult Repair 'Profile paths (CurrentUser)' "Pointing `$PROFILE at $profileFolder" }
    if ($PROFILE.CurrentUserAllHosts -ne "$profileFolder\profile.ps1") {
        $PROFILE.CurrentUserAllHosts = "$profileFolder\profile.ps1"
    }
    if ($PROFILE.CurrentUserCurrentHost -ne "$profileFolder\Microsoft.PowerShell_profile.ps1") {
        $PROFILE.CurrentUserCurrentHost = "$profileFolder\Microsoft.PowerShell_profile.ps1"
    }
    #=================================================
    # Test Again
    if ($Interactive) {
        $results = Test-WinpePowerShellProfilePaths -Engine $Engine -Interactive
    }
    else {
        $results = Test-WinpePowerShellProfilePaths -Engine $Engine
    }
    #=================================================
}
#endregion

#region WinpePowerShellProfile
function Test-WinpePowerShellProfile {
    <#
    The OSD profile block is only required for Windows PowerShell 5.1, so this always checks
    profile.ps1 in the Windows PowerShell home, whichever engine runs it. PowerShell 7 needs none.
    #>
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Requirements
    $Engine = Get-WinpePowerShellEngine | Where-Object { $_.Key -eq 'Desktop' } | Select-Object -First 1
    $profilePath = Join-Path -Path $Engine.Home -ChildPath 'profile.ps1'
    #=================================================
    # Test
    $success = $false
    $reason = 'profile.ps1 does not exist'
    if (Test-Path -Path $profilePath) {
        $existingContent = Get-Content -Path $profilePath -Raw -ErrorAction Stop
        if ($existingContent -match 'OSDCloudBoot PowerShell Profile') {
            $success = $true
        }
        else {
            $reason = 'profile.ps1 exists without the OSD profile block'
        }
    }
    #=================================================
    # Results
    if ($Interactive) {
        if ($success) {
            Write-WinpeResult Pass 'Profile (AllUsersAllHosts)' $profilePath
        }
        else {
            Write-WinpeResult Fail 'Profile (AllUsersAllHosts)' 'not configured' -Hint "$reason [$profilePath]"
        }
    }
    return $success
    #=================================================
}

function Repair-WinpePowerShellProfile {
    # Windows PowerShell 5.1 only, see Test-WinpePowerShellProfile
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Requirements
    $Engine = Get-WinpePowerShellEngine | Where-Object { $_.Key -eq 'Desktop' } | Select-Object -First 1
    #=================================================
    # Test
    $results = Test-WinpePowerShellProfile
    #=================================================
    # Success
    if ($results -eq $true) {
        if ($Interactive) { $null = Test-WinpePowerShellProfile -Interactive }
        return
    }
    #=================================================
    # Repair
    $winpePowerShellProfile = @'
# OSDCloudBoot PowerShell Profile
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$registryPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
$registryPath | ForEach-Object {
    $k = Get-Item $_
    $k.GetValueNames() | ForEach-Object {
        $name = $_
        $value = $k.GetValue($_)
        Set-Item -Path Env:\$name -Value $value
    }
}
'@
    if ($Interactive) { Write-WinpeResult Repair 'Profile (AllUsersAllHosts)' 'Writing OSD profile block' }
    $profileDir = $Engine.Home
    $profilePath = Join-Path -Path $Engine.Home -ChildPath 'profile.ps1'

    try {
        if (Test-Path -Path $profilePath) {
            # Rewrite the whole file with one encoding. Appending UTF-16 text to an ANSI or
            # UTF-8 profile.ps1 left the marker unreadable, so the test failed after every repair.
            # Removing NUL characters recovers a block that was appended that way before.
            $existingContent = [string](Get-Content -Path $profilePath -Raw -ErrorAction Stop)
            $existingContent = $existingContent -replace "`0", ''
            if ($existingContent -match 'OSDCloudBoot PowerShell Profile') {
                $newContent = $existingContent
            }
            else {
                $newContent = $existingContent.TrimEnd() + "`r`n`r`n" + $winpePowerShellProfile
            }
            Set-Content -Path $profilePath -Value $newContent.Trim() -Force -Encoding Unicode -ErrorAction Stop
        }
        else {
            if (-not (Test-Path $profileDir)) {
                $null = New-Item -Path $profileDir -ItemType Directory -Force -ErrorAction SilentlyContinue -WarningAction SilentlyContinue
            }
            $winpePowerShellProfile | Set-Content -Path $profilePath -Force -Encoding Unicode -ErrorAction Stop
        }
    }
    catch {
        Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
        throw
    }
    #=================================================
    # Test Again
    if ($Interactive) {
        $results = Test-WinpePowerShellProfile -Interactive
    }
    else {
        $results = Test-WinpePowerShellProfile
    }
    #=================================================
}
#endregion

#region WinpeRealTimeClockUTC
function Test-WinpeRealTimeClockUTC {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Requirements
    $realTimeIsUniversal = Get-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\TimeZoneInformation' -Name 'RealTimeIsUniversal' -ErrorAction SilentlyContinue
    #=================================================
    # Test
    $success = [bool]($realTimeIsUniversal -and ($realTimeIsUniversal.RealTimeIsUniversal -eq 1))
    #=================================================
    # Results
    if ($Interactive) {
        if ($success) {
            Write-WinpeResult Pass 'Real-time clock' 'UTC (RealTimeIsUniversal = 1)'
        }
        else {
            Write-WinpeResult Fail 'Real-time clock' 'local time (expected UTC)'
        }
    }
    return $success
    #=================================================
}

function Repair-WinpeRealTimeClockUTC {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Test
    $results = Test-WinpeRealTimeClockUTC
    #=================================================
    # Success
    if ($results -eq $true) {
        if ($Interactive) { $null = Test-WinpeRealTimeClockUTC -Interactive }
        return
    }
    #=================================================
    # Repair
    if ($Interactive) { Write-WinpeResult Repair 'Real-time clock' 'Setting RealTimeIsUniversal = 1' }
    try {
        Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\TimeZoneInformation' -Name 'RealTimeIsUniversal' -Value 1 -Type DWord -ErrorAction Stop
    }
    catch {
        Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
        throw
    }
    #=================================================
    # Test Again
    if ($Interactive) {
        $results = Test-WinpeRealTimeClockUTC -Interactive
    }
    else {
        $results = Test-WinpeRealTimeClockUTC
    }
    #=================================================
}
#endregion

#region WinpeTimeService
function Test-WinpeTimeService {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Test
    try {
        $w32timeService = Get-Service -Name w32time -ErrorAction Stop
    }
    catch {
        Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
        throw
    }
    $success = (($w32timeService.StartType -eq 'Automatic') -and ($w32timeService.Status -eq 'Running'))
    #=================================================
    # Results
    if ($Interactive) {
        $state = "$($w32timeService.Status) $($script:WinpeDot) $($w32timeService.StartType)"
        if ($success) {
            Write-WinpeResult Pass 'Time service (w32time)' $state
        }
        else {
            Write-WinpeResult Fail 'Time service (w32time)' "$state (expected Running $($script:WinpeDot) Automatic)"
        }
    }
    return $success
    #=================================================
}
function Repair-WinpeTimeService {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Test
    $results = Test-WinpeTimeService
    #=================================================
    # Success
    if ($results -eq $true) {
        if ($Interactive) { $null = Test-WinpeTimeService -Interactive }
        return
    }
    #=================================================
    # Repair
    try {
        $w32timeService = Get-Service -Name w32time -ErrorAction Stop
    }
    catch {
        Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
        throw
    }
    if ($Interactive) {
        if ($w32timeService.Status -eq 'Running') { $action = 'Setting Automatic and restarting' }
        else { $action = 'Setting Automatic and starting' }
        Write-WinpeResult Repair 'Time service (w32time)' $action
    }

    if ($w32timeService.StartType -ne 'Automatic') {
        try {
            Set-Service -Name w32time -StartupType Automatic -ErrorAction Stop
        }
        catch {
            Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
            throw
        }
    }

    try {
        if ($w32timeService.Status -eq 'Running') {
            Restart-Service -Name w32time -ErrorAction Stop
        }
        else {
            Start-Service -Name w32time -ErrorAction Stop
        }
    }
    catch {
        Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
        throw
    }
    #=================================================
    # Test Again
    if ($Interactive) {
        $results = Test-WinpeTimeService -Interactive
    }
    else {
        $results = Test-WinpeTimeService
    }
    #=================================================
}
#endregion

#region WinpeFileCurlExe
function Test-WinpeFileCurlExe {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Test
    $curlPath = "$env:SystemRoot\System32\curl.exe"
    $success = Test-Path $curlPath
    #=================================================
    # Results
    if ($Interactive) {
        if ($success) {
            $curl = Get-Item -Path $curlPath
            Write-WinpeResult Pass 'curl.exe' "$($curl.VersionInfo.FileVersion)"
        }
        else {
            Write-WinpeResult Fail 'curl.exe' 'not installed' -Hint $curlPath
        }
    }
    return $success
    #=================================================
}

function Repair-WinpeFileCurlExe {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Test
    $results = Test-WinpeFileCurlExe
    #=================================================
    # Success
    if ($results -eq $true) {
        if ($Interactive) { $null = Test-WinpeFileCurlExe -Interactive }
        return
    }
    #=================================================
    # Repair
    if ($Interactive) { Write-WinpeResult Repair 'curl.exe' 'Downloading from curl.se' }
    $curlPath = "$env:SystemRoot\System32\curl.exe"
    $tempZip = "$env:TEMP\curl.zip"
    $tempDir = "$env:TEMP\curl"
    try {
        # Download
        $url = 'https://curl.se/windows/latest.cgi?p=win64-mingw.zip'
        Invoke-WinpeDownload -Uri $url -Destination $tempZip

        # Extract
        $null = New-Item -Path $tempDir -ItemType Directory -Force
        Expand-Archive -Path $tempZip -DestinationPath $tempDir -Force -ErrorAction Stop

        # Install
        Get-ChildItem $tempDir -Include 'curl.exe' -Recurse -ErrorAction Stop |
            ForEach-Object { Copy-Item -Path $_ -Destination $curlPath -Force -ErrorAction Stop }
    }
    catch {
        Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
        throw
    }
    finally {
        # Cleanup
        if (Test-Path $tempZip) { Remove-Item $tempZip -Force -ErrorAction SilentlyContinue }
        if (Test-Path $tempDir) { Remove-Item $tempDir -Recurse -Force -ErrorAction SilentlyContinue }
    }
    #=================================================
    # Test Again
    if ($Interactive) {
        $results = Test-WinpeFileCurlExe -Interactive
    }
    else {
        $results = Test-WinpeFileCurlExe
    }
    #=================================================
}
#endregion

#region WinpePackageManagement
function Install-WinpeGalleryPackage {
    # Downloads a module .nupkg from the PowerShell Gallery and installs it under Program Files
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $Name,

        [Parameter(Mandatory = $true)]
        [string]
        $Version
    )
    $tempZip = "$env:TEMP\$($Name.ToLower()).$Version.zip"
    $tempDir = "$env:TEMP\$Version"
    $moduleDir = "$env:ProgramFiles\WindowsPowerShell\Modules\$Name"
    try {
        $url = "https://www.powershellgallery.com/api/v2/package/$Name/$Version"
        Invoke-WinpeDownload -Uri $url -Destination $tempZip -AllowCurlFallback

        $null = New-Item -Path $tempDir -ItemType Directory -Force
        Expand-Archive -Path $tempZip -DestinationPath $tempDir -Force -ErrorAction Stop

        $null = New-Item -Path $moduleDir -ItemType Directory -Force -ErrorAction SilentlyContinue
        Move-Item -Path $tempDir -Destination "$moduleDir\$Version" -Force -ErrorAction Stop

        Import-Module $Name -Force -Scope Global -ErrorAction Stop
    }
    finally {
        if (Test-Path $tempZip) { Remove-Item $tempZip -Force -ErrorAction SilentlyContinue }
        if (Test-Path $tempDir) { Remove-Item $tempDir -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

function Test-WinpePackageManagement {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Test
    $installedModule = Get-WinpeWindowsPowerShellModule -Name PackageManagement
    $success = [bool]$installedModule
    #=================================================
    # Results
    if ($Interactive) {
        if ($success) {
            $latestVersion = ($installedModule | Sort-Object Version -Descending | Select-Object -First 1).Version
            Write-WinpeResult Pass 'PackageManagement module' "installed [$latestVersion]"
        }
        else {
            Write-WinpeResult Fail 'PackageManagement module' 'not installed'
        }
    }
    return $success
    #=================================================
}

function Repair-WinpePackageManagement {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Test
    $results = Test-WinpePackageManagement
    #=================================================
    # Success
    if ($results -eq $true) {
        if ($Interactive) { $null = Test-WinpePackageManagement -Interactive }
        return
    }
    #=================================================
    # Repair
    if ($Interactive) { Write-WinpeResult Repair 'PackageManagement module' 'Installing 1.4.8.1 from PowerShell Gallery' }
    try {
        Install-WinpeGalleryPackage -Name 'PackageManagement' -Version '1.4.8.1'
    }
    catch {
        Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
        throw
    }
    #=================================================
    # Test Again
    if ($Interactive) {
        $results = Test-WinpePackageManagement -Interactive
    }
    else {
        $results = Test-WinpePackageManagement
    }
    #=================================================
}
#endregion

#region WinpeNuGetPackageProvider
function Get-WinpeNuGetProviderFile {
    <#
    Finds the NuGet provider without loading PackageManagement. Two places are possible:
      - bundled with PackageManagement 1.4 and later (the highest installed version is the one loaded)
      - bootstrapped by Install-PackageProvider into ProviderAssemblies\nuget\<version>
    Returns Path and Version, or nothing. The version is read from the assembly metadata, which
    does not load the assembly.
    #>
    $localAppData = $env:LOCALAPPDATA
    if ([string]::IsNullOrWhiteSpace($localAppData)) { $localAppData = "$env:UserProfile\AppData\Local" }
    $candidates = @()

    $module = Get-WinpeWindowsPowerShellModule -Name PackageManagement |
        Sort-Object Version -Descending | Select-Object -First 1
    if ($module) {
        # Windows PowerShell loads the fullclr build
        $candidates += Join-Path -Path $module.ModuleBase -ChildPath 'fullclr\Microsoft.PackageManagement.NuGetProvider.dll'
    }
    foreach ($root in @("$env:ProgramFiles\PackageManagement\ProviderAssemblies\nuget", "$localAppData\PackageManagement\ProviderAssemblies\nuget")) {
        if (Test-Path -Path $root) {
            $candidates += @(Get-ChildItem -Path $root -Recurse -Filter 'Microsoft.PackageManagement.NuGetProvider.dll' -File -ErrorAction SilentlyContinue |
                    Sort-Object FullName -Descending | ForEach-Object { $_.FullName })
        }
    }
    foreach ($path in $candidates) {
        if (Test-Path -Path $path) {
            try {
                $version = [System.Reflection.AssemblyName]::GetAssemblyName($path).Version
            }
            catch {
                $version = (Get-Item -Path $path).VersionInfo.FileVersion
            }
            return [pscustomobject]@{ Path = $path; Version = $version }
        }
    }
}

function Test-WinpeNuGetPackageProvider {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Test
    $success = $false
    $reason = $null
    $provider = $null
    $executionPolicy = Get-WinpeWindowsPowerShellPolicy
    if (-not (Get-WinpeWindowsPowerShellModule -Name PackageManagement)) {
        $reason = 'not installed (requires PackageManagement)'
    }
    elseif ($executionPolicy -ne 'Bypass' -and $executionPolicy -ne 'Unrestricted') {
        $reason = "not installed (requires Windows PowerShell execution policy Bypass, current $executionPolicy)"
    }
    else {
        # Look for the provider assembly on disk instead of calling Get-PackageProvider.
        # Get-PackageProvider loads every provider, including PowerShellGet, which creates
        # Documents\WindowsPowerShell\Scripts, so a test run would change what it reports on.
        $provider = Get-WinpeNuGetProviderFile
        if ($provider) {
            $success = $true
        }
        else {
            $reason = 'not installed'
        }
    }
    #=================================================
    # Results
    if ($Interactive) {
        if ($success) {
            Write-WinpeResult Pass 'NuGet package provider' "installed [$($provider.Version)]"
        }
        else {
            Write-WinpeResult Fail 'NuGet package provider' $reason
        }
    }
    return $success
    #=================================================
}

function Repair-WinpeNugetPackageProvider {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Test
    $results = Test-WinpeNuGetPackageProvider
    #=================================================
    # Success
    if ($results -eq $true) {
        if ($Interactive) { $null = Test-WinpeNuGetPackageProvider -Interactive }
        return
    }
    #=================================================
    # Repair
    if ($Interactive) { Write-WinpeResult Repair 'NuGet package provider' 'Install-PackageProvider -Name NuGet' }
    try {
        Install-PackageProvider -Name NuGet -Force -Scope AllUsers -ErrorAction Stop | Out-Null
    }
    catch {
        Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
        throw
    }
    #=================================================
    # Test Again
    if ($Interactive) {
        $results = Test-WinpeNuGetPackageProvider -Interactive
    }
    else {
        $results = Test-WinpeNuGetPackageProvider
    }
    #=================================================
}
#endregion

#region WinpeFileNugetExe
function Get-WinpeNugetExePath {
    # $env:LOCALAPPDATA may not be set in WinPE, so should not use env:LOCALAPPDATA
    $nugetPath = Join-Path -Path "$env:UserProfile\AppData\Local" -ChildPath 'Microsoft\Windows\PowerShell\PowerShellGet\'
    Join-Path -Path $nugetPath -ChildPath 'NuGet.exe'
}
function Test-WinpeFileNugetExe {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Requirements
    $nugetExeFilePath = Get-WinpeNugetExePath
    #=================================================
    # Test
    $success = Test-Path $nugetExeFilePath
    #=================================================
    # Results
    if ($Interactive) {
        if ($success) {
            $nugetExe = Get-Item -Path $nugetExeFilePath
            Write-WinpeResult Pass 'nuget.exe' "$($nugetExe.VersionInfo.FileVersion)"
        }
        else {
            Write-WinpeResult Fail 'nuget.exe' 'not installed' -Hint $nugetExeFilePath
        }
    }
    return $success
    #=================================================
}
function Repair-WinpeFileNugetExe {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Test
    $results = Test-WinpeFileNugetExe
    #=================================================
    # Success
    if ($results -eq $true) {
        if ($Interactive) { $null = Test-WinpeFileNugetExe -Interactive }
        return
    }
    #=================================================
    # Repair
    if ($Interactive) { Write-WinpeResult Repair 'nuget.exe' 'Downloading from nuget.org' }
    $nugetExeSourceURL = 'https://nuget.org/nuget.exe'
    $nugetExeFilePath = Get-WinpeNugetExePath
    $nugetPath = Split-Path -Path $nugetExeFilePath -Parent

    try {
        # Create directory if it does not exist
        if (-not (Test-Path -Path $nugetPath)) {
            $null = New-Item -Path $nugetPath -ItemType Directory -Force -ErrorAction SilentlyContinue -WarningAction SilentlyContinue
        }
        # Download using curl when available, then BitsTransfer, then Invoke-WebRequest
        Invoke-WinpeDownload -Uri $nugetExeSourceURL -Destination $nugetExeFilePath -AllowCurlFallback
    }
    catch {
        Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
        throw
    }
    #=================================================
    # Test Again
    if ($Interactive) {
        $results = Test-WinpeFileNugetExe -Interactive
    }
    else {
        $results = Test-WinpeFileNugetExe
    }
    #=================================================
}
#endregion

#region WinpePackageManagementVersion
function Test-WinpePackageManagementVersion {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Test
    $allModules = Get-WinpeWindowsPowerShellModule -Name PackageManagement | Sort-Object Version -Descending
    $installedModule = $allModules | Where-Object { $_.Version -ge [version]'1.4.8.1' }
    $success = [bool]$installedModule
    #=================================================
    # Results
    if ($Interactive) {
        if ($success) {
            $latestVersion = ($installedModule | Select-Object -First 1).Version
            Write-WinpeResult Pass 'PackageManagement 1.4.8.1+' "$latestVersion"
        }
        else {
            $current = ($allModules | Select-Object -First 1).Version
            if (-not $current) { $current = 'not installed' }
            Write-WinpeResult Fail 'PackageManagement 1.4.8.1+' "$current (1.4.8.1 or later required)"
        }
    }
    return $success
    #=================================================
}
function Update-WinpePackageManagementVersion {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Test
    $results = Test-WinpePackageManagementVersion
    #=================================================
    # Success
    if ($results -eq $true) {
        if ($Interactive) { $null = Test-WinpePackageManagementVersion -Interactive }
        return
    }
    #=================================================
    # Repair
    if ($Interactive) { Write-WinpeResult Repair 'PackageManagement 1.4.8.1+' 'Installing 1.4.8.1 from PowerShell Gallery' }
    try {
        Install-WinpeGalleryPackage -Name 'PackageManagement' -Version '1.4.8.1'
    }
    catch {
        Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
        throw
    }
    #=================================================
    # Test Again
    if ($Interactive) {
        $results = Test-WinpePackageManagementVersion -Interactive
    }
    else {
        $results = Test-WinpePackageManagementVersion
    }
    #=================================================
}
#endregion

#region WinpePowerShellGetVersion
function Test-WinpePowerShellGetVersion {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Test
    $allModules = Get-WinpeWindowsPowerShellModule -Name PowerShellGet | Sort-Object Version -Descending
    $installedModule = $allModules | Where-Object { $_.Version -ge [version]'2.2.5' }
    $success = [bool]$installedModule
    #=================================================
    # Results
    if ($Interactive) {
        if ($success) {
            $latestVersion = ($installedModule | Select-Object -First 1).Version
            Write-WinpeResult Pass 'PowerShellGet 2.2.5+' "$latestVersion"
        }
        else {
            $current = ($allModules | Select-Object -First 1).Version
            if (-not $current) { $current = 'not installed' }
            Write-WinpeResult Fail 'PowerShellGet 2.2.5+' "$current (2.2.5 or later required)"
        }
    }
    return $success
    #=================================================
}
function Update-WinpePowerShellGetVersion {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Test
    $results = Test-WinpePowerShellGetVersion
    #=================================================
    # Success
    if ($results -eq $true) {
        if ($Interactive) { $null = Test-WinpePowerShellGetVersion -Interactive }
        return
    }
    #=================================================
    # Repair
    if ($Interactive) { Write-WinpeResult Repair 'PowerShellGet 2.2.5+' 'Installing 2.2.5 from PowerShell Gallery' }
    try {
        Install-WinpeGalleryPackage -Name 'PowerShellGet' -Version '2.2.5'
    }
    catch {
        Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
        throw
    }
    #=================================================
    # Test Again
    if ($Interactive) {
        $results = Test-WinpePowerShellGetVersion -Interactive
    }
    else {
        $results = Test-WinpePowerShellGetVersion
    }
    #=================================================
}
#endregion

#region WinpePSGalleryTrust
function Test-WinpePSGalleryTrust {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Test
    $success = $false
    $detail = $null
    $executionPolicy = Get-WinpeWindowsPowerShellPolicy
    if ($executionPolicy -ne 'Bypass' -and $executionPolicy -ne 'Unrestricted') {
        $detail = "not trusted (requires Windows PowerShell execution policy Bypass, current $executionPolicy)"
    }
    else {
        # Read PowerShellGet's repository file instead of calling Get-PSRepository. Loading
        # PowerShellGet creates Documents\WindowsPowerShell\Scripts\InstalledScriptInfos, so a
        # test run would change the User shell folders result it had just reported.
        $localAppData = $env:LOCALAPPDATA
        if ([string]::IsNullOrWhiteSpace($localAppData)) { $localAppData = "$env:UserProfile\AppData\Local" }
        $repositoryFile = Join-Path -Path $localAppData -ChildPath 'Microsoft\Windows\PowerShell\PowerShellGet\PSRepositories.xml'
        $PowerShellGallery = $null
        $repositories = $null
        if (Test-Path -Path $repositoryFile) {
            try {
                $repositories = Import-Clixml -Path $repositoryFile -ErrorAction Stop
            }
            catch {
                $repositories = $null
            }
        }
        if ($repositories -and $repositories.Contains('PSGallery')) {
            $PowerShellGallery = $repositories['PSGallery']
        }
        if (-not (Test-Path -Path $repositoryFile)) {
            # PowerShellGet registers PSGallery as Untrusted the first time it loads
            $detail = 'not configured (PowerShellGet defaults to Untrusted)'
        }
        elseif (-not $PowerShellGallery) {
            $detail = 'repository not registered'
        }
        elseif ($PowerShellGallery.InstallationPolicy -eq 'Trusted') {
            $success = $true
            $detail = 'Trusted'
        }
        else {
            $detail = "$($PowerShellGallery.InstallationPolicy) (expected Trusted)"
        }
    }
    #=================================================
    # Results
    if ($Interactive) {
        if ($success) {
            Write-WinpeResult Pass 'PSGallery repository' $detail
        }
        else {
            Write-WinpeResult Fail 'PSGallery repository' $detail
        }
    }
    return $success
    #=================================================
}
function Repair-WinpePSGalleryTrust {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Test
    $results = Test-WinpePSGalleryTrust
    #=================================================
    # Success
    if ($results -eq $true) {
        if ($Interactive) { $null = Test-WinpePSGalleryTrust -Interactive }
        return
    }
    #=================================================
    # Repair
    if ($Interactive) { Write-WinpeResult Repair 'PSGallery repository' 'Setting InstallationPolicy to Trusted' }
    try {
        Set-PSRepository -Name PSGallery -InstallationPolicy Trusted -ErrorAction Stop
    }
    catch {
        Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
        throw
    }
    #=================================================
    # Test Again
    if ($Interactive) {
        $results = Test-WinpePSGalleryTrust -Interactive
    }
    else {
        $results = Test-WinpePSGalleryTrust
    }
    #=================================================
}
#endregion

#region WinpeFileAzcopyExe
function Test-WinpeFileAzcopyExe {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Test
    $azcopyPath = "$env:SystemRoot\System32\azcopy.exe"
    $success = Test-Path $azcopyPath
    #=================================================
    # Results
    if ($Interactive) {
        if ($success) {
            $azcopy = Get-Item -Path $azcopyPath
            Write-WinpeResult Pass 'azcopy.exe' "installed $($script:WinpeDot) $([math]::Round($azcopy.Length / 1MB)) MB"
        }
        else {
            Write-WinpeResult Fail 'azcopy.exe' 'not installed' -Hint $azcopyPath
        }
    }
    return $success
    #=================================================
}

function Repair-WinpeFileAzcopyExe {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Test
    $results = Test-WinpeFileAzcopyExe
    #=================================================
    # Success
    if ($results -eq $true) {
        if ($Interactive) { $null = Test-WinpeFileAzcopyExe -Interactive }
        return
    }
    #=================================================
    # Repair
    if ($Interactive) { Write-WinpeResult Repair 'azcopy.exe' 'Downloading from aka.ms' }
    $azcopyPath = "$env:SystemRoot\System32\azcopy.exe"
    $tempZip = "$env:TEMP\azcopy.zip"
    $tempDir = "$env:TEMP\azcopy"

    try {
        # Determine download URL based on architecture
        if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") {
            $downloadUrl = 'https://aka.ms/downloadazcopy-v10-windows-arm64'
        }
        elseif ($env:PROCESSOR_ARCHITECTURE -eq "AMD64") {
            $downloadUrl = 'https://aka.ms/downloadazcopy-v10-windows'
        }
        else {
            throw "Unsupported processor architecture: $env:PROCESSOR_ARCHITECTURE"
        }

        Invoke-WinpeDownload -Uri $downloadUrl -Destination $tempZip -AllowCurlFallback

        # Extract
        $null = New-Item -Path $tempDir -ItemType Directory -Force
        Expand-Archive -Path $tempZip -DestinationPath $tempDir -Force -ErrorAction Stop

        # Install
        Get-ChildItem $tempDir -Include 'azcopy.exe' -Recurse -ErrorAction Stop |
            ForEach-Object { Copy-Item -Path $_.FullName -Destination $azcopyPath -Force -ErrorAction Stop }
    }
    catch {
        Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
        throw
    }
    finally {
        # Cleanup
        if (Test-Path $tempZip) { Remove-Item $tempZip -Force -ErrorAction SilentlyContinue }
        if (Test-Path $tempDir) { Remove-Item $tempDir -Recurse -Force -ErrorAction SilentlyContinue }
    }
    #=================================================
    # Test Again
    if ($Interactive) {
        $results = Test-WinpeFileAzcopyExe -Interactive
    }
    else {
        $results = Test-WinpeFileAzcopyExe
    }
    #=================================================
}
#endregion

#region Other
function winpe-RepairTls {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Force
    )

    $SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol

    if ($SecurityProtocol -band [Net.SecurityProtocolType]::Tls12) {
        Write-WinpeResult Pass 'Transport Layer Security' "Tls12 enabled [$SecurityProtocol]"
        return
    }

    if (-not ($Force)) {
        Write-WinpeResult Warn 'Transport Layer Security' "Tls12 is not enabled [$SecurityProtocol]"
        return
    }

    # Repair
    Write-WinpeResult Repair 'Transport Layer Security' 'Enabling Tls12'
    try {
        [Net.ServicePointManager]::SecurityProtocol = $SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        Write-WinpeResult Pass 'Transport Layer Security' "Tls12 enabled [$([Net.ServicePointManager]::SecurityProtocol)]"
    }
    catch {
        Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
        throw
    }
}

function winpe-InstallDotNetCore {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Force
    )

    $dotNetCoreUrl = 'https://builds.dotnet.microsoft.com/dotnet/Runtime/10.0.1/dotnet-runtime-10.0.1-win-x64.zip'
    $dotNetCoreZip = Join-Path -Path $env:TEMP -ChildPath 'dotnet-runtime.zip'
    $dotNetCoreDir = Join-Path -Path $env:ProgramFiles -ChildPath 'dotnet'

    try {
        Write-WinpeResult Repair '.NET Runtime' 'Downloading 10.0.1'
        Invoke-WinpeDownload -Uri $dotNetCoreUrl -Destination $dotNetCoreZip -AllowCurlFallback

        if (-not (Test-Path $dotNetCoreDir)) {
            $null = New-Item -Path $dotNetCoreDir -ItemType Directory -Force
        }
        Expand-Archive -Path $dotNetCoreZip -DestinationPath $dotNetCoreDir -Force -ErrorAction Stop
        Write-WinpeResult Pass '.NET Runtime' "installed [10.0.1] $dotNetCoreDir"
    }
    catch {
        Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
        throw
    }
    finally {
        if (Test-Path $dotNetCoreZip) { Remove-Item $dotNetCoreZip -Force -ErrorAction SilentlyContinue }
    }
}

function winpe-InstallPowerShellModule {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [System.String]
        $Name,

        [System.Management.Automation.SwitchParameter]
        $Force
    )
    $label = "$Name module"

    $InstalledModule = Get-Module -Name $Name -ListAvailable -ErrorAction SilentlyContinue |
        Sort-Object Version -Descending |
        Select-Object -First 1

    # If installed and not forcing, check for updates
    if ($InstalledModule -and -not $Force) {
        try {
            $GalleryModule = Find-Module -Name $Name -ErrorAction SilentlyContinue -WarningAction SilentlyContinue

            if ($GalleryModule -and ([version]$GalleryModule.Version -gt [version]$InstalledModule.Version)) {
                Write-WinpeResult Repair $label "Updating $($InstalledModule.Version) to $($GalleryModule.Version) from PowerShell Gallery"
                Install-Module -Name $Name -Force -Scope AllUsers -SkipPublisherCheck -AllowClobber -ErrorAction Stop -WarningAction SilentlyContinue
                Import-Module -Name $Name -Force -DisableNameChecking -ErrorAction SilentlyContinue
                Write-WinpeResult Pass $label "$($GalleryModule.Version) (latest)"
                return
            }

            # Already installed and current
            Import-Module -Name $Name -Force -DisableNameChecking -ErrorAction SilentlyContinue
            if ($GalleryModule) {
                Write-WinpeResult Pass $label "$($InstalledModule.Version) (latest)"
            }
            else {
                Write-WinpeResult Pass $label "$($InstalledModule.Version) (could not check PowerShell Gallery for updates)"
            }
            return
        }
        catch {
            Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
            throw
        }
    }

    # Module not installed or forced, install it
    try {
        Write-WinpeResult Repair $label 'Installing from PowerShell Gallery'
        $GalleryModule = Find-Module -Name $Name -ErrorAction Stop -WarningAction SilentlyContinue

        if (-not $GalleryModule) {
            throw "Module $Name not found in PowerShell Gallery"
        }

        Install-Module -Name $Name -Scope AllUsers -Force -SkipPublisherCheck -AllowClobber -ErrorAction Stop -WarningAction SilentlyContinue
        Import-Module -Name $Name -Force -DisableNameChecking -ErrorAction Stop
        Write-WinpeResult Pass $label "$($GalleryModule.Version) (latest)"
    }
    catch {
        Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
        throw
    }
}

function winpe-InstallZip {
    [CmdletBinding()]
    param ()

    # requires both 7zr.exe and 7za.exe
    $zip7rPath = "$env:SystemRoot\System32\7zr.exe"
    $zip7aPath = "$env:SystemRoot\System32\7za.exe"

    if ((Test-Path $zip7rPath) -and (Test-Path $zip7aPath)) {
        $zip = Get-Item -Path $zip7rPath
        Write-WinpeResult Pass '7-Zip' "$($zip.VersionInfo.FileVersion)"
        return
    }

    try {
        $downloadUrl = 'https://github.com/ip7z/7zip/releases/download/25.01/7z2501-extra.7z'
        $tempZip = "$env:TEMP\7z2501-extra.7z"
        $tempDir = "$env:TEMP\7za"

        Write-WinpeResult Repair '7-Zip' "Downloading 25.01" -Hint $downloadUrl

        Invoke-WinpeDownload -Uri $downloadUrl -Destination $tempZip -AllowCurlFallback

        # Extract
        $null = New-Item -Path $tempDir -ItemType Directory -Force
        Expand-Archive -Path $tempZip -DestinationPath $tempDir -Force -ErrorAction Stop

        # Install
        if ($env:PROCESSOR_ARCHITECTURE -eq "AMD64") {
            Copy-Item -Path "$tempDir\7za\x64\*" -Destination $env:SystemRoot\System32 -Recurse -Force -ErrorAction Stop
        }
        elseif ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") {
            Copy-Item -Path "$tempDir\7za\arm64\*" -Destination $env:SystemRoot\System32 -Recurse -Force -ErrorAction Stop
        }

        Write-WinpeResult Pass '7-Zip' '25.01'
    }
    catch {
        Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
        throw
    }
}

Add-Type -Namespace Win32 -Name NativeMethods -MemberDefinition @"
  [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
  public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);
"@ -ErrorAction SilentlyContinue

function Send-SettingChange {
  $HWND_BROADCAST = [IntPtr] 0xffff;
  $WM_SETTINGCHANGE = 0x1a;
  $result = [UIntPtr]::Zero

  [void] ([Win32.Nativemethods]::SendMessageTimeout($HWND_BROADCAST, $WM_SETTINGCHANGE, [UIntPtr]::Zero, "Environment", 2, 5000, [ref] $result))
}
#endregion

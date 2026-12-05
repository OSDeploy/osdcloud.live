<#
.SYNOPSIS
    Static and read-only validation for the osdcloud.live repository.
.DESCRIPTION
    1. Parses every .ps1/.psm1 file with the PowerShell parser.
    2. Checks that modules/winpe.psm1 is ASCII only.
    3. Checks that every Test-Winpe*/Repair-Winpe*/Update-Winpe*/Write-Winpe*/winpe-* command
       called by a script is defined in the module.
    4. Checks the Test-/Repair- contract: every Test-Winpe*, Repair-Winpe* and Update-Winpe*
       function has an -Interactive switch.
    5. With -RunChecks: loads the local module and runs the device summary and every
       Test-Winpe* function with -Interactive. Nothing is repaired or changed.
    Run it with Windows PowerShell 5.1 (powershell.exe), the default engine in WinPE, and also
    with pwsh.exe, since PowerShell 7 is optional in WinPE and the scripts may run there.
.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .claude\skills\validate-osdcloud-live\scripts\Invoke-Validation.ps1 -RepoRoot . -RunChecks
#>
[CmdletBinding()]
param (
    [string]
    $RepoRoot = (Get-Location).Path,

    [switch]
    $RunChecks
)
$ErrorActionPreference = 'Stop'
$failures = New-Object System.Collections.Generic.List[string]
$modulePath = Join-Path $RepoRoot 'modules\winpe.psm1'

Write-Host "PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition))"
if ($PSVersionTable.PSVersion.Major -ne 5) {
    Write-Host -ForegroundColor Yellow 'Note: Windows PowerShell 5.1 is the WinPE default. Run this with powershell.exe as well.'
}

#region 1. Parse
$files = @(Get-ChildItem -Path $RepoRoot -Recurse -Include *.ps1, *.psm1 -File |
        Where-Object { $_.FullName -notmatch '\\\.git\\|\\\.claude\\' })
$asts = @{}
foreach ($file in $files) {
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
    $asts[$file.FullName] = $ast
    if ($errors.Count -gt 0) {
        foreach ($e in $errors) {
            $failures.Add("Parse error $($file.Name):$($e.Extent.StartLineNumber) $($e.Message)")
        }
    }
}
Write-Host "Parsed $($files.Count) files"
#endregion

#region 2. ASCII
if (Test-Path $modulePath) {
    $lineNumber = 0
    foreach ($line in [System.IO.File]::ReadAllLines($modulePath)) {
        $lineNumber++
        if ($line -match '[^\x00-\x7F]') {
            $failures.Add("Non-ASCII character in winpe.psm1:$lineNumber (build glyphs with [char] codes)")
        }
    }
}
else {
    $failures.Add("Module not found: $modulePath")
}
#endregion

#region 3. Called commands exist in the module
$moduleAst = $asts[(Resolve-Path $modulePath).Path]
$moduleFunctions = @($moduleAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true))
$definedNames = @($moduleFunctions | ForEach-Object { $_.Name })
$pattern = '^(Test|Repair|Update|Write|Install|Invoke|Format|Get)-Winpe|^winpe-'

foreach ($file in $files | Where-Object { $_.Extension -eq '.ps1' }) {
    $ast = $asts[$file.FullName]
    $localNames = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object { $_.Name })
    $commands = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)
    foreach ($command in $commands) {
        $name = $command.GetCommandName()
        if (-not $name -or $name -notmatch $pattern) { continue }
        if ($definedNames -notcontains $name -and $localNames -notcontains $name) {
            $failures.Add("$($file.Name):$($command.Extent.StartLineNumber) calls $name, which winpe.psm1 does not define")
        }
    }
}
#endregion

#region 4. Contract
foreach ($function in $moduleFunctions | Where-Object { $_.Name -match '^(Test|Repair|Update)-Winpe' }) {
    $parameters = @()
    if ($function.Body.ParamBlock) {
        $parameters = @($function.Body.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
    }
    if ($parameters -notcontains 'Interactive') {
        $failures.Add("$($function.Name) has no -Interactive switch")
    }
}
foreach ($function in $moduleFunctions | Where-Object { $_.Name -match '^Test-Winpe' }) {
    $paired = $function.Name -replace '^Test-', ''
    $hasRepair = $definedNames -contains "Repair-$paired" -or $definedNames -contains "Update-$paired"
    Write-Host ("  {0,-42} {1}" -f $function.Name, $(if ($hasRepair) { 'has repair' } else { 'test only' }))
}
#endregion

#region 4b. Test functions are read-only
# test.osdcloud.live must not change the environment it reports on. Walk every Test-Winpe*
# function and the device summary, follow the module functions they call, and flag commands
# that write state or load PowerShellGet/PackageManagement providers (PowerShellGet creates
# Documents\WindowsPowerShell\Scripts when it loads).
$writeCommands = @(
    'New-Item', 'Set-Item', 'Remove-Item', 'Move-Item', 'Copy-Item', 'Rename-Item',
    'New-ItemProperty', 'Set-ItemProperty', 'Remove-ItemProperty',
    'Set-Content', 'Add-Content', 'Clear-Content', 'Out-File', 'Export-Clixml', 'Export-Csv', 'Expand-Archive',
    'Set-ExecutionPolicy', 'Set-Service', 'Start-Service', 'Stop-Service', 'Restart-Service', 'Set-Date',
    'Import-Module', 'Install-Module', 'Install-Script', 'Install-PackageProvider', 'Import-PackageProvider',
    'Get-PackageProvider', 'Get-Package', 'Find-Package', 'Find-Module', 'Find-Script',
    'Get-PSRepository', 'Set-PSRepository', 'Register-PSRepository',
    'Start-BitsTransfer', 'Invoke-WinpeDownload', 'Install-WinpeGalleryPackage'
)
$functionTable = @{}
foreach ($function in $moduleFunctions) { $functionTable[$function.Name] = $function }
$readOnlyRoots = @($moduleFunctions | Where-Object { $_.Name -match '^Test-Winpe' -or $_.Name -eq 'Write-WinpeDeviceSummary' })
foreach ($root in $readOnlyRoots) {
    $visited = @{}
    $queue = New-Object System.Collections.Generic.Queue[object]
    $queue.Enqueue($root)
    while ($queue.Count -gt 0) {
        $current = $queue.Dequeue()
        if ($visited.ContainsKey($current.Name)) { continue }
        $visited[$current.Name] = $true
        foreach ($command in $current.Body.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
            $name = $command.GetCommandName()
            if (-not $name) { continue }
            $via = if ($current.Name -ne $root.Name) { " (via $($current.Name))" } else { '' }
            if ($writeCommands -contains $name -or $name -match '^(Repair|Update)-Winpe|^winpe-') {
                $failures.Add("$($root.Name) is not read-only: calls $name$via at line $($command.Extent.StartLineNumber)")
            }
            elseif ($functionTable.ContainsKey($name)) {
                $queue.Enqueue($functionTable[$name])
            }
        }
    }
}
#endregion

#region 5. Read-only run
if ($RunChecks) {
    Write-Host ''
    Write-Host 'Running read-only checks against the local module (no repairs)'
    Invoke-Expression -Command (Get-Content -Raw -Path $modulePath)
    Write-WinpeDeviceSummary
    Write-WinpeSection 'All Test-Winpe* functions'
    # Functions with an -Engine parameter run once per installed engine (Windows PowerShell 5.1
    # and, when installed, PowerShell 7), the way the scripts call them
    $engines = @(Get-WinpePowerShellEngine)
    foreach ($function in $moduleFunctions | Where-Object { $_.Name -match '^Test-Winpe' }) {
        $parameters = @()
        if ($function.Body.ParamBlock) {
            $parameters = @($function.Body.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        }
        if ($parameters -contains 'Engine') { $runs = $engines } else { $runs = @($null) }
        foreach ($engine in $runs) {
            $label = $function.Name
            try {
                if ($engine) {
                    $label = "$($function.Name) -Engine $($engine.Key)"
                    $result = & $function.Name -Engine $engine -Interactive
                }
                else {
                    $result = & $function.Name -Interactive
                }
                $last = @($result)[-1]
                if ($last -isnot [bool]) {
                    $failures.Add("$label -Interactive returned [$($last.GetType().Name)] instead of [bool]")
                }
            }
            catch {
                $failures.Add("$label threw: $($_.Exception.Message)")
            }
        }
    }
    Write-WinpeSummary
    Write-Host 'Failures above are expected on a full Windows machine; they describe this PC, not the code.'
    # Loading either module writes to disk (PowerShellGet creates Documents\WindowsPowerShell\Scripts)
    foreach ($moduleName in 'PowerShellGet', 'PackageManagement') {
        if (Get-Module -Name $moduleName) {
            $failures.Add("Running the Test-Winpe* functions loaded $moduleName; a test run must not change the environment")
        }
    }
}
#endregion

Write-Host ''
if ($failures.Count -eq 0) {
    Write-Host -ForegroundColor Green 'Validation passed'
    exit 0
}
Write-Host -ForegroundColor Red "Validation found $($failures.Count) problem(s):"
$failures | ForEach-Object { Write-Host -ForegroundColor Red "  $_" }
exit 1

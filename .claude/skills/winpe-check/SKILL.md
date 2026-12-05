---
name: winpe-check
description: Add, change or fix a WinPE environment check or repair in modules/winpe.psm1 (Test-Winpe*, Repair-Winpe*, Update-Winpe* functions) and wire it into the test, repair and deploy scripts. Use this whenever the user wants osdcloud.live to test for, detect, repair, install, download or configure something new in WinPE, when a check shows the wrong result or keeps failing after repair, when the console output of a check should change, or when they mention a specific item like curl, NuGet, AzCopy, PSGallery, the time service, the profile or environment variables.
---

# Add or change a WinPE check

Every item that `test.osdcloud.live`, `repair.osdcloud.live` and `deploy.osdcloud.live` report on is a function pair in `modules/winpe.psm1`. One function tests, the other repairs. The pairs are deliberately uniform: the scripts rely on the contract below, the output stays one aligned line per item, and the summary counts results from what these functions record. Read one existing pair before writing (`Test-WinpeFileCurlExe` / `Repair-WinpeFileCurlExe` is a small, typical one), then copy its shape.

## Where things run

- **Environment:** WinPE, as SYSTEM, on `X:`. Windows PowerShell 5.1 is always there and is the default. PowerShell 7 is optional, and the scripts may run in either, so write 5.1 syntax that also works in 7. Don't assume `$env:LOCALAPPDATA` or `$env:APPDATA` exist (WinPE may not set them, which is why the module builds paths from `$env:UserProfile`). Plenty of cmdlets and WMI classes may be missing, so query them inside `try`, or with `-ErrorAction SilentlyContinue`, and return `$false` instead of crashing.
- **How the module loads:** with `Invoke-Expression (Invoke-RestMethod <raw github main URL>)`, not `Import-Module`. Functions land in the caller's scope, and `$script:` variables resolve there too. A new script-wide variable must be initialized at the top of the module, the way `$script:WinpeResults` is.
- **ASCII only:** the module must stay ASCII. For glyphs use `$script:WinpeGlyph`, `$script:WinpeDot` and `$script:WinpeRule`, or build them with `[char]0x....`.

## Checks that differ per PowerShell engine

Windows PowerShell 5.1 and PowerShell 7 keep separate settings, and `test.osdcloud.live` reports each installed engine in its own section ("Windows PowerShell 5.1", then "PowerShell 7.x.x", or a `pwsh.exe not installed (optional)` info line). The per-engine items are the execution policy, the PowerShell folders (`Documents\WindowsPowerShell` or `Documents\PowerShell`, `Program Files\...\Scripts`), and the CurrentUser profile paths. The OSD `profile.ps1` (AllUsersAllHosts) is only required for Windows PowerShell, so it is checked in the 5.1 section only.

- `Get-WinpePowerShellEngine` returns one object per installed engine (`Key`, `Label`, `Name`, `Version`, `Home`, `Path`, `FolderName`, `IsCore`, `IsCurrent`, `Installed`), Windows PowerShell first. `-Current` gives the running engine, and `-IncludeMissing` adds PowerShell 7 with `Installed = $false`.
- A per-engine check takes an untyped `$Engine` parameter, defaults it to `Get-WinpePowerShellEngine -Current`, and passes it on to every Test call in its Repair. The scripts call it inside the `foreach ($engine in @(Get-WinpePowerShellEngine -IncludeMissing))` loop.
- Never judge the other engine by the running session. `Get-ExecutionPolicy`, `$PROFILE` and `$PSHOME` only describe the engine that runs the script. For the other engine, read what it stores, as `Get-WinpeExecutionPolicy` does (registry ShellIds for 5.1, `powershell.config.json` for 7, Group Policy for both). A setting that only exists in a live session can't be repaired for the other engine, so report it as `Warn` (see `Test-WinpePowerShellProfilePaths`).
- Package management (PackageManagement, PowerShellGet, the NuGet provider, nuget.exe and PSGallery) is checked for Windows PowerShell whichever engine runs. Use `Get-WinpeWindowsPowerShellModule -Name` rather than `Get-Module -ListAvailable`, because PowerShell 7 has its own copies in `$PSHOME\Modules`. Use `Get-WinpeWindowsPowerShellPolicy` for an execution policy precondition.
- The summary lists each failure with its section, so the same label in two engine sections stays unambiguous.

## The Test function

```powershell
function Test-WinpeThing {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    #=================================================
    # Test
    $success = <expression that is $true or $false>
    #=================================================
    # Results
    if ($Interactive) {
        if ($success) {
            Write-WinpeResult Pass 'Thing' '<what was found, e.g. version or state>'
        }
        else {
            Write-WinpeResult Fail 'Thing' '<actual> (expected <expected>)' -Hint '<path, missing item, or how to fix>'
        }
    }
    return $success
}
```

- Always return a `[bool]`, interactive or not. Repair functions and the scripts branch on it.
- **Read only.** `test.osdcloud.live` must not change the environment it reports on, so a Test function never writes files, the registry or services, and never loads PowerShellGet or PackageManagement. Loading PowerShellGet creates `Documents\WindowsPowerShell\Scripts`. That made a test run report the User shell folders as missing and then create them a few seconds later. Watch for commands that load a module as a side effect: `Get-PSRepository`, `Get-PackageProvider`, `Find-Module`, and even `Get-Command <command from an unloaded module>`. Read the state from disk instead, as `Test-WinpePSGalleryTrust` (PSRepositories.xml) and `Test-WinpeNuGetPackageProvider` (`Get-WinpeNuGetProviderFile`) do. `Get-Module -ListAvailable`, `Test-Path`, `Get-ItemProperty`, `Get-Service`, `Get-CimInstance` and `Import-Clixml` are fine. The validation script enforces this, including through any helper functions a Test calls.
- With `-Interactive`, write exactly one `Write-WinpeResult` line. Each call is recorded and counted in the summary, so two calls would count the item twice. Put extra lines in `-Hint` (a string array, shown indented under the detail).
- **Choosing the status:**
  - `Pass`: everything is fine.
  - `Fail`: broken, and either repairable or blocking.
  - `Warn`: advisory, and nothing repairs it automatically (the clock-offset check is an example).
  - `Info` and `Repair` are not results.
- **Label:** short, sentence case, at most about 28 characters, because the column is 30 wide. Name the thing, not the verdict, for example `'Time service (w32time)'` or `'nuget.exe'`.
- **Detail:** say what was actually found (a version, a state, a count, a path). This is the main improvement over the old "[✓] X is available" output. On failure, give both what was found and what was expected.
- **Test only:** if the item can't be repaired online (an ADK optional component, network reachability), write a Test function only and say how to fix it in `-Hint`.

## The Repair (or Update) function

Use `Update-` when the repair upgrades a version and `Repair-` for everything else.

```powershell
function Repair-WinpeThing {
    [CmdletBinding()]
    param (
        [System.Management.Automation.SwitchParameter]
        $Interactive
    )
    $results = Test-WinpeThing
    if ($results -eq $true) {
        if ($Interactive) { $null = Test-WinpeThing -Interactive }   # show the pass line
        return
    }
    if ($Interactive) { Write-WinpeResult Repair 'Thing' '<the action, e.g. Downloading from example.com>' }
    try {
        <repair>
    }
    catch {
        Write-WinpeError -Name $MyInvocation.MyCommand.Name -ErrorRecord $_
        throw
    }
    finally {
        <remove temp files, if any>
    }
    if ($Interactive) {
        $results = Test-WinpeThing -Interactive
    }
    else {
        $results = Test-WinpeThing
    }
}
```

- **Same label:** use the same label as the Test, so the repair line and the result line read as a pair.
- **Re-test at the end:** always finish with an interactive re-test. The AzCopy repair used to skip this, and printed no result after repairing.
- **No return value:** the scripts call Repair functions without `$null =`, so anything a repair leaves on the pipeline is printed. Use `$null =` or `| Out-Null` for anything that returns a value.
- **Downloads:** use `Invoke-WinpeDownload` (curl, then BITS, then Invoke-WebRequest). For a PowerShell Gallery module, use `Install-WinpeGalleryPackage -Name -Version`.
- **Writing files:** write the whole file in one encoding, and never append text in a different encoding. Appending UTF-16 to an ANSI or UTF-8 profile.ps1 made the profile check fail after every repair.
- **Rerunnable:** repairs must be safe to run again. deploy runs them all again after repair has already run in the same session.

## Wire it into the scripts

Add the call to the right section of each script. The sections are Requirements, Network, PowerShell environment, Time, Tools and package management, and OSDCloud.

- `scripts/test.ps1`: `$null = Test-WinpeThing -Interactive`
- `scripts/repair.ps1` and `scripts/deploy.ps1`: `Repair-WinpeThing -Interactive`, in the same position in both files. Keep these two blocks identical apart from deploy's early stop when DISM or Storage is missing.

Order matters where one check depends on another. For example, the NuGet provider needs PackageManagement and an execution policy of Bypass, so it comes after both.

## Finish

Run the validate-osdcloud-live skill. Its script confirms that the new function parses, has `-Interactive`, returns a bool, and is defined for every call. Then remind the user that the new function only reaches devices once `modules/winpe.psm1` is merged to `main`, and that it has to be merged together with the scripts that call it.

---
name: validate-osdcloud-live
description: Validate changes to the osdcloud.live PowerShell scripts and modules/winpe.psm1 before they are committed or merged. Parses every file, checks the module is ASCII only, checks that every Winpe command a script calls exists in the module, checks the Test-/Repair- contract, and can run all read-only checks under Windows PowerShell 5.1 and PowerShell 7. Use this whenever you have edited anything in scripts/ or modules/, when the user asks to test, check, lint or verify the scripts, or before committing, opening a PR, or saying a change is done.
---

# Validate osdcloud.live

The scripts cannot be run for real on a developer machine: they only do work in WinPE (`X:` drive, running as SYSTEM), and they load `modules/winpe.psm1` from the `main` branch on GitHub rather than from disk. So validation here means a static pass plus a read-only run of the local module. Be honest about that limit when reporting results: say what was checked and that WinPE itself was not.

## Run it

Run it with `powershell.exe` (Windows PowerShell 5.1) first, then with `pwsh`. Windows PowerShell 5.1 is always in WinPE and is the default. PowerShell 7 is optional, but when it is installed the scripts can run in it, and the module checks both engines from either one. 7.x accepts syntax (`??`, ternaries, `-Parallel`) that breaks in 5.1, so a pass under `pwsh` alone means nothing.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .claude\skills\validate-osdcloud-live\scripts\Invoke-Validation.ps1 -RepoRoot . -RunChecks
pwsh.exe -NoProfile -ExecutionPolicy Bypass -File .claude\skills\validate-osdcloud-live\scripts\Invoke-Validation.ps1 -RepoRoot . -RunChecks
```

- Without `-RunChecks` it is static only and takes a few seconds.
- With `-RunChecks` it loads the local module with `Invoke-Expression` (the same way the scripts do) and runs `Write-WinpeDeviceSummary` and every `Test-Winpe*` function with `-Interactive`. A function with an `-Engine` parameter runs once per installed engine. `-ExecutionPolicy Bypass` on the command line makes the running engine report `Bypass · Process`, which is expected. It never calls `Repair-*`, `Update-*` or `winpe-Install*`. Those change the machine, so don't run them locally unless the user explicitly asks.
- Exit code 0 means every static rule passed. `Fail` lines in the `-RunChecks` output describe this PC (a full Windows install fails most WinPE checks), not the code. What matters there is that nothing threw and every Test returned a `[bool]`.

## What it checks and why

| Check | Why it matters |
|---|---|
| Parser errors | A syntax error in a script served by `irm` fails on every device at once. |
| Module is ASCII only | The module is fetched with `irm` and run with `iex`. Any glyph is built from `[char]0x2713` and similar codes, so encoding can never garble it. |
| Every called `*-Winpe*`/`winpe-*` command exists | The scripts and the module ship separately. A rename in one breaks the other. |
| Test/Repair/Update functions have `-Interactive` | The scripts call them that way, and the output contract depends on it. |
| Test functions and the device summary are read-only (also checked through helpers they call), and running them doesn't load PowerShellGet or PackageManagement (with `-RunChecks`) | `test.osdcloud.live` must report the environment without changing it. Loading PowerShellGet once created the very folder the User shell folders check had just reported missing. |
| Test returns `[bool]` (with `-RunChecks`) | Repair functions and scripts branch on `$true`/`$false`. A Test that returned nothing broke the real-time clock check once already. |

For `scripts/exportoem.ps1`, also run the exportoem skill's dry run (`.claude\skills\exportoem\scripts\Invoke-ExportOemDryRun.ps1`). It runs the driver export and both reports without admin rights, telemetry or Explorer.

## Extra things to look at by hand

The script can't judge these, so read the diff for them:

- **PowerShell 5.1 compatibility.** The scripts must work in both engines, and 5.1 is the stricter one. No `??`, `?:`, `&&`/`||` pipeline chains, `ForEach-Object -Parallel`, or `-AsHashtable`.
- **Pipeline leaks.** A stray value inside a `Repair-*` function ends up in the console, because the scripts call Repair functions without `$null =`. Use `$null =` or `| Out-Null` for anything that returns a value.
- **Files written in one encoding.** Never `Add-Content -Encoding Unicode` onto a file that may be ANSI or UTF-8. Read it, change it, and write the whole file back (this is the profile.ps1 bug that was fixed).
- **CRLF line endings** in `scripts/*.ps1`, matching the existing files.

## Report

Tell the user:
- the result of the static checks
- the result of the read-only run (what threw, if anything)
- anything you found by hand
- that WinPE behaviour still needs a real boot to confirm. Changes go live only after the module and the scripts are merged to `main`.

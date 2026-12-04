---
name: osdcloud-live-script
description: Create a new osdcloud.live entry script (the scripts users run with iex (irm <name>.osdcloud.live)), or change the shared structure of the existing ones (test, repair, deploy, exportoem), such as the consent banner, transcript, deployment phase detection, diagnostic telemetry, module loading, section layout or final summary. Use this whenever the user wants a new osdcloud.live command or URL, wants all the scripts to behave or look a certain way, changes the privacy or telemetry text, or edits a block that appears in more than one script.
---

# osdcloud.live entry scripts

Each file in `scripts/` is served at `<name>.osdcloud.live` and run on a device with:

```
powershell iex (irm <name>.osdcloud.live)
```

So each script must be **one self-contained file**. Nothing is dot-sourced from disk, and the only shared code is `modules/winpe.psm1`, which the script downloads from `main` at runtime. That is why the banner, the initialization and the analytics block are copied into every script. When you change one of those blocks, change every copy (`test.ps1`, `repair.ps1`, `deploy.ps1`, `exportoem.ps1`) in the same way. Diff the files afterwards to confirm the copies still match.

## Structure of a script, in order

1. **PSScriptInfo header**
   - `.VERSION` and `.NOTES Version` use the `yy.MM.dd` format. Set both to today's date.
   - `.GUID` must be unique to the script. Generate a new one with `[guid]::NewGuid()` for a new script, and never copy one: `test.ps1` and `exportoem.ps1` currently share a GUID by mistake.
   - Keep the RELEASENOTES/EXAMPLE lines pointing at the script's own `irm` URL.
2. **`[CmdletBinding()] param()`**, then `$startTime`, `$scriptName = '<name>.osdcloud.live'` and `$eventName = 'osdcloud_live_<name>'`.
3. **Banner.** It shows the title, the consent text and the privacy policy URL (`https://github.com/RecastSoftware/RecastOSDCloud/blob/main/PRIVACY.md`), followed by a 5-second Ctrl+C countdown. Nothing may be collected or sent before this banner has been shown and the countdown has finished. That is the consent model, so keep the order.
4. **Initialize**
   - Start the transcript at `$transcriptPath` under `$env:SystemRoot\Temp`.
   - Detect the phase as WinPE (`X:` system drive), OOBE, Specialize, AuditMode or Windows.
   - Turn on TLS 1.2.
   - Print one context line with the phase, user and log path.
5. **Analytics.** Use the `Send-OSDCloudLiveEvent` PostHog block as it is. It has a 2-second timeout and swallows errors, so it must never stop the script.
   - The device ID is a SHA-256 hash of the UUID.
   - Don't add personal data to `$eventProperties`: no serial number, user name, IP address or computer name. The device summary shows those on screen only, and that is fine.
   - If a change needs a new property, tell the user, because the privacy policy may need updating too.
6. **Phase work.** For WinPE scripts:

```powershell
#region WinPE
if ($deploymentPhase -eq 'WinPE') {
    Invoke-Expression -Command (Invoke-RestMethod -Uri 'https://raw.githubusercontent.com/OSDeploy/osdcloud.live/main/modules/winpe.psm1')
    Write-WinpeDeviceSummary
    Write-WinpeSection 'Requirements'
    $Dism = Test-WinpePowerShellModuleDism -Interactive
    $Storage = Test-WinpePowerShellModuleStorage -Interactive
    # ... further sections: Network, PowerShell environment, Time, Tools and package management, OSDCloud
    Write-WinpeSummary -StartTime $startTime -LogPath $transcriptPath -NextStep '<command to run if anything failed>'
    $null = Stop-Transcript -ErrorAction Ignore
}
else {
    Write-Host ''
    Write-Host -ForegroundColor Yellow "  $scriptName runs in WinPE. There is nothing to do in the $deploymentPhase phase."
    Write-Host ''
    $null = Stop-Transcript -ErrorAction Ignore
}
#endregion
```

- **Every path ends the transcript:** every path out of the script must call `Stop-Transcript`, including early exits.
- **Early stops at top level:** a stop at the script's top level uses `Break`, as deploy does when DISM or Storage is missing. That ends the iex'd script without closing the user's console, which `exit` would do.
- **Summary before handoff:** print the summary before handing over to a long-running command such as `Deploy-OSDCloud`, so the results are still on screen above its output.
- **Scripts for full Windows:** scripts that run in full Windows (like exportoem) don't load the module. They print their own output, in the same style: indented two spaces, with the `[char]` glyphs.
- **exportoem:** for its driver export, classification, staging and HTML/CSV reports, use the exportoem skill.

## Console style

- Every line is indented two spaces.
- Glyphs and rules come from `[char]` codes (`0x2500` for the rule, `0x00B7` for the middle dot), so the files are safe in any encoding.
- Colors:
  - Cyan for titles and commands
  - Green for a pass, Red for a failure, Yellow for a warning
  - Gray for normal text, DarkGray for secondary detail
- Inside WinPE, use the module helpers (`Write-WinpeSection`, `Write-WinpeResult`, `Write-WinpeInfo`, `Write-WinpeSummary`) rather than raw `Write-Host`, so the results are counted in the summary.

## Other places to update

- `README.md`, if the script is user-facing.
- The `*.osdcloud.live` hostname has to be pointed at the raw file outside this repo. Tell the user, because you can't do it from here.

Then run the validate-osdcloud-live skill.

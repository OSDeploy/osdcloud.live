---
name: exportoem
description: Change, fix or test scripts/exportoem.ps1, the exportoem.osdcloud.live script that exports a device's OEM drivers with pnputil into Windows (modeldrivers) and WinPE (winpedrivers) folders and writes drivers.html and drivers.csv reports. Use this whenever the user mentions exportoem, exporting or collecting drivers from a device, driver packs, which drivers get exported, software versus hardware drivers, WinPE driver classes, driver sizes or versions, the OSDCloud USB destination, or the driver report, even if they don't name the script.
---

# exportoem.osdcloud.live

`scripts/exportoem.ps1` runs in full Windows with admin rights. It exports the OEM drivers of the device's real hardware so they can be reused by OSDCloud. It doesn't load `modules/winpe.psm1`. Its console helpers (`Write-ExportSection`, `Write-ExportInfo`, `Write-ExportDriverLine`) live inside the script and follow the same style. The banner, initialization and telemetry blocks are shared with the other scripts, so the osdcloud-live-script skill applies to those.

## How an export works

1. **Device and destination.** The device folder is `<manufacturer>_<modelId>_<model>_<build.UBR>`. The destination is the first volume labelled `OSDCloud` that has an `OSDCloud` folder and more than 10 GB free. Otherwise it is `%TEMP%\ExportOEM`. The collections are `modeldrivers-<arch>` (Windows) and `winpedrivers-<arch>` (WinPE).
2. **Enumerate.** Parse `pnputil /enum-devices /connected` and keep devices whose `DriverName` is an `oem*.inf`. Driver version, date, provider, signer and hardware ID come from `Win32_PnPSignedDriver`, matched first by instance ID and then by INF name. Use WMI rather than more pnputil text, because WMI property names don't change with the display language.
3. **Classify each driver as hardware or software.** Only hardware is exported. A driver is software when:
   - its class is in `$SoftwareClasses` (SoftwareComponent, SoftwareDevice, AudioProcessingObject);
   - its instance ID starts with `SWD\` or `ROOT\`, meaning software created the device rather than a hardware bus finding it; or
   - it is HIDClass and the staged package contains no `.sys` file. Such a package only renames a collection that Windows' built-in HID driver already runs, like Logitech Download Assistant.

   **Don't make "no `.sys`" a general rule.** Real hardware ships INF-only packages too: Intel chipset devices (PCIe root complex, SMBus, SPI), HD Audio for display, and monitors. Adding or changing a rule is a product decision, so check it against a real device list (see Testing) and tell the user exactly which drivers move.
4. **Stage, then copy.** Each hardware driver is exported once, with `pnputil /export-driver`, into an empty `%TEMP%\ExportOEM-staging-<PID>\<inf>` folder and measured there. It is then copied to the Windows collection, and also to the WinPE collection when its class is in `$ExportClass`. Staging keeps sizes correct when destinations already hold files and two devices share a folder. Check `$LASTEXITCODE` after every pnputil call and surface failures; never ignore them.
5. **Replace the previous export.** Before exporting, the script deletes this device and build's own two folders, so files from earlier runs can't mix in. Any change that touches deletion must stay limited to those two folders. Point it out to the user, because it can remove files they added by hand to a USB drive.
6. **Reports.** `Write-ExportReport` writes into each collection folder:
   - `drivers.html`: a self-contained page (inline CSS and JS, no CDN, because it is often opened offline from a USB drive) with device facts, totals and a searchable, filterable, sortable table. Software drivers that weren't exported appear with their reason. It follows the light/dark system theme. HTML-encode every value with `[System.Net.WebUtility]::HtmlEncode`, because device names and IDs contain `&`, `<` and `#`.
   - `drivers.csv`: the same rows plus signer, instance ID and export folder.
   - `pnputil.txt`: the raw device inventory.

   The WinPE folder's report holds only the exported WinPE drivers, with no filter buttons. A new column goes in `New-ExportReportRow` and then in both the HTML table header and the rows.

## Console output

The output starts with the Device and Destination sections. Drivers are then grouped by class: the header shows the class, the count and a green `WinPE` tag when the class is also exported for WinPE, and each driver line shows the manufacturer, name, `oemNN.inf`, version and size. Software drivers follow as a gray list, each with its reason. The summary gives counts, sizes, paths, the report files and the log.

Keep lines compact. The manufacturer and display name have the repeated vendor text removed ("Intel Intel(R) Wi-Fi" becomes "Intel", then "Wi-Fi 6E AX211 160MHz"). Glyphs come from `[char]` codes.

## Testing

Real runs need elevation and write gigabytes. Use the bundled dry run instead. It replaces only `pnputil /export-driver`, copying each package from the Windows driver store, so classification, sizes, `.sys` detection and both reports are real:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .claude\skills\exportoem\scripts\Invoke-ExportOemDryRun.ps1 -ScriptPath scripts\exportoem.ps1 -KeepOutput
```

Run it with `pwsh` as well. Users run exportoem from PowerShell 7 too, while WinPE scripts only ever run on 5.1.

To check the HTML report visually, screenshot it with headless Edge, then view the PNG:

```powershell
& "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe" --headless=new --disable-gpu --hide-scrollbars --window-size=1400,1500 --user-data-dir="$env:TEMP\edge-shot" --screenshot="$env:TEMP\drivers.png" "file:///<path to drivers.html>"
```

Then run the validate-osdcloud-live skill, and delete the dry-run output once you're done with it.

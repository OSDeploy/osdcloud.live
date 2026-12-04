# osdcloud.live

Documentation on how to use this repository is posted at:

<https://www.osdcloud.com/osdcloud-live/about>

## Privacy

osdcloud.live Privacy Policy is shared with OSDCloud. Please review the Privacy statement at:

<https://github.com/RecastSoftware/RecastOSDCloud/blob/main/PRIVACY.md>

## Overview

This repository contains the working files that support the osdcloud.live experience. It is currently focused on validating installation flows, device preparation, and OOBE/WinPE automation before promoting them to production use.

## Exporting OEM drivers

[`scripts/exportoem.ps1`](scripts/exportoem.ps1) exports installed device drivers from the current Windows installation for reuse in OSDCloud. Run it from an elevated PowerShell session:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Invoke-Expression (Invoke-RestMethod -Uri 'https://exportoem.osdcloud.live')"
```

The script enumerates connected devices with `pnputil.exe` and exports their installed OEM drivers with `pnputil.exe /export-driver`. Only drivers for physical hardware are exported. A driver is treated as software, and is listed but not exported, when:

- its device class is SoftwareComponent, SoftwareDevice or AudioProcessingObject;
- its device was created by software rather than found on a hardware bus (instance ID starts with `SWD\` or `ROOT\`), such as virtual controllers, network printers and vendor services; or
- it is a HIDClass package with no driver binary, which only renames a device that the in-box Windows HID driver already runs (for example Logitech Download Assistant).

Each run replaces the previous export for the same device and Windows build, so the folders contain only the current drivers. It creates separate Windows and WinPE driver collections, organized by device class, manufacturer, and device description. WinPE exports are limited to driver classes selected for WinPE; the Windows collection includes the enumerated OEM drivers. Each collection also includes:

- `drivers.html`: a report to open in any browser, with no internet connection needed. It shows the device, BIOS and Windows build, totals, and one row per driver: class, manufacturer, device and hardware ID, driver version and date, INF name, provider, exported size, whether it is in the WinPE collection, and export status. Software drivers that were not exported are listed with the reason. The table can be searched, filtered and sorted.
- `drivers.csv`: the same rows plus the signer, hardware ID, device instance ID and export folder of each driver, for spreadsheets or scripts.
- `pnputil.txt`: the raw `pnputil.exe` device inventory.

The WinPE collection's reports list only the drivers exported for WinPE.

### Export destination

The script uses the first volume it finds that meets all of these conditions:

- Its volume label is `OSDCloud`.
- It contains an `OSDCloud` directory at its root.
- It has **more than 10 GB** of free space.

On a qualifying USB volume, Windows drivers are exported to `<drive>:\OSDCloud\modeldrivers-<arch>\<manufacturer>_<modelId>_<model>_<build>`. WinPE drivers are exported to `<drive>:\OSDCloud\winpedrivers-<arch>\<manufacturer>_<modelId>_<model>_<build>`. The architecture segments are `amd64` or `arm64`.

If no USB volume qualifies, the existing `%TEMP%` destinations are used:

```text
%TEMP%\ExportOEM\
├── modeldrivers-<arch>\<manufacturer>_<modelId>_<model>_<build>\
└── winpedrivers-<arch>\<manufacturer>_<modelId>_<model>_<build>\
```

The Temp fallback uses `amd64` or `arm64` for both collections. The device folder suffix includes the Windows build number and update revision, such as `26100.9168`. For example, Windows drivers are exported to `%TEMP%\ExportOEM\modeldrivers-amd64\Contoso_X1_Model_One_26100.9168`; WinPE drivers use the parallel `winpedrivers-amd64` path. Each device folder contains class and manufacturer subfolders with the exported driver packages.

The script requires administrator privileges, displays a diagnostic-data consent notice, and writes a transcript under `%SystemRoot%\Temp`. Review the [OSDCloud privacy policy](https://github.com/RecastSoftware/RecastOSDCloud/blob/main/PRIVACY.md) before running it.

## What to expect during testing

- Frequent changes while workflows and scripts stabilize
- Limited documentation depth; some modules may be undocumented or in flux
- Potential breaking changes without migration guidance until the test phase completes

## Contributing and feedback

- File issues with clear repro steps and logs where possible.
- When proposing changes, include updates to documentation alongside code updates.
- Expect iteration while we collect feedback and harden the flows.

---
name: release-osdcloud-live
description: Prepare osdcloud.live changes for release by bumping script versions, checking the release order and committing or opening the pull request. Use this whenever the user asks to bump versions, release, publish, ship, commit or open a PR for changes to scripts/ or modules/winpe.psm1, or asks when their changes will be live for test.osdcloud.live, repair.osdcloud.live or deploy.osdcloud.live.
---

# Release osdcloud.live changes

Nothing in this repo is built or deployed. Whatever is on `main` is live on every device that runs `iex (irm <name>.osdcloud.live)`, and the scripts download `modules/winpe.psm1` from `main` every time they run. Merging to `main` is the release, so these steps protect the devices in the field.

## 1. Version bump

For each script that changed, set both version fields to today's date in `yy.MM.dd` format (for example 2026-12-04 becomes `26.12.04`):

- `.VERSION` in the `<#PSScriptInfo` block
- `Version` under `.NOTES`

The two must match. Don't bump scripts that didn't change. The module has no version field, so its history is the git log.

## 2. Ship the module and the scripts together

Scripts call functions in the module. If a script is merged without the module function it calls, or the reverse, devices fail with "term is not recognized".

- Put the module change and the script changes that depend on it in the same commit or PR.
- raw.githubusercontent.com caches files for about 5 minutes, so right after a merge a device can briefly get the new script with the old module. When a change adds a new module function that the scripts call, mention this window to the user. Merging when nobody is imaging avoids it.
- When renaming or removing a module function, keep the old name working (for example as a thin wrapper) until no script on `main` calls it.

## 3. Validate

Run the validate-osdcloud-live skill and include its result in the PR description.

## 4. Commit or PR

Only when the user asks. If the current branch is `main`, create a branch first.

The PR description should say:
- What changed for someone running the script: a new check, changed output, or a fix.
- Whether any data collected by telemetry changed (`$eventProperties`). If it did, the privacy policy may need an update.
- That WinPE testing was or wasn't done. Static validation doesn't replace booting a WinPE image. Suggest testing by temporarily pointing the module URL at the branch (`.../osdcloud.live/<branch>/modules/winpe.psm1`) and reverting that before the merge.

Don't edit anything under `.github/` or the privacy text without saying so in the PR description.

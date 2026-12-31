# Ninja Capture Tool

Capture Warframe CDN responses for OpenWF. Can be used to make **Update Patches** or capture **Stripped Assets**.

## Requirements

- Windows 10 (64-bit) or newer
- Python 3.14 (not required for release executable)

May not work on other operating systems through Wine.

```text
py -3.14 -m pip install -r requirements.txt
py -3.14 ninja_capture_tool.py
```

Building a release additionally requires PyInstaller.

## Usage

```text
NinjaCaptureTool.exe [options]
```

Local Capture is the default and captures `Launcher.exe` and `Warframe.x64.exe`. Captures are saved under `output/`. Press `Ctrl+R` to start a new capture session.

Don't use Process Monitor while using Local Capture, to prevent crashing. If Local Capture cannot be used or noticeably reduces network bandwidth on your system, use `-m system-proxy` instead.

Persistent settings are stored in `config.json`; command-line options override them for the current run.

For an **Update Patch**, start from the original, unupdated Steam manifest base for that content update and make sure to download files for all languages & DirectX versions by changing the launcher settings and letting it finish downloading. Consider keeping a separate untouched copy of the Steam base so it can be reused for later Update Patches without downloading the full base again. If needed, a Steam base can be checked first with [Ninja Patch Tool's `verify_base`](https://github.com/DarkLotus8000/Ninja-Patch-Tool#verify-a-base) command. Capturing **Stripped Assets** does not require an original Steam base, but some assets such as ability videos should be captured from a fresh Warframe installation where those assets have not already been cached by the game, as viewing them again may not trigger another network request.

## Options

- `-m, --capture-mode {local,system-proxy}` - Capture mode
- `-p, --process EXE` - Executable to capture in Local Capture; use once per process
- `-s, --stop-on-exit` - Stop after all selected Local Capture processes remain closed for the configured delay
- `-S, --no-stop-on-exit` - Disable automatic stopping when selected processes exit
- `-w, --stop-on-exit-delay SECONDS` - Automatic stop delay, from 1 to 3600 seconds
- `-P, --port PORT` - Local proxy port for System Proxy mode
- `-o, --output DIRECTORY` - Exact capture output directory for this run
- `-V, --version-session-name` - Name automatic session directories after the current Warframe version from the official PC patch notes
- `-d, --debug [global]` - Enable debug logging; `global` logs all connections in Local Capture
- `-D, --no-debug` - Disable debug logging
- `-i, --live-check-interval SECONDS` - Seconds between live Warframe/Steam checks
- `-u, --upstream-proxy PROXY` - System Proxy upstream: `auto`, `direct`, `host:port`, or `http(s)://[user:pass@]host:port`
- `-r, --remove-elevation-task` - Remove Ninja Capture Tool's elevation task and exit; use by itself
- `-C, --remove-https-certificate` - Remove Ninja Capture Tool's HTTPS certificate and related files and exit; use by itself
- `-a, --auto-update` - Force an automatic update check/install for this run
- `-n, --no-auto-update` - Disable automatic updating for this run
- `-U, --check-update` - Check GitHub Releases for a newer version without installing it
- `-v, --version` - Show the Ninja Capture Tool version
- `-h, --help` - Show the help message

## Update patch completion

Capture normally and automatically complete missing assets after the selected processes exit (automatic stopping is enabled with --steam-base in Local Capture; press Ctrl+C to finish manually):

```bat
NinjaCaptureTool.exe --steam-base "D:\Warframe\Base" --process Launcher.exe --stop-on-exit
```

Use a separate untouched Steam base, not the installation being updated by the launcher.

## Launcherless update patches and repair

Create a patch without launching Warframe or modifying its original Steam base:

```bat
NinjaCaptureTool.exe --launcherless --steam-base "D:\Warframe\Base" --output "D:\Patches\Hotfix"
```

Complete an existing captured patch:

```bat
NinjaCaptureTool.exe --repair "D:\Patches\Hotfix" --steam-base "D:\Warframe\Base"
```

Launcherless is experimental. It uses the current target index, H.Cache, B.Cache and Packages.bin, compares individual cache objects against the original base, and downloads only missing/changed objects (plus required metadata and FontCache coverage). It does not run the launcher or download entire Cache.Windows archives. The Steam base and previous patches are read-only. A nonzero exit means the patch is incomplete.

- `-L, --launcherless` - Create a new update patch without the launcher
- `-R, --repair PATCH` - Complete an existing capture in place
- `-b, --steam-base DIRECTORY` - Original Steam base or Cache.Windows; enables automatic patch completion
- `-e, --reuse-patch DIRECTORY` - Reuse integrity-verified exact CDN objects from an older patch
- `-j, --workers N` - Worker limit (1–1024; all logical CPU cores by default); aliases: `--download-workers`, `--download-threads`
- `-q, --only-stripped` - Export changed/new stripped assets into a separate new output directory
- `-Q, --no-stripped` - Exclude stripped assets from completion (does not delete already-captured files)
- `-o, --output DIRECTORY` - New launcherless/stripped output; defaults to a timestamped directory under output/
- `-t, --type-cache DIRECTORY` / `-T, --no-type-cache` - Override or disable the default TypeCache/ directory
- `-I, --index FILE` - Supply the current target index.txt if automatic retrieval fails
- `-M, --manifest-type HEX` - Specify the target H/B.Cache type if automatic detection fails
- `-F, --base-fingerprint SHA256` - Require a matching original base H.TOC fingerprint
- `-O, --serial-oodle` - Serialize Oodle decompression if concurrent decoding causes issues
- `-l, --openwf-log FILE` - Use current-session OpenWF missing-object requests as fallback evidence

Completion options also apply after normal capture when --steam-base is provided. --index and --manifest-type are launcherless only. The cache and download engine is based on [Warframe Patch Repair](https://github.com/DarkLotus8000/Warframe-Patch-Repair). TypeCache is enabled by default beside the tool.

## Build a release

Set `VERSION` in `common.py`, then run:

```bat
py -3.14 -m pip install pyinstaller
py -3.14 build_release.py
```

Add `-e` / `--extract` to also extract the completed release ZIP beside the archive while still producing the normal ZIP and SHA-256 checksum:

```bat
py -3.14 build_release.py -e
```

Upload both generated files to the matching GitHub Release (`vVERSION`):

```text
NinjaCaptureTool-vVERSION-Windows-x64.zip
NinjaCaptureTool-vVERSION-Windows-x64.zip.sha256
```

The updater requires both release assets.

# DiskSweep

A safe, transparent Windows disk cleaner with a built-in dry-run mode and a hardcoded safety guard that refuses to touch core OS files.

![Python](https://img.shields.io/badge/python-3.8+-blue.svg)
![Platform](https://img.shields.io/badge/platform-Windows-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

---

## What it does

- **Cache & junk tab** — ticks-and-clean for `%TEMP%`, Windows Update cache, Prefetch, browser caches (Chrome / Edge / Firefox), Recycle Bin, Delivery Optimization, and more. Shows current size next to each.
- **Where's my space? tab** — scans the drive, ranks the biggest folders by size. Double-click to drill in.
- **Dry-run mode (default ON)** — runs a full simulation and shows exactly what would be deleted, with sizes and reasons, before you commit.
- **Safety guard** — hardcoded blocklist refuses to delete anything under `C:\Windows`, `C:\Program Files`, `C:\ProgramData`, boot/recovery folders, or system files like `pagefile.sys`. Symlinks and junctions are never followed.

## Screenshots

*(Add screenshots here after first run. Suggested: cache tab, dry-run preview dialog, scan tab.)*

## Requirements

- Windows 10 or 11
- Python 3.8+ (tkinter ships with it)
- Optional: PyInstaller, if you want to build a `.exe`

No third-party Python packages required for running the script. The whole tool is stdlib.

## Quick start

```cmd
git clone https://github.com/YOUR_USERNAME/disksweep.git
cd disksweep
python disk_cleaner.py
```

## Build a standalone .exe

```cmd
pip install pyinstaller
pyinstaller --onefile --noconsole --name DiskSweep disk_cleaner.py
```

Find your `.exe` in `dist\DiskSweep.exe`. Right-click → **Run as administrator** to clean system temp folders.

## Safety guard — what's protected

Nothing under these roots is ever deleted:

| Protected root | What it contains |
|---|---|
| `C:\Windows` | The OS itself |
| `C:\Program Files` / `C:\Program Files (x86)` | Installed applications |
| `C:\ProgramData` | Shared application data |
| `C:\Boot`, `C:\Recovery`, `C:\$WinREAgent`, `C:\EFI` | Boot & recovery |
| `C:\System Volume Information` | Restore points, shadow copies |
| `C:\PerfLogs` | Performance logs |

Plus exact-match protection on system files like `hiberfil.sys`, `pagefile.sys`, `swapfile.sys`, `bootmgr`, `BOOTNXT`.

The only carve-outs under `C:\Windows` that *are* allowed (Microsoft-documented safe-to-clear):

- `C:\Windows\Temp`
- `C:\Windows\Prefetch`
- `C:\Windows\SoftwareDistribution\Download`
- `C:\Windows\SoftwareDistribution\DeliveryOptimization`

**Three layers of defense** run on every cleanup:

1. The parent cache folder itself is validated before iteration.
2. Each entry inside is validated individually.
3. Symlinks and junctions are unlinked (never followed), and their resolved targets are also checked — so a link inside `%TEMP%` pointing to `System32` is rejected.

Anything the guard blocks is shown in the final summary so you always know what happened.

## Dry-run mode

On by default. When enabled:

- The action button reads "Preview (dry run)".
- Clicking it walks every selected cache folder without deleting anything.
- A preview dialog shows total bytes that would be freed, plus a per-item tree with color-coded actions (`DELETE` / `BLOCKED` / `REMOVE LINK` / `ERROR`) and reasons.
- A **"Delete for real now"** button lets you commit if you're satisfied. One more confirmation, then it executes.

Uncheck the box and the button switches to "Clean selected" for direct deletion (still with a confirmation dialog).

## Cache locations covered

- User `%TEMP%`
- `C:\Windows\Temp`
- Windows Update cache
- Prefetch
- Thumbnail cache
- Chrome cache
- Edge cache
- Firefox cache (across all profiles)
- Recycle Bin (per-drive)
- Delivery Optimization files

## Roadmap

- [ ] More cache locations: Spotify, Discord, Teams, Steam shader cache, npm/pip caches
- [ ] CLI flag for headless / scheduled runs
- [ ] Duplicate file finder
- [ ] Export scan results to CSV

## License

MIT — see [LICENSE](LICENSE).

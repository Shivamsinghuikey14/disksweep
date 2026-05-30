"""
DiskSweep — A simple Windows disk cleaner.

Scans your C: drive (or any drive), shows where the space is going,
finds common cache/junk locations, and lets you delete them with confirmation.

Run:  python disk_cleaner.py
Build to .exe:  pyinstaller --onefile --noconsole disk_cleaner.py
"""

import os
import sys
import shutil
import threading
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from pathlib import Path, PureWindowsPath
from concurrent.futures import ThreadPoolExecutor

# ----------------------------------------------------------------------
# Cache / junk locations on Windows.
# Each entry: (label, path-resolver-function, description)
# Path resolver returns a Path or None if not applicable.
# ----------------------------------------------------------------------

def _env(var):
    v = os.environ.get(var)
    return Path(v) if v else None

CACHE_LOCATIONS = [
    ("User Temp",
     lambda: _env("TEMP"),
     "Files in your user temp folder. Safe to clear."),

    ("Windows Temp",
     lambda: Path(r"C:\Windows\Temp"),
     "System-wide temp folder. Safe to clear (in-use files will be skipped)."),

    ("Windows Update cache",
     lambda: Path(r"C:\Windows\SoftwareDistribution\Download"),
     "Downloaded Windows Update files. Safe to clear; Windows will re-download if needed."),

    ("Prefetch",
     lambda: Path(r"C:\Windows\Prefetch"),
     "Windows pre-loads program data here. Will be rebuilt automatically."),

    ("Thumbnail cache",
     lambda: _env("LOCALAPPDATA") / "Microsoft" / "Windows" / "Explorer" if _env("LOCALAPPDATA") else None,
     "Cached thumbnails for Explorer. Will be rebuilt as you browse."),

    ("Chrome cache",
     lambda: _env("LOCALAPPDATA") / "Google" / "Chrome" / "User Data" / "Default" / "Cache" if _env("LOCALAPPDATA") else None,
     "Chrome browser cache. Safe to clear (you'll stay logged in)."),

    ("Edge cache",
     lambda: _env("LOCALAPPDATA") / "Microsoft" / "Edge" / "User Data" / "Default" / "Cache" if _env("LOCALAPPDATA") else None,
     "Edge browser cache. Safe to clear."),

    ("Firefox cache",
     lambda: _env("LOCALAPPDATA") / "Mozilla" / "Firefox" / "Profiles" if _env("LOCALAPPDATA") else None,
     "Firefox browser cache (across all profiles). Safe to clear."),

    ("Recycle Bin",
     lambda: Path(r"C:\$Recycle.Bin"),
     "Permanently delete everything in the Recycle Bin."),

    ("Delivery Optimization files",
     lambda: Path(r"C:\Windows\SoftwareDistribution\DeliveryOptimization"),
     "Cached files Windows uses to share updates peer-to-peer."),
]


# ----------------------------------------------------------------------
# SAFETY GUARD — protected paths.
# Nothing under PROTECTED_ROOTS or matching PROTECTED_FILES is ever deleted,
# UNLESS the path is also under an entry in PROTECTED_EXCEPTIONS (these are
# Microsoft-documented "safe to clear" folders inside C:\Windows).
# ----------------------------------------------------------------------

PROTECTED_ROOTS = [
    r"C:\Windows",                       # core OS
    r"C:\Program Files",                 # installed 64-bit apps
    r"C:\Program Files (x86)",           # installed 32-bit apps
    r"C:\ProgramData",                   # app data shared across users
    r"C:\Boot",                          # bootloader
    r"C:\Recovery",                      # recovery image
    r"C:\System Volume Information",     # restore points, shadow copies
    r"C:\$WinREAgent",                   # Windows Recovery Environment
    r"C:\PerfLogs",                      # performance logs (system-managed)
    r"C:\EFI",                           # EFI system partition (if mounted)
]

PROTECTED_EXCEPTIONS = [
    # The ONLY folders under a protected root that we allow to be cleared.
    # These are explicitly safe per Microsoft's own cleanup guidance.
    r"C:\Windows\Temp",
    r"C:\Windows\Prefetch",
    r"C:\Windows\SoftwareDistribution\Download",
    r"C:\Windows\SoftwareDistribution\DeliveryOptimization",
]

PROTECTED_FILES = [
    r"C:\hiberfil.sys",
    r"C:\pagefile.sys",
    r"C:\swapfile.sys",
    r"C:\bootmgr",
    r"C:\BOOTNXT",
    r"C:\BOOTSECT.BAK",
]


def _norm(p) -> str:
    """
    Lowercased absolute Windows-style path string. Pure-string operation —
    works correctly on any host OS, which keeps the guard testable.
    """
    s = str(p).strip()
    pwp = PureWindowsPath(s)
    if pwp.drive:
        return str(pwp).lower()
    # Not an absolute Windows path — fall back to host OS resolution.
    return os.path.normcase(os.path.abspath(s)).lower()


def _is_under(path, root) -> bool:
    """True if `path` == `root` or sits inside `root`. Handles both separators."""
    p = _norm(path)
    r = _norm(root)
    if p == r:
        return True
    return p.startswith(r + "\\") or p.startswith(r + "/")


def is_safe_to_delete(path) -> tuple:
    """
    Gatekeeper for every delete operation.
    Returns (safe: bool, reason: str).

    Checks BOTH the literal path AND (if the path exists) its resolved target.
    A symlink inside %TEMP% pointing to C:\\Windows\\System32 must fail this
    check, which is why we resolve before comparing.
    """
    p = Path(path)

    # Build the list of paths to validate. If the path is a real symlink or
    # junction, we also validate its resolved target so a malicious link
    # can't escape its containing folder.
    candidates = [str(path)]
    try:
        if p.exists() or p.is_symlink():
            candidates.append(str(p.resolve(strict=False)))
    except (OSError, RuntimeError):
        pass

    for candidate in candidates:
        cstr = _norm(candidate)
        stripped = cstr.rstrip("\\/").strip()

        # Drive root or too-short path
        if len(stripped) <= 3 or stripped.endswith(":"):
            return False, "drive root — refusing to delete"

        # Protected files (exact match)
        for pf in PROTECTED_FILES:
            if _norm(pf) == cstr:
                return False, f"protected system file ({pf})"

        # Protected roots, with the carve-out exception list
        in_protected = None
        for root in PROTECTED_ROOTS:
            if _is_under(cstr, root):
                in_protected = root
                break

        if in_protected:
            whitelisted = any(_is_under(cstr, exc) for exc in PROTECTED_EXCEPTIONS)
            if not whitelisted:
                return False, f"protected system path (under {in_protected})"

    return True, ""


def _is_junction(path: Path) -> bool:
    """Detect Windows directory junctions (NTFS reparse points)."""
    try:
        return path.is_dir() and bool(os.readlink(str(path)))
    except (OSError, ValueError):
        return False


# ----------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------

def format_size(num_bytes):
    if num_bytes is None:
        return "—"
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if num_bytes < 1024:
            return f"{num_bytes:,.1f} {unit}"
        num_bytes /= 1024
    return f"{num_bytes:,.1f} PB"


def folder_size(path: Path) -> int:
    """Total size of all files under `path`. Skips files we can't access."""
    total = 0
    if not path or not path.exists():
        return 0
    try:
        for root, dirs, files in os.walk(path, onerror=lambda e: None):
            for f in files:
                try:
                    total += os.path.getsize(os.path.join(root, f))
                except (OSError, PermissionError):
                    pass
    except (OSError, PermissionError):
        pass
    return total


def safe_delete_contents(path: Path):
    """
    Delete everything inside `path` but keep the folder itself.
    Returns (bytes_freed, errors_count, blocked_list).

    Every entry is run through is_safe_to_delete() first. Symlinks/junctions
    are unlinked (never followed) so they can't be used to redirect deletion
    into System32 or similar.
    """
    bytes_freed = 0
    errors = 0
    blocked = []

    if not path or not path.exists():
        return 0, 0, blocked

    # FIRST GUARD: never operate on the parent folder itself if it's protected.
    safe, reason = is_safe_to_delete(path)
    if not safe:
        blocked.append(f"{path} — {reason}")
        return 0, 0, blocked

    parent_resolved = path.resolve()

    for entry in path.iterdir():
        try:
            # Symlinks and junctions: unlink the link itself only, NEVER recurse
            # into the target. This is the key defense against a link inside
            # %TEMP% that points to C:\Windows\System32.
            if entry.is_symlink() or _is_junction(entry):
                try:
                    if entry.is_dir():
                        os.rmdir(entry)  # removes the link, not the target
                    else:
                        entry.unlink(missing_ok=True)
                except OSError:
                    errors += 1
                continue

            # SECOND GUARD: confirm this real entry is safe to delete.
            safe, reason = is_safe_to_delete(entry)
            if not safe:
                blocked.append(f"{entry} — {reason}")
                continue

            # THIRD GUARD: ensure the resolved entry stays under the parent.
            # Catches any sneaky path that escapes the cache folder.
            try:
                entry.resolve().relative_to(parent_resolved)
            except ValueError:
                blocked.append(f"{entry} — escapes parent folder")
                continue

            if entry.is_file():
                size = entry.stat().st_size
                entry.unlink(missing_ok=True)
                bytes_freed += size

            elif entry.is_dir():
                size_before = folder_size(entry)
                shutil.rmtree(entry, ignore_errors=True)
                if entry.exists():
                    errors += 1
                    bytes_freed += size_before - folder_size(entry)
                else:
                    bytes_freed += size_before

        except (OSError, PermissionError):
            errors += 1

    return bytes_freed, errors, blocked


def preview_delete_contents(path: Path):
    """
    Dry-run sibling of safe_delete_contents. Walks the folder exactly the
    same way but DELETES NOTHING. Returns a list of dicts:
        {"path": str, "size": int, "action": str, "reason": str}
    where action is one of: DELETE | BLOCKED | REMOVE LINK | ERROR
    """
    results = []
    if not path or not path.exists():
        return results

    # Same parent-folder safety check as the real deleter.
    safe, reason = is_safe_to_delete(path)
    if not safe:
        results.append({
            "path": str(path), "size": 0,
            "action": "BLOCKED", "reason": reason,
        })
        return results

    parent_resolved = path.resolve()

    for entry in path.iterdir():
        try:
            # Symlinks/junctions: only the link would be removed, never followed.
            if entry.is_symlink() or _is_junction(entry):
                results.append({
                    "path": str(entry), "size": 0,
                    "action": "REMOVE LINK",
                    "reason": "symlink/junction (target preserved)",
                })
                continue

            # Per-entry safety check.
            safe, reason = is_safe_to_delete(entry)
            if not safe:
                size = entry.stat().st_size if entry.is_file() else folder_size(entry)
                results.append({
                    "path": str(entry), "size": size,
                    "action": "BLOCKED", "reason": reason,
                })
                continue

            # Containment check.
            try:
                entry.resolve().relative_to(parent_resolved)
            except ValueError:
                size = entry.stat().st_size if entry.is_file() else folder_size(entry)
                results.append({
                    "path": str(entry), "size": size,
                    "action": "BLOCKED", "reason": "escapes parent folder",
                })
                continue

            # Would actually be deleted.
            size = entry.stat().st_size if entry.is_file() else folder_size(entry)
            results.append({
                "path": str(entry), "size": size,
                "action": "DELETE", "reason": "",
            })

        except (OSError, PermissionError) as e:
            results.append({
                "path": str(entry), "size": 0,
                "action": "ERROR", "reason": str(e),
            })

    return results


def top_folders_in(path: Path, top_n=15):
    """Find the largest immediate subfolders of `path`."""
    sizes = []
    if not path.exists():
        return sizes
    with ThreadPoolExecutor(max_workers=8) as ex:
        children = [c for c in path.iterdir() if c.is_dir()]
        futures = {ex.submit(folder_size, c): c for c in children}
        for fut in futures:
            try:
                sizes.append((futures[fut], fut.result()))
            except Exception:
                pass
    sizes.sort(key=lambda x: x[1], reverse=True)
    return sizes[:top_n]


# ----------------------------------------------------------------------
# GUI
# ----------------------------------------------------------------------

class DiskSweepApp:
    def __init__(self, root):
        self.root = root
        root.title("DiskSweep — Find & free up disk space")
        root.geometry("900x650")

        self.target_drive = tk.StringVar(value="C:\\")
        self.dry_run_var = tk.BooleanVar(value=True)   # default ON for safety
        self.cache_vars = {}  # label -> (BooleanVar, size_label, path)

        self._build_ui()

    def _build_ui(self):
        # --- Top bar
        top = ttk.Frame(self.root, padding=10)
        top.pack(fill="x")

        ttk.Label(top, text="Drive:").pack(side="left")
        ttk.Entry(top, textvariable=self.target_drive, width=8).pack(side="left", padx=(5, 10))
        ttk.Button(top, text="Browse…", command=self._pick_drive).pack(side="left")

        self.disk_info_label = ttk.Label(top, text="", foreground="#444")
        self.disk_info_label.pack(side="right")
        self._refresh_disk_info()

        # --- Notebook with two tabs
        nb = ttk.Notebook(self.root)
        nb.pack(fill="both", expand=True, padx=10, pady=5)

        self.tab_cache = ttk.Frame(nb)
        self.tab_scan = ttk.Frame(nb)
        nb.add(self.tab_cache, text="  Cache & junk  ")
        nb.add(self.tab_scan, text="  Where's my space?  ")

        self._build_cache_tab()
        self._build_scan_tab()

        # --- Status bar
        self.status = tk.StringVar(value="Ready.")
        ttk.Label(self.root, textvariable=self.status, anchor="w",
                  relief="sunken", padding=4).pack(fill="x", side="bottom")

    # ---- Cache tab ---------------------------------------------------
    def _build_cache_tab(self):
        frame = ttk.Frame(self.tab_cache, padding=10)
        frame.pack(fill="both", expand=True)

        ttk.Label(frame,
                  text="Tick the cache locations you want to clear, then hit Clean.",
                  font=("Segoe UI", 10)).pack(anchor="w", pady=(0, 10))

        # Scrollable list
        canvas = tk.Canvas(frame, highlightthickness=0)
        scrollbar = ttk.Scrollbar(frame, orient="vertical", command=canvas.yview)
        list_frame = ttk.Frame(canvas)
        list_frame.bind("<Configure>",
                        lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=list_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        for label, resolver, desc in CACHE_LOCATIONS:
            try:
                path = resolver()
            except Exception:
                path = None

            row = ttk.Frame(list_frame, padding=(0, 4))
            row.pack(fill="x", anchor="w")

            var = tk.BooleanVar(value=False)
            chk = ttk.Checkbutton(row, variable=var, text=label, width=30)
            chk.grid(row=0, column=0, sticky="w")

            size_lbl = ttk.Label(row, text="…", width=12, foreground="#0066cc")
            size_lbl.grid(row=0, column=1, sticky="w")

            path_str = str(path) if path else "(not found on this system)"
            ttk.Label(row, text=path_str, foreground="#666", font=("Consolas", 8)).grid(row=1, column=0, columnspan=3, sticky="w", padx=(25, 0))
            ttk.Label(row, text=desc, foreground="#444", font=("Segoe UI", 8), wraplength=700).grid(row=2, column=0, columnspan=3, sticky="w", padx=(25, 0))

            self.cache_vars[label] = (var, size_lbl, path)

        # Bottom buttons
        btnframe = ttk.Frame(self.tab_cache, padding=10)
        btnframe.pack(fill="x", side="bottom")
        ttk.Button(btnframe, text="Refresh sizes", command=self._refresh_cache_sizes).pack(side="left")
        ttk.Button(btnframe, text="Select all", command=lambda: self._toggle_all(True)).pack(side="left", padx=5)
        ttk.Button(btnframe, text="Select none", command=lambda: self._toggle_all(False)).pack(side="left")

        # Dry-run toggle + action button. The action button's label tracks the toggle.
        self.action_btn = ttk.Button(btnframe, text="Preview (dry run)",
                                     command=self._clean_selected, style="Accent.TButton")
        self.action_btn.pack(side="right")

        dry_chk = ttk.Checkbutton(
            btnframe,
            text="Dry run (preview only — don't delete)",
            variable=self.dry_run_var,
            command=self._update_action_button_label,
        )
        dry_chk.pack(side="right", padx=10)

        # Kick off initial size calculation in the background
        self._refresh_cache_sizes()

    def _toggle_all(self, value):
        for var, _, _ in self.cache_vars.values():
            var.set(value)

    def _refresh_cache_sizes(self):
        self.status.set("Calculating cache sizes…")
        def worker():
            for label, (var, lbl, path) in self.cache_vars.items():
                size = folder_size(path) if path else 0
                self.root.after(0, lambda l=lbl, s=size: l.config(text=format_size(s)))
            self.root.after(0, lambda: self.status.set("Ready."))
        threading.Thread(target=worker, daemon=True).start()

    def _update_action_button_label(self):
        """Keep the action button label in sync with the dry-run toggle."""
        if self.dry_run_var.get():
            self.action_btn.config(text="Preview (dry run)")
        else:
            self.action_btn.config(text="Clean selected")

    def _clean_selected(self):
        selected = [(label, path) for label, (var, _, path) in self.cache_vars.items()
                    if var.get() and path]
        if not selected:
            messagebox.showinfo("Nothing selected", "Tick at least one location first.")
            return

        if self.dry_run_var.get():
            # Dry run — preview only, no confirmation needed (nothing is deleted)
            self._run_preview(selected)
        else:
            # Real run — require explicit confirmation
            msg = "About to DELETE the contents of:\n\n" + \
                  "\n".join(f"  • {lbl}" for lbl, _ in selected) + \
                  "\n\nThis cannot be undone. Continue?"
            if not messagebox.askyesno("Confirm cleanup", msg, icon="warning"):
                return
            self._run_real_cleanup(selected)

    def _run_preview(self, selected):
        self.status.set("Running dry-run preview…")
        def worker():
            all_results = []
            for label, path in selected:
                items = preview_delete_contents(path)
                all_results.append((label, items))
            self.root.after(0, lambda: self._show_preview_dialog(all_results, selected))
            self.root.after(0, lambda: self.status.set("Dry-run preview complete."))
        threading.Thread(target=worker, daemon=True).start()

    def _show_preview_dialog(self, all_results, selected):
        """Show what would be deleted. Offers a 'Delete for real now' button."""
        dlg = tk.Toplevel(self.root)
        dlg.title("Dry-run preview — nothing has been deleted")
        dlg.geometry("950x600")
        dlg.transient(self.root)

        # Totals
        total_delete = sum(r["size"] for _, items in all_results
                           for r in items if r["action"] == "DELETE")
        n_delete = sum(1 for _, items in all_results
                       for r in items if r["action"] == "DELETE")
        n_blocked = sum(1 for _, items in all_results
                        for r in items if r["action"] == "BLOCKED")
        n_links = sum(1 for _, items in all_results
                      for r in items if r["action"] == "REMOVE LINK")
        n_errors = sum(1 for _, items in all_results
                       for r in items if r["action"] == "ERROR")

        header = ttk.Frame(dlg, padding=10)
        header.pack(fill="x")
        ttk.Label(
            header,
            text=f"Would free {format_size(total_delete)} across {n_delete} item(s).",
            font=("Segoe UI", 12, "bold"),
        ).pack(anchor="w")
        sub_parts = []
        if n_blocked:
            sub_parts.append(f"{n_blocked} blocked by safety guard")
        if n_links:
            sub_parts.append(f"{n_links} symlinks/junctions (link removed, target kept)")
        if n_errors:
            sub_parts.append(f"{n_errors} errors")
        ttk.Label(
            header,
            text="Nothing has been deleted. " + (" • ".join(sub_parts) if sub_parts else ""),
            foreground="#444",
        ).pack(anchor="w")

        # Treeview with results, grouped by cache location
        tree_frame = ttk.Frame(dlg)
        tree_frame.pack(fill="both", expand=True, padx=10, pady=5)

        cols = ("size", "action", "reason")
        tree = ttk.Treeview(tree_frame, columns=cols, show="tree headings")
        tree.heading("#0", text="Path")
        tree.heading("size", text="Size")
        tree.heading("action", text="Action")
        tree.heading("reason", text="Reason")
        tree.column("#0", width=500)
        tree.column("size", width=90, anchor="e")
        tree.column("action", width=110)
        tree.column("reason", width=220)

        vsb = ttk.Scrollbar(tree_frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=vsb.set)
        tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        # Color-code by action
        tree.tag_configure("delete", foreground="#0066cc")
        tree.tag_configure("blocked", foreground="#cc6600")
        tree.tag_configure("link", foreground="#888888")
        tree.tag_configure("error", foreground="#cc0000")
        action_to_tag = {"DELETE": "delete", "BLOCKED": "blocked",
                         "REMOVE LINK": "link", "ERROR": "error"}

        for label, items in all_results:
            section_total = sum(r["size"] for r in items if r["action"] == "DELETE")
            parent = tree.insert(
                "", "end",
                text=f"{label}  ({format_size(section_total)} would be freed, {len(items)} item(s))",
                values=("", "", ""),
                open=True,
            )
            for r in items:
                tag = action_to_tag.get(r["action"], "")
                tree.insert(
                    parent, "end",
                    text=r["path"],
                    values=(format_size(r["size"]) if r["size"] else "—",
                            r["action"], r["reason"]),
                    tags=(tag,),
                )

        # Buttons
        btnframe = ttk.Frame(dlg, padding=10)
        btnframe.pack(fill="x", side="bottom")
        ttk.Button(btnframe, text="Close", command=dlg.destroy).pack(side="right")

        def confirm_and_delete():
            if n_delete == 0:
                messagebox.showinfo("Nothing to do",
                                    "Nothing would be deleted.", parent=dlg)
                return
            ok = messagebox.askyesno(
                "Confirm real deletion",
                f"This will actually delete approximately "
                f"{format_size(total_delete)} of files.\n\nProceed?",
                icon="warning", parent=dlg,
            )
            if not ok:
                return
            dlg.destroy()
            self._run_real_cleanup(selected)

        if n_delete > 0:
            ttk.Button(
                btnframe, text="Delete for real now",
                command=confirm_and_delete, style="Accent.TButton",
            ).pack(side="right", padx=5)

    def _run_real_cleanup(self, selected):
        self.status.set("Cleaning…")
        def worker():
            total_freed = 0
            total_errors = 0
            all_blocked = []
            for label, path in selected:
                safe, reason = is_safe_to_delete(path)
                if not safe:
                    all_blocked.append(f"[{label}] {path} — {reason}")
                    self.root.after(0, lambda l=label, r=reason:
                                    self.status.set(f"Blocked {l}: {r}"))
                    continue
                freed, errs, blocked = safe_delete_contents(path)
                total_freed += freed
                total_errors += errs
                all_blocked.extend(f"[{label}] {b}" for b in blocked)
                self.root.after(0, lambda l=label, f=freed:
                                self.status.set(f"Cleaned {l}: freed {format_size(f)}"))
            self.root.after(0, lambda: self._cleanup_done(total_freed, total_errors, all_blocked))
        threading.Thread(target=worker, daemon=True).start()

    def _cleanup_done(self, freed, errors, blocked=None):
        self._refresh_cache_sizes()
        self._refresh_disk_info()
        msg = f"Freed {format_size(freed)}."
        if errors:
            msg += f"\n\n{errors} item(s) couldn't be deleted (probably in use)."
        if blocked:
            shown = "\n".join(f"  • {b}" for b in blocked[:8])
            extra = f"\n  …and {len(blocked) - 8} more" if len(blocked) > 8 else ""
            msg += f"\n\n{len(blocked)} item(s) BLOCKED by safety guard (not deleted):\n{shown}{extra}"
        messagebox.showinfo("Cleanup complete", msg)
        self.status.set(f"Done. Freed {format_size(freed)}.")

    # ---- Scan tab ----------------------------------------------------
    def _build_scan_tab(self):
        frame = ttk.Frame(self.tab_scan, padding=10)
        frame.pack(fill="both", expand=True)

        topbar = ttk.Frame(frame)
        topbar.pack(fill="x")
        ttk.Label(topbar,
                  text="Find the biggest folders on your drive. Double-click to drill in.",
                  font=("Segoe UI", 10)).pack(side="left")
        ttk.Button(topbar, text="Scan", command=self._scan_root).pack(side="right")

        # Treeview
        cols = ("size",)
        self.tree = ttk.Treeview(frame, columns=cols, show="tree headings")
        self.tree.heading("#0", text="Folder")
        self.tree.heading("size", text="Size")
        self.tree.column("#0", width=600)
        self.tree.column("size", width=120, anchor="e")
        self.tree.pack(fill="both", expand=True, pady=10)
        self.tree.bind("<Double-1>", self._on_tree_double_click)

        self.scan_progress = ttk.Progressbar(frame, mode="indeterminate")
        # Only shown while scanning

    def _scan_root(self):
        drive = Path(self.target_drive.get())
        if not drive.exists():
            messagebox.showerror("Bad path", f"{drive} doesn't exist.")
            return
        self.tree.delete(*self.tree.get_children())
        self._scan_into(drive, parent_node="")

    def _scan_into(self, path: Path, parent_node):
        self.status.set(f"Scanning {path}…")
        self.scan_progress.pack(fill="x")
        self.scan_progress.start(10)

        def worker():
            results = top_folders_in(path, top_n=20)
            self.root.after(0, lambda: self._populate_tree(results, parent_node, path))
        threading.Thread(target=worker, daemon=True).start()

    def _populate_tree(self, results, parent_node, parent_path):
        self.scan_progress.stop()
        self.scan_progress.pack_forget()
        for folder_path, size in results:
            node = self.tree.insert(parent_node, "end",
                                    text=str(folder_path),
                                    values=(format_size(size),),
                                    open=False)
            # Insert a dummy child so the expand arrow appears
            self.tree.insert(node, "end", text="…")
        self.status.set("Scan done.")

    def _on_tree_double_click(self, event):
        item = self.tree.focus()
        if not item:
            return
        # If it has only a dummy "…" child, drill in
        children = self.tree.get_children(item)
        if len(children) == 1 and self.tree.item(children[0], "text") == "…":
            self.tree.delete(children[0])
            path = Path(self.tree.item(item, "text"))
            self._scan_into(path, item)

    # ---- Misc --------------------------------------------------------
    def _pick_drive(self):
        d = filedialog.askdirectory()
        if d:
            self.target_drive.set(d)
            self._refresh_disk_info()

    def _refresh_disk_info(self):
        try:
            usage = shutil.disk_usage(self.target_drive.get())
            text = (f"  {self.target_drive.get()}  —  "
                    f"Used {format_size(usage.used)} / "
                    f"Total {format_size(usage.total)}  •  "
                    f"Free: {format_size(usage.free)}")
            self.disk_info_label.config(text=text)
        except Exception:
            self.disk_info_label.config(text="(disk info unavailable)")


# ----------------------------------------------------------------------
# Entrypoint
# ----------------------------------------------------------------------

def main():
    # Warn if not Windows — the app still runs but cache paths will mostly be empty.
    if sys.platform != "win32":
        print("Note: DiskSweep is designed for Windows. Cache paths may not resolve on this OS.")

    root = tk.Tk()
    try:
        # Use a nicer theme if available
        style = ttk.Style()
        if "vista" in style.theme_names():
            style.theme_use("vista")
        elif "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure("Accent.TButton", foreground="white", background="#0066cc")
    except Exception:
        pass

    DiskSweepApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()

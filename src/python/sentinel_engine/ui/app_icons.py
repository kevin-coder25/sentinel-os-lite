"""Cached Linux Freedesktop .desktop catalog, icon resolver, and process category classifier."""

from __future__ import annotations

import os
import shlex
from pathlib import Path
from typing import Any

from PyQt6.QtGui import QIcon

from .icons import make_process_fallback_icon, make_sentinel_icon

_SYSTEM_DAEMON_EXACT = {
    "init",
    "systemd",
    "kthreadd",
    "dbus-daemon",
    "dbus-broker",
    "dbus-broker-launch",
    "pipewire",
    "pipewire-pulse",
    "wireplumber",
    "pulseaudio",
    "gnome-shell",
    "xwayland",
    "xorg",
    "wayland",
    "gjs",
    "gjs-console",
    "mpris-proxy",
    "gnome-keyring-daemon",
    "rtkit-daemon",
    "packagekitd",
    "udisksd",
    "upowerd",
    "obexd",
    "ssh-agent",
    "gpg-agent",
    "dconf-service",
    "goa-daemon",
    "goa-identity-service",
    "gnome-session-binary",
    "gnome-session-ctl",
    "bash",
    "sh",
    "dash",
    "zsh",
    "fish",
    "python",
    "python3",
    "sudo",
    "pkexec",
    "su",
    "sleep",
    "grep",
    "ps",
    "language_server",
    "chrome_crashpad_handler",
    "crashpad_handler",
    "nacl_helper",
    "xdg-permission-store",
    "xdg-document-portal",
}

_SYSTEM_DAEMON_PREFIXES = (
    "systemd-",
    "gvfs",
    "at-spi",
    "gsd-",
    "xdg-desktop-portal",
    "ibus",
    "polkit",
    "tracker-",
    "localsearch",
    "tinysparql",
    "evolution-",
    "dnf5daemon",
    "kworker",
    "ksoftirqd",
    "migration",
    "rcu_",
    "irq/",
    "scsi_",
    "nvme-",
)

_BUILTIN_APP_ALIASES: dict[str, tuple[str, str]] = {
    "nautilus": ("Files", "org.gnome.Nautilus"),
    "gnome-system-monitor": ("System Monitor", "org.gnome.SystemMonitor"),
    "gnome-software": ("Software", "org.gnome.Software"),
    "gnome-text-editor": ("Text Editor", "org.gnome.TextEditor"),
    "gnome-terminal-server": ("Terminal", "org.gnome.Terminal"),
    "ptyxis": ("Terminal", "org.gnome.Ptyxis"),
    "kitty": ("Kitty", "kitty"),
    "alacritty": ("Alacritty", "alacritty"),
    "firefox": ("Firefox", "firefox"),
    "firefox-bin": ("Firefox", "firefox"),
    "chrome": ("Google Chrome", "google-chrome"),
    "chromium": ("Chromium", "chromium-browser"),
    "chromium-browser": ("Chromium", "chromium-browser"),
    "code": ("Visual Studio Code", "vscode"),
    "claude-desktop": ("Claude", "claude-desktop"),
    "antigravity": ("Antigravity", "antigravity"),
    "soffice.bin": ("LibreOffice", "libreoffice-startcenter"),
    "vlc": ("VLC Media Player", "vlc"),
    "gimp": ("GIMP", "gimp"),
    "obs": ("OBS Studio", "com.obsproject.Studio"),
}


class ProcessCatalog:
    """Fast in-memory .desktop + icon resolver classifying processes into Applications or System Processes."""

    def __init__(self) -> None:
        self._desktop_by_bin: dict[str, tuple[str, str]] = {}
        self._icon_path_index: dict[str, Path] = {}
        self._icon_cache: dict[str, QIcon] = {}
        self._fallback_app_icon: QIcon | None = None
        self._fallback_sys_icon: QIcon | None = None
        self._sentinel_icon: QIcon | None = None
        self._index_icons()
        self._scan_desktop_files()

    def _index_icons(self) -> None:
        search_dirs = [
            Path("/usr/share/icons/hicolor/48x48/apps"),
            Path("/usr/share/icons/hicolor/64x64/apps"),
            Path("/usr/share/icons/hicolor/32x32/apps"),
            Path("/usr/share/icons/hicolor/scalable/apps"),
            Path("/usr/share/pixmaps"),
            Path("/var/lib/flatpak/exports/share/icons/hicolor/48x48/apps"),
            Path("/var/lib/flatpak/exports/share/icons/hicolor/scalable/apps"),
            Path.home() / ".local" / "share" / "icons" / "hicolor" / "48x48" / "apps",
            Path.home() / ".local" / "share" / "icons" / "hicolor" / "scalable" / "apps",
        ]
        for folder in search_dirs:
            if not folder.is_dir():
                continue
            try:
                for p in folder.iterdir():
                    if p.suffix.lower() in {".png", ".svg", ".xpm"} and p.stem not in self._icon_path_index:
                        self._icon_path_index[p.stem] = p
                        self._icon_path_index[p.stem.lower()] = p
            except OSError:
                continue

    @staticmethod
    def _extract_exec_binary(exec_line: str) -> str:
        raw = exec_line.strip()
        if not raw:
            return ""
        try:
            tokens = shlex.split(raw)
        except ValueError:
            tokens = raw.split()
        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            base = os.path.basename(tok)
            if base == "env" or ("=" in tok and not tok.startswith("/")):
                idx += 1
                continue
            if base == "flatpak" and idx + 2 < len(tokens) and tokens[idx + 1] == "run":
                return tokens[idx + 2].lower()
            return base.lower()
        return ""

    def _scan_desktop_files(self) -> None:
        app_dirs = [
            Path("/usr/share/applications"),
            Path("/usr/local/share/applications"),
            Path("/var/lib/flatpak/exports/share/applications"),
            Path.home() / ".local" / "share" / "applications",
            Path.home() / ".local" / "share" / "flatpak" / "exports" / "share" / "applications",
        ]
        for app_dir in app_dirs:
            if not app_dir.is_dir():
                continue
            try:
                entries = sorted(app_dir.glob("*.desktop"))
            except OSError:
                continue
            for path in entries:
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                in_main = False
                entry_type = ""
                no_display = False
                name = ""
                icon_name = ""
                exec_line = ""
                wm_class = ""
                for raw_line in text.splitlines():
                    line = raw_line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if line.startswith("["):
                        in_main = line == "[Desktop Entry]"
                        continue
                    if not in_main or "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    k = k.strip()
                    if k == "Type":
                        entry_type = v.strip()
                    elif k == "NoDisplay":
                        no_display = v.strip().lower() == "true"
                    elif k == "Name" and not name:
                        name = v.strip()
                    elif k == "Icon" and not icon_name:
                        icon_name = v.strip()
                    elif k == "Exec" and not exec_line:
                        exec_line = v.strip()
                    elif k == "StartupWMClass" and not wm_class:
                        wm_class = v.strip()
                if entry_type != "Application" or no_display or not name:
                    continue
                bin_key = self._extract_exec_binary(exec_line)
                if bin_key and bin_key not in {"sh", "bash", "python", "python3", "env", "gio", "xdg-open"}:
                    self._desktop_by_bin.setdefault(bin_key, (name, icon_name))
                if wm_class:
                    self._desktop_by_bin.setdefault(wm_class.lower(), (name, icon_name))
                stem = path.stem.lower()
                self._desktop_by_bin.setdefault(stem, (name, icon_name))

    def _resolve_icon(self, icon_key: str, is_app: bool) -> QIcon:
        if icon_key in self._icon_cache:
            return self._icon_cache[icon_key]

        resolved: QIcon | None = None
        if icon_key:
            p = Path(icon_key)
            if p.is_absolute() and p.is_file():
                ic = QIcon(str(p))
                if not ic.isNull():
                    resolved = ic
            if resolved is None:
                direct = self._icon_path_index.get(icon_key) or self._icon_path_index.get(icon_key.lower())
                if direct and direct.is_file():
                    ic = QIcon(str(direct))
                    if not ic.isNull():
                        resolved = ic
            if resolved is None:
                ic = QIcon.fromTheme(icon_key)
                if not ic.isNull():
                    resolved = ic

        if resolved is None:
            if is_app:
                if self._fallback_app_icon is None:
                    self._fallback_app_icon = make_process_fallback_icon(True, 20)
                resolved = self._fallback_app_icon
            else:
                if self._fallback_sys_icon is None:
                    self._fallback_sys_icon = make_process_fallback_icon(False, 20)
                resolved = self._fallback_sys_icon

        if icon_key:
            self._icon_cache[icon_key] = resolved
        return resolved

    def _get_fallback_icon(self, is_app: bool) -> QIcon:
        if is_app:
            if self._fallback_app_icon is None:
                self._fallback_app_icon = make_process_fallback_icon(True, 20)
            return self._fallback_app_icon
        if self._fallback_sys_icon is None:
            self._fallback_sys_icon = make_process_fallback_icon(False, 20)
        return self._fallback_sys_icon

    def classify_and_describe(self, proc: dict[str, Any], current_uid: int) -> tuple[str, str, QIcon]:
        """Classify proc into ('applications' | 'system', display_name, QIcon)."""
        raw_name = str(proc.get("name") or "unknown").strip()
        cmd = str(proc.get("cmdline") or "").strip()
        exe = str(proc.get("exe_path") or "").strip()
        pid = int(proc.get("pid", 0) or 0)
        ppid = int(proc.get("ppid", 0) or 0)
        uid_val = proc.get("uid", 0)
        try:
            uid = int(uid_val)
        except (TypeError, ValueError):
            uid = -1

        cmd_low = cmd.lower()
        name_low = raw_name.lower()
        exe_base = os.path.basename(exe.split(" (", 1)[0]).lower() if exe else name_low

        # 1. SentinelOS Lite processes
        if "sentinel_engine.desktop_app" in cmd_low or exe_base == "sentinel-os-gui":
            if self._sentinel_icon is None:
                self._sentinel_icon = make_sentinel_icon(20)
            return ("applications", "SentinelOS Lite", self._sentinel_icon)
        if "sentinelos.server" in name_low or "sentinelos.server" in cmd_low or "sentinel_engine.ipc_server" in cmd_low:
            if self._sentinel_icon is None:
                self._sentinel_icon = make_sentinel_icon(20)
            return ("system", raw_name, self._sentinel_icon)

        # 2. Kernel threads & root/system-UID daemons -> System Processes
        if pid <= 2 or ppid == 2 or raw_name.startswith("[") or not exe:
            return ("system", raw_name, self._get_fallback_icon(False))
        if uid != current_uid or uid < 1000:
            return ("system", raw_name, self._get_fallback_icon(False))

        # 3. Helper / renderer subprocesses -> System Processes (with app icon if known)
        if any(flag in cmd_low for flag in ("--type=renderer", "--type=gpu-process", "--type=utility", "--type=zygote", "--type=broker", "-contentproc")):
            match = self._desktop_by_bin.get(exe_base) or _BUILTIN_APP_ALIASES.get(exe_base)
            ic = self._resolve_icon(match[1], False) if match else self._get_fallback_icon(False)
            return ("system", raw_name, ic)

        # 4. Known user-session daemons & CLI shells -> System Processes
        if name_low in _SYSTEM_DAEMON_EXACT or exe_base in _SYSTEM_DAEMON_EXACT:
            return ("system", raw_name, self._get_fallback_icon(False))
        if name_low.startswith(_SYSTEM_DAEMON_PREFIXES) or exe_base.startswith(_SYSTEM_DAEMON_PREFIXES):
            return ("system", raw_name, self._get_fallback_icon(False))

        # 5. Match .desktop Applications or curated GUI aliases -> Applications
        entry = (
            self._desktop_by_bin.get(exe_base)
            or self._desktop_by_bin.get(name_low)
            or _BUILTIN_APP_ALIASES.get(exe_base)
            or _BUILTIN_APP_ALIASES.get(name_low)
        )
        if entry is not None:
            friendly_name, icon_key = entry
            return ("applications", friendly_name, self._resolve_icon(icon_key, True))

        return ("system", raw_name, self._get_fallback_icon(False))

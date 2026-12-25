"""Standalone Native Linux Desktop UI entrypoint (PyQt6) for SentinelOS Lite.

Communicates exclusively over a 0600 SO_PEERCRED-protected Unix domain socket
(sentinel_desktop.sock) with zero open TCP ports and zero browser dependency.
"""

from __future__ import annotations

import argparse
import sys
import time

from PyQt6.QtWidgets import QApplication, QDialog, QMessageBox

from .config import load_config
from .ui import (
    DARK_STYLESHEET,
    MAX_FRAME_BYTES,
    AuthDialog,
    DesktopRpcClient,
    DesktopRpcError,
    DetailDialog,
    GooglePollWorker,
    KillProcessDialog,
    SecuritySettingsDialog,
    SentinelMainWindow,
    SparklineWidget,
    TelemetryWorker,
    find_app_icon,
)

__all__ = [
    "AuthDialog",
    "DARK_STYLESHEET",
    "DesktopRpcClient",
    "DesktopRpcError",
    "DetailDialog",
    "GooglePollWorker",
    "KillProcessDialog",
    "MAX_FRAME_BYTES",
    "SecuritySettingsDialog",
    "SentinelMainWindow",
    "SparklineWidget",
    "TelemetryWorker",
    "configure_qt_app",
    "find_app_icon",
    "main",
]


def configure_qt_app(app: QApplication) -> None:
    app.setStyle("Fusion")
    app.setApplicationName("SentinelOS Lite")
    app.setWindowIcon(find_app_icon())
    app.setStyleSheet(DARK_STYLESHEET)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SentinelOS Lite Standalone Desktop Application")
    parser.add_argument("--data-dir", default=None, help="Override SentinelOS data directory")
    args = parser.parse_args(argv)

    cfg = load_config(args.data_dir)
    desktop_sock = cfg.data_dir / "sentinel_desktop.sock"

    app = QApplication(sys.argv)
    configure_qt_app(app)

    deadline = time.monotonic() + 8.0
    while not desktop_sock.exists() and time.monotonic() < deadline:
        time.sleep(0.1)

    if not desktop_sock.exists():
        QMessageBox.critical(
            None,
            "SentinelOS Engine Unavailable",
            f"Could not connect to native engine socket:\n{desktop_sock}",
        )
        return 1

    client = DesktopRpcClient(desktop_sock)
    status = client.call("auth_status")
    if not bool(status.get("login_security_enabled", False)):
        direct = client.call("auth_auto_session")
        client.session_id = direct["session_id"]
        client.csrf_token = direct["csrf_token"]
        client.username = direct["username"]
    else:
        auth = AuthDialog(client)
        if auth.exec() != QDialog.DialogCode.Accepted:
            return 0

    win = SentinelMainWindow(client)
    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())

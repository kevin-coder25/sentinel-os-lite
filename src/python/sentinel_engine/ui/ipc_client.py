"""Unix domain socket JSON-RPC client and background QThread workers."""

from __future__ import annotations

import json
import socket
import struct
import threading
import time
from pathlib import Path
from typing import Any

from PyQt6.QtCore import QThread, pyqtSignal
from PyQt6.QtWidgets import QWidget

MAX_FRAME_BYTES = 2_097_152


class DesktopRpcError(Exception):
    def __init__(self, status: int, message: str, requires_2fa: bool = False) -> None:
        super().__init__(message)
        self.status = status
        self.requires_2fa = requires_2fa


class DesktopRpcClient:
    """Thread-safe 0600 Unix-socket JSON-RPC client for C# DesktopIpcServer."""

    def __init__(self, socket_path: Path) -> None:
        self.socket_path = str(socket_path)
        self._lock = threading.Lock()
        self._req_id = 0
        self.session_id: str | None = None
        self.csrf_token: str | None = None
        self.username: str | None = None

    @staticmethod
    def _recv_exact(sock: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("Desktop engine closed IPC connection")
            buf.extend(chunk)
        return bytes(buf)

    def call(self, method: str, params: dict[str, Any] | None = None, timeout: float = 15.0) -> Any:
        with self._lock:
            self._req_id += 1
            payload = {
                "id": self._req_id,
                "method": method,
                "params": params or {},
                "session_id": self.session_id,
                "csrf_token": self.csrf_token,
            }
            raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                sock.connect(self.socket_path)
                sock.sendall(struct.pack("!I", len(raw)) + raw)
                hdr = self._recv_exact(sock, 4)
                (resp_len,) = struct.unpack("!I", hdr)
                if resp_len == 0 or resp_len > MAX_FRAME_BYTES:
                    raise DesktopRpcError(500, f"Invalid IPC response length: {resp_len}")
                resp_raw = self._recv_exact(sock, resp_len)
            resp = json.loads(resp_raw.decode("utf-8"))
            if not resp.get("ok"):
                raise DesktopRpcError(
                    int(resp.get("status", 500)),
                    str(resp.get("error", "RPC failure")),
                    bool(resp.get("requires_2fa", False)),
                )
            return resp.get("result")

    def clear_session(self) -> None:
        self.session_id = None
        self.csrf_token = None
        self.username = None


class TelemetryWorker(QThread):
    frame_ready = pyqtSignal(dict)
    analytics_ready = pyqtSignal(dict)
    connection_changed = pyqtSignal(bool, str)

    def __init__(self, client: DesktopRpcClient, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.client = client
        self._stop_flag = threading.Event()
        self._state_lock = threading.Lock()
        self._analytics_active = False
        self._analytics_window = "live"

    def set_analytics_state(self, active: bool, window: str = "live") -> None:
        with self._state_lock:
            self._analytics_active = bool(active)
            if window in {"live", "24h", "7d", "30d"}:
                self._analytics_window = window

    def stop(self) -> None:
        self._stop_flag.set()
        self.wait(2500)

    def run(self) -> None:
        while not self._stop_flag.is_set():
            if not self.client.session_id:
                self._stop_flag.wait(0.25)
                continue
            try:
                frame = self.client.call("get_live_frame")
                if isinstance(frame, dict):
                    self.connection_changed.emit(True, "LIVE · Native IPC · 0 Open Ports")
                    self.frame_ready.emit(frame)
                with self._state_lock:
                    want_ana = self._analytics_active
                    ana_win = self._analytics_window
                if want_ana and not self._stop_flag.is_set():
                    ana = self.client.call("analytics_summary", {"window": ana_win})
                    if isinstance(ana, dict):
                        self.analytics_ready.emit(ana)
            except DesktopRpcError as exc:
                if exc.status == 401:
                    self.connection_changed.emit(False, "SESSION EXPIRED")
                else:
                    self.connection_changed.emit(False, f"IPC ERROR ({exc.status})")
            except Exception:
                self.connection_changed.emit(False, "RECONNECTING IPC")
            self._stop_flag.wait(1.0)


class GooglePollWorker(QThread):
    finished_result = pyqtSignal(dict)
    failed = pyqtSignal(str)

    def __init__(self, client: DesktopRpcClient, flow_id: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.client = client
        self.flow_id = flow_id
        self._cancel = threading.Event()

    def cancel(self) -> None:
        self._cancel.set()

    def run(self) -> None:
        deadline = time.monotonic() + 125.0
        while not self._cancel.is_set() and time.monotonic() < deadline:
            try:
                res = self.client.call("google_login_poll", {"flow_id": self.flow_id})
                st = res.get("status")
                if st and st != "pending":
                    self.finished_result.emit(res)
                    return
            except Exception as exc:
                self.failed.emit(str(exc))
                return
            self._cancel.wait(0.4)
        if not self._cancel.is_set():
            self.failed.emit("Google Sign-In timed out.")

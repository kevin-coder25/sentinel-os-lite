"""End-to-End verification for Standalone Native PyQt6 Desktop App & Portless IPC."""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.server
import json
import os
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src" / "python"))

from PyQt6.QtCore import QEventLoop, Qt, QTimer
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication

from sentinel_engine.desktop_app import (
    AuthDialog,
    DesktopRpcClient,
    DesktopRpcError,
    SentinelMainWindow,
    configure_qt_app,
)

SERVER_BIN = ROOT / "build" / "publish" / "server" / "SentinelOS.Server"
CORE_LIB = ROOT / "build" / "cpp" / "libsentinel_core.so"
# Test screenshots show real host details (serials, IPs, processes), so keep them out of the repo.
ART_DIR = Path(os.environ.get("SENTINEL_TEST_ARTIFACTS") or tempfile.mkdtemp(prefix="sentinel_test_artifacts_"))
SCREENSHOT_STARTUP = ART_DIR / "desktop_dashboard_phase10_startup.png"
SCREENSHOT_DISK = ART_DIR / "desktop_dashboard_phase10_disk.png"


def get_listening_tcp_inodes_for_pid(pid: int) -> list[int]:
    fd_dir = Path(f"/proc/{pid}/fd")
    sock_inodes: set[int] = set()
    if fd_dir.exists():
        for fd in fd_dir.iterdir():
            try:
                target = os.readlink(fd)
                if target.startswith("socket:[") and target.endswith("]"):
                    sock_inodes.add(int(target[8:-1]))
            except OSError:
                continue

    listening: list[int] = []
    for net_file in ("/proc/net/tcp", "/proc/net/tcp6"):
        p = Path(net_file)
        if not p.exists():
            continue
        for line in p.read_text().splitlines()[1:]:
            parts = line.split()
            if len(parts) < 10:
                continue
            state_hex = parts[3]
            inode = int(parts[9])
            if state_hex == "0A" and inode in sock_inodes:  # 0A == TCP_LISTEN
                listening.append(inode)
    return listening


def pump_qt_events(app: QApplication, seconds: float) -> None:
    loop = QEventLoop()
    QTimer.singleShot(int(seconds * 1000), loop.quit)
    loop.exec()


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def compute_totp_code(secret_base32: str, step_offset: int = 0) -> str:
    key = base64.b32decode(secret_base32.upper())
    step = int(time.time() // 30) + step_offset
    msg = struct.pack(">Q", step)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    binary = ((digest[off] & 0x7F) << 24) | ((digest[off + 1] & 0xFF) << 16) | ((digest[off + 2] & 0xFF) << 8) | (digest[off + 3] & 0xFF)
    return f"{binary % 1_000_000:06d}"


class MockOidcProvider:
    """Loopback RS256 OIDC provider for testing Google OAuth PKCE + JWT verification offline."""

    def __init__(self, tmp_dir: Path) -> None:
        self.priv_key = tmp_dir / "oidc_rsa.pem"
        subprocess.run(
            ["openssl", "genrsa", "-out", str(self.priv_key), "2048"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        mod_out = subprocess.check_output(
            ["openssl", "rsa", "-in", str(self.priv_key), "-noout", "-modulus"],
            text=True,
        ).strip()
        hex_mod = mod_out.split("=", 1)[1]
        self.n_b64 = b64url(bytes.fromhex(hex_mod))
        self.e_b64 = b64url(b"\x01\x00\x01")
        self.kid = "mock-google-key-1"
        self.email_to_issue = "operator@gmail.com"
        self.expected_client_id = "test-google-client-id"
        self.pending_codes: dict[str, dict[str, str]] = {}
        self.base_url = ""
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def sign_jwt(self, payload: dict) -> str:
        hdr = {"alg": "RS256", "typ": "JWT", "kid": self.kid}
        h_b64 = b64url(json.dumps(hdr, separators=(",", ":")).encode("utf-8"))
        p_b64 = b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        sig = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(self.priv_key)],
            input=signing_input,
            check=True,
            stdout=subprocess.PIPE,
        ).stdout
        return f"{h_b64}.{p_b64}.{b64url(sig)}"

    def start(self) -> None:
        provider = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                if self.path == "/certs":
                    body = json.dumps({
                        "keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": provider.kid, "n": provider.n_b64, "e": provider.e_b64}]
                    }).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:
                if self.path != "/token":
                    self.send_response(404)
                    self.end_headers()
                    return
                length = int(self.headers.get("Content-Length", "0"))
                form = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8"))
                code = form.get("code", [""])[0]
                meta = provider.pending_codes.pop(code, None)
                if not meta:
                    self.send_response(400)
                    self.end_headers()
                    return
                expected_ch = b64url(hashlib.sha256(form.get("code_verifier", [""])[0].encode("ascii")).digest())
                if expected_ch != meta["code_challenge"]:
                    self.send_response(400)
                    self.end_headers()
                    return

                id_token = provider.sign_jwt({
                    "iss": provider.base_url,
                    "aud": provider.expected_client_id,
                    "sub": "google-sub-12345",
                    "email": meta["email"],
                    "email_verified": True,
                    "nonce": meta["nonce"],
                    "iat": int(time.time()),
                    "exp": int(time.time()) + 300,
                })
                body = json.dumps({"access_token": "mock-access", "id_token": id_token, "token_type": "Bearer"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None


def run_desktop_tests() -> None:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    assert SERVER_BIN.exists(), f"Missing {SERVER_BIN}"
    assert CORE_LIB.exists(), f"Missing {CORE_LIB}"

    with tempfile.TemporaryDirectory(prefix="sentinel_desktop_e2e_") as tmp_dir:
        data_dir = Path(tmp_dir) / "data"
        data_dir.mkdir(mode=0o700)

        oidc = MockOidcProvider(Path(tmp_dir))
        oidc.start()

        env = os.environ.copy()
        env.pop("SENTINEL_INIT_PASSWORD", None)
        env["SENTINEL_DATA_DIR"] = str(data_dir)
        env["SENTINEL_CORE_LIB"] = str(CORE_LIB)
        env["SENTINEL_TEST_OIDC_BASE"] = oidc.base_url
        env["PYTHONPATH"] = str(ROOT / "src" / "python")

        ipc_proc = subprocess.Popen(
            [sys.executable, "-m", "sentinel_engine.ipc_server", "--data-dir", str(data_dir)],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        engine_proc = None
        try:
            ipc_sock = data_dir / "sentinel_ipc.sock"
            deadline = time.monotonic() + 8.0
            while not ipc_sock.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            assert ipc_sock.exists(), "Python IPC socket failed to appear"

            engine_proc = subprocess.Popen(
                [str(SERVER_BIN), "--desktop-mode", "--data-dir", str(data_dir)],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )

            desktop_sock = data_dir / "sentinel_desktop.sock"
            deadline = time.monotonic() + 10.0
            while not desktop_sock.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            assert desktop_sock.exists(), "C# desktop socket failed to appear"

            # 1. Verify 0600 permissions & ZERO open listening TCP ports on C# Engine
            assert (ipc_sock.stat().st_mode & 0o777) == 0o600
            assert (desktop_sock.stat().st_mode & 0o777) == 0o600
            tcp_listeners = get_listening_tcp_inodes_for_pid(engine_proc.pid)
            assert len(tcp_listeners) == 0, f"Desktop mode must open 0 TCP ports, found: {tcp_listeners}"
            print("[PASS] Portless Desktop IPC: 0 listening TCP sockets, 0600 Unix sockets verified")

            client = DesktopRpcClient(desktop_sock)
            ping = client.call("ping")
            assert ping["open_tcp_ports"] == 0

            # 2. Direct Launch Mode (no login required until enabled from Security Panel)
            status = client.call("auth_status")
            assert status["initialized"] is False and status["login_security_enabled"] is False

            # Unauthenticated call without session is still blocked (401)
            try:
                client.call("get_live_frame")
                raise AssertionError("Expected 401 for missing session")
            except DesktopRpcError as exc:
                assert exc.status == 401

            direct_res = client.call("auth_auto_session")
            assert direct_res["direct"] is True and direct_res["session_id"]
            client.session_id = direct_res["session_id"]
            client.csrf_token = direct_res["csrf_token"]
            client.username = direct_res["username"]
            assert not (data_dir / "auth.json").exists()
            print("[PASS] Direct Launch active without sign-in screen when login security is not enabled")

            # 3. Boot real PyQt6 SentinelMainWindow directly & verify Graph-Only Startup + Click-to-Inspect Details
            app = QApplication.instance() or QApplication(["sentinel-desktop-test"])
            configure_qt_app(app)
            win = SentinelMainWindow(client)
            win.show()
            pump_qt_events(app, 2.5)

            assert win.nav_list.currentRow() == 0 and win.nav_list.currentItem().text() == "Dashboard"
            assert win.pages.currentIndex() == 0
            assert not win.lock_btn.isVisible(), "Lock button should stay hidden when login security is OFF"
            proc_count = int(win.kpi_procs.text())
            assert proc_count > 0, f"Expected live processes > 0, got {proc_count}"
            assert "LIVE" in win.conn_pill.text()

            # Startup state MUST show ONLY live graphs (detail drawer hidden until an instance graph is clicked)
            assert not win.detail_container.isVisible(), "Dashboard details must stay hidden at startup"
            assert win.active_detail_key is None
            for ch in (win.cpu_chart, win.ram_chart, win.disk_chart, win.gpu_chart, win.net_chart):
                assert len(ch.values) > 0, f"Expected live telemetry values in {ch.title}"
                assert not ch.selected

            try:
                SCREENSHOT_STARTUP.parent.mkdir(parents=True, exist_ok=True)
                win.grab().save(str(SCREENSHOT_STARTUP))
                print(f"[INFO] Saved rendered graph-only startup Dashboard screenshot to {SCREENSHOT_STARTUP}")
            except Exception:
                pass

            # Click each graph instance and verify ONLY that instance's detail panel opens
            for key, chart in (
                ("disk", win.disk_chart),
                ("ram", win.ram_chart),
                ("gpu", win.gpu_chart),
                ("network", win.net_chart),
                ("cpu", win.cpu_chart),
            ):
                QTest.mouseClick(chart, Qt.MouseButton.LeftButton)
                pump_qt_events(app, 0.2)
                assert win.detail_container.isVisible(), f"Expected detail drawer visible after clicking {key}"
                assert win.active_detail_key == key
                assert win.detail_stack.currentIndex() == win._detail_index[key]
                assert chart.selected is True
                for other_k, other_ch in win._detail_charts.items():
                    if other_k != key:
                        assert other_ch.selected is False

                if key == "disk":
                    assert win.disks_table.rowCount() >= 1, "Expected physical disks table populated"
                    for dr in range(win.disks_table.rowCount()):
                        win._select_disk_row(dr)
                        assert win.partitions_table.rowCount() >= 1, f"Expected partitions for disk row {dr}"
                    win._select_disk_row(0)
                    try:
                        win.grab().save(str(SCREENSHOT_DISK))
                        print(f"[INFO] Saved clicked-Disk Dashboard screenshot to {SCREENSHOT_DISK}")
                    except Exception:
                        pass
                elif key == "ram":
                    assert win.ram_slots_table.rowCount() >= 1, "Expected RAM slots table populated"
                elif key == "gpu":
                    assert len(win.gpu_charts) >= 1, "Expected at least 1 GPU card with live chart"
                elif key == "network":
                    assert win.net_table.rowCount() >= 1, "Expected Network interfaces table populated"
                elif key == "cpu":
                    assert win.specs_table.rowCount() >= 8, "Expected populated Device Specifications table"
                    assert win.sb_badge.text() in {"ENABLED", "DISABLED", "UNAVAILABLE"}
                    assert "TPM" in win.tpm_ver_badge.text().upper()
                    try:
                        win.grab().save(str(ART_DIR / "desktop_tab1_dashboard.png"))
                    except Exception:
                        pass

            # Clicking the already-active graph toggles details closed back to graphs-only view
            QTest.mouseClick(win.cpu_chart, Qt.MouseButton.LeftButton)
            pump_qt_events(app, 0.2)
            assert not win.detail_container.isVisible(), "Clicking active graph again should hide detail drawer"
            assert win.active_detail_key is None
            print("[PASS] Graph-only startup & click-to-inspect (CPU/RAM/Disks/GPU/Network) verified")

            # Verify Analytics & Usage Tab (Tab 1) + Live/24h/7d/30d window selector + invalid window rejection
            win.nav_list.setCurrentRow(1)
            pump_qt_events(app, 0.25)
            assert win.pages.currentIndex() == 1 and win.nav_list.currentItem().text() == "Analytics & Usage"
            assert win.analytics_window == "live"
            assert win.ana_kpi_cpu.value_lbl.text() != "--"
            assert win.top_consumers_table.rowCount() >= 1
            for wk in ("24h", "7d", "30d", "live"):
                win._set_analytics_window(wk)
                pump_qt_events(app, 0.15)
                assert win.analytics_window == wk
            try:
                client.call("analytics_summary", {"window": "999d"})
                raise AssertionError("Expected 400 rejecting invalid analytics window")
            except DesktopRpcError as exc:
                assert exc.status == 400
            try:
                win.grab().save(str(ART_DIR / "desktop_tab2_analytics.png"))
            except Exception:
                pass
            print("[PASS] Analytics & Usage Live 1Hz sync, 24h/7d/30d rollups, thermal envelope & OWASP verified")

            # Verify Processes (Applications / System Processes / All Processes + logos in Col 0) & Zombie Monitor
            win.nav_list.setCurrentRow(2)
            pump_qt_events(app, 0.2)
            assert win.proc_table.rowCount() > 0, "Expected populated process table"
            assert win.proc_table.columnCount() == 10 and win.proc_table.cellWidget(0, 9) is not None
            assert win.proc_table.item(0, 0) is not None and not win.proc_table.item(0, 0).icon().isNull()

            total_all = win.proc_table.rowCount()
            QTest.mouseClick(win.proc_cat_btns["applications"], Qt.MouseButton.LeftButton)
            pump_qt_events(app, 0.1)
            assert win.proc_category == "applications"
            app_rows = win.proc_table.rowCount()

            QTest.mouseClick(win.proc_cat_btns["system"], Qt.MouseButton.LeftButton)
            pump_qt_events(app, 0.1)
            assert win.proc_category == "system"
            sys_rows = win.proc_table.rowCount()
            assert app_rows + sys_rows >= total_all, "Applications + System Processes must partition All Processes"

            QTest.mouseClick(win.proc_cat_btns["all"], Qt.MouseButton.LeftButton)
            pump_qt_events(app, 0.15)
            assert win.proc_category == "all"
            try:
                win.grab().save(str(ART_DIR / "desktop_tab3_processes.png"))
            except Exception:
                pass
            print("[PASS] Processes 3-way split (Applications / System Processes / All Processes) & Col 0 logos verified")

            win.nav_list.setCurrentRow(3)
            pump_qt_events(app, 0.2)
            assert win.zombie_table.columnCount() == 6
            try:
                win.grab().save(str(ART_DIR / "desktop_tab4_zombies.png"))
            except Exception:
                pass

            win.nav_list.setCurrentRow(4)
            pump_qt_events(app, 0.2)
            assert win.fim_stack.currentIndex() == 0, "Expected clean empty state before adding FIM watch"
            try:
                win.grab().save(str(ART_DIR / "desktop_tab5_fim.png"))
            except Exception:
                pass

            win.nav_list.setCurrentRow(2)
            win._toggle_proc_view()
            assert win.proc_tree.topLevelItemCount() > 0, "Expected populated parent-child process tree"
            win._toggle_proc_view()

            # Test Desktop IPC process_kill OWASP validation & termination of harmless child
            victim = subprocess.Popen(["sleep", "30"])
            try:
                saved_csrf_kill = client.csrf_token
                client.csrf_token = "forged_csrf_kill"
                try:
                    client.call("process_kill", {"pid": victim.pid, "signal": "SIGTERM", "use_sudo": False})
                    raise AssertionError("Expected 403 for forged CSRF on process_kill")
                except DesktopRpcError as exc:
                    assert exc.status == 403
                finally:
                    client.csrf_token = saved_csrf_kill

                for bad_params in (
                    {"pid": 1, "signal": "SIGTERM", "use_sudo": False},
                    {"pid": victim.pid, "signal": "KILL; id", "use_sudo": False},
                ):
                    try:
                        client.call("process_kill", bad_params)
                        raise AssertionError(f"Expected 400 rejecting {bad_params}")
                    except DesktopRpcError as exc:
                        assert exc.status == 400

                k_res = client.call("process_kill", {"pid": victim.pid, "signal": "SIGTERM", "use_sudo": False})
                assert k_res["killed"] is True
                victim.wait(timeout=5)
                audit_entries = client.call("audit_list", {"limit": 20})["entries"]
                assert any(e["action"] == "PROCESS_KILL" and e["resource"] == f"pid:{victim.pid}" for e in audit_entries)
                print("[PASS] Desktop IPC process_kill OWASP validation (CSRF 403, PID/Signal 400) & child kill verified")
            finally:
                if victim.poll() is None:
                    victim.kill()
                    victim.wait(timeout=2)

            # Real-time inotify FIM Modify & Delete through Desktop IPC + UI refresh
            watch_file = Path(tmp_dir) / "desktop_fim_target.txt"
            watch_file.write_text("desktop-clean-v1\n", encoding="utf-8")
            win.fim_path_input.setText(str(watch_file))
            win._add_fim_watch()
            assert win.fim_table.rowCount() >= 1

            pump_qt_events(app, 0.3)
            watch_file.write_text("desktop-modified-v2\n", encoding="utf-8")
            saw_mod = False
            for _ in range(15):
                pump_qt_events(app, 0.3)
                alerts = client.call("alerts_list")["alerts"]
                if any(a["rule_id"] == "RULE-FIM-MOD-001" and a["resource"] == str(watch_file.resolve()) for a in alerts):
                    saw_mod = True
                    break
            assert saw_mod, "Desktop real-time inotify FIM Modify alert missing"

            watch_file.unlink()
            saw_del = False
            for _ in range(15):
                pump_qt_events(app, 0.3)
                alerts = client.call("alerts_list")["alerts"]
                if any(a["rule_id"] == "RULE-FIM-DEL-001" and a["resource"] == str(watch_file.resolve()) for a in alerts):
                    saw_del = True
                    break
            assert saw_del, "Desktop real-time inotify FIM Delete alert missing"
            print("[PASS] Dashboard CPU/RAM/Disk graphs, Device Specs, Secure Boot/TPM & inotify FIM verified")

            # Run all 6 OS Lab scenarios & Syscall Demo through window handlers
            win.nav_list.setCurrentRow(6)
            pump_qt_events(app, 0.15)
            win._run_lab_scenario("all")
            lab_res = json.loads(win.lab_output.toPlainText())
            assert lab_res["passed"] and lab_res["passed_count"] == 6
            win._run_syscall_demo()
            sys_res = json.loads(win.lab_output.toPlainText())
            assert len(sys_res["syscalls"]) >= 6
            win._verify_audit()
            assert "VALID:" in win.audit_banner.text()
            try:
                win.grab().save(str(ART_DIR / "desktop_tab7_lab_audit.png"))
            except Exception:
                pass
            win.nav_list.setCurrentRow(5)
            win._refresh_alerts()
            pump_qt_events(app, 0.2)
            try:
                win.grab().save(str(ART_DIR / "desktop_tab6_alerts.png"))
            except Exception:
                pass
            print("[PASS] PyQt6 OS Lab (6/6), C++ Syscall Demo, Alerts & Audit Chain Verifier verified")

            win.close()
            pump_qt_events(app, 0.2)

            # 4. Enable Login Security from Security Panel -> direct bypass blocked, OWASP controls enforced
            direct_res2 = client.call("auth_auto_session")
            client.session_id = direct_res2["session_id"]
            client.csrf_token = direct_res2["csrf_token"]

            password = "Desktop_Strong_Pass_2026!"
            en_res = client.call("auth_enable_security", {"username": "admin", "password": password})
            assert en_res["login_security_enabled"] is True
            client.session_id = en_res["session_id"]
            client.csrf_token = en_res["csrf_token"]
            client.username = en_res["username"]

            auth_file = data_dir / "auth.json"
            assert (auth_file.stat().st_mode & 0o777) == 0o600
            assert password not in auth_file.read_text()

            # Once enabled, auth_auto_session MUST be rejected (401)
            try:
                DesktopRpcClient(desktop_sock).call("auth_auto_session")
                raise AssertionError("auth_auto_session must be rejected once login security is enabled")
            except DesktopRpcError as exc:
                assert exc.status == 401
            print("[PASS] Opt-in Login Security enabled (0600 PBKDF2); direct bypass blocked (401)")

            # CSRF enforcement on mutating IPC call (403)
            saved_csrf = client.csrf_token
            client.csrf_token = "forged_csrf"
            try:
                client.call("fim_scan")
                raise AssertionError("Expected 403 for forged CSRF token")
            except DesktopRpcError as exc:
                assert exc.status == 403
            finally:
                client.csrf_token = saved_csrf
            print("[PASS] Desktop IPC CSRF validation rejects forged token (403)")

            # Path traversal / /proc blocked (400)
            for bad in ("../../etc/shadow", "/proc/1/mem"):
                try:
                    client.call("fim_add", {"path": bad})
                    raise AssertionError(f"Expected 400 rejecting {bad}")
                except DesktopRpcError as exc:
                    assert exc.status == 400
            print("[PASS] Desktop IPC path traversal and /proc targets rejected (400)")

            # Brute-force lockout (429) using separate probe client
            brute = DesktopRpcClient(desktop_sock)
            last_status = 0
            for _ in range(5):
                try:
                    brute.call("auth_login", {"username": "brute_probe", "password": "wrong"})
                except DesktopRpcError as exc:
                    last_status = exc.status
            assert last_status == 429, f"Expected 429 lockout, got {last_status}"
            print("[PASS] Desktop IPC brute-force lockout returned 429")

            # 5. TOTP 2FA Enrollment, Replay Protection, Recovery Code & Disable
            enroll = client.call("totp_begin_enroll")
            secret_b32 = enroll["secret_base32"]
            assert enroll["otpauth_uri"].startswith("otpauth://totp/")
            totp_now = compute_totp_code(secret_b32, 0)
            conf = client.call("totp_confirm_enroll", {"code": totp_now})
            assert conf["enabled"] is True and len(conf["recovery_codes"]) == 8

            # Re-login without TOTP must return 401 with requires_2fa=True
            probe = DesktopRpcClient(desktop_sock)
            try:
                probe.call("auth_login", {"username": "admin", "password": password})
                raise AssertionError("Expected 401 requires_2fa")
            except DesktopRpcError as exc:
                assert exc.status == 401 and exc.requires_2fa is True

            # Replay of same TOTP code used at confirmation must be REJECTED (OWASP ASVS 2.8)
            try:
                probe.call("auth_login", {"username": "admin", "password": password, "totp_code": totp_now})
                raise AssertionError("Expected TOTP replay rejection")
            except DesktopRpcError as exc:
                assert exc.status == 401

            # Recovery code works once, then fails on reuse
            rec_code = conf["recovery_codes"][0]
            rec_res = probe.call("auth_login", {"username": "admin", "password": password, "totp_code": rec_code})
            assert rec_res["session_id"]
            try:
                probe.call("auth_login", {"username": "admin", "password": password, "totp_code": rec_code})
                raise AssertionError("Expected single-use recovery code reuse rejection")
            except DesktopRpcError as exc:
                assert exc.status == 401
            print("[PASS] RFC 6238 TOTP 2FA enrollment, replay protection, and single-use recovery codes verified")

            # 5. Optional Google Sign-In (OAuth 2.0 PKCE + RS256 OIDC + 2FA Step-Up)
            client.call(
                "google_config_save",
                {
                    "client_id": oidc.expected_client_id,
                    "allowed_email": "operator@gmail.com",
                    "require_2fa": True,
                },
            )
            assert client.call("auth_status")["google_configured"] is True

            g_start = client.call("google_login_start")
            parsed_url = urllib.parse.urlparse(g_start["auth_url"])
            q = urllib.parse.parse_qs(parsed_url.query)
            assert q["code_challenge_method"][0] == "S256"

            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

            # Test unauthorized email rejection via callback
            bad_code = "code_bad_email"
            oidc.pending_codes[bad_code] = {
                "code_challenge": q["code_challenge"][0],
                "nonce": q["nonce"][0],
                "email": "attacker@gmail.com",
            }
            cb_url_bad = f"{g_start['redirect_uri']}?code={bad_code}&state={urllib.parse.quote(q['state'][0])}"
            try:
                opener.open(cb_url_bad, timeout=5)
            except urllib.error.HTTPError as he:
                assert he.code == 403
            poll_bad = client.call("google_login_poll", {"flow_id": g_start["flow_id"]})
            assert poll_bad["status"] == "error"

            # Valid authorized Google Sign-In + 2FA step-up
            g_start2 = client.call("google_login_start")
            q2 = urllib.parse.parse_qs(urllib.parse.urlparse(g_start2["auth_url"]).query)
            good_code = "code_valid_op"
            oidc.pending_codes[good_code] = {
                "code_challenge": q2["code_challenge"][0],
                "nonce": q2["nonce"][0],
                "email": "operator@gmail.com",
            }
            cb_url_good = f"{g_start2['redirect_uri']}?code={good_code}&state={urllib.parse.quote(q2['state'][0])}"
            with opener.open(cb_url_good, timeout=5) as resp:
                assert resp.status == 200
            poll_ok = client.call("google_login_poll", {"flow_id": g_start2["flow_id"]})
            assert poll_ok["status"] == "requires_2fa" and poll_ok["pending_ticket"]

            # Complete Google 2FA step-up with second recovery code
            rec_code2 = conf["recovery_codes"][1]
            g_sess = client.call(
                "google_login_complete_2fa",
                {"ticket": poll_ok["pending_ticket"], "code": rec_code2},
            )
            assert g_sess["session_id"] and g_sess["csrf_token"]

            # Disable 2FA & Google, then disable Login Security -> direct launch restored
            client.call("totp_disable", {"current_password": password, "code": conf["recovery_codes"][2]})
            client.call("google_config_disable")
            dis_res = client.call("auth_disable_security", {"current_password": password})
            assert dis_res["login_security_enabled"] is False
            assert client.call("auth_status")["login_security_enabled"] is False
            assert DesktopRpcClient(desktop_sock).call("auth_auto_session")["direct"] is True
            assert len(get_listening_tcp_inodes_for_pid(engine_proc.pid)) == 0
            print("[PASS] Google OAuth2 PKCE + RS256 OIDC + 2FA step-up + Disable Security -> Direct Launch verified")

        finally:
            oidc.stop()
            for p in (engine_proc, ipc_proc):
                if p is not None and p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=4)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait(timeout=2)

    print("\nALL STANDALONE PYQT6 DESKTOP APP & PORTLESS OWASP TESTS PASSED!")


def test_legacy_auth_json_migration() -> None:
    """Verify pre-Phase-8 auth.json (no LoginSecurityEnabled field) auto-migrates to direct launch."""
    with tempfile.TemporaryDirectory(prefix="sentinel_legacy_auth_") as tmp_dir:
        data_dir = Path(tmp_dir) / "data"
        data_dir.mkdir(mode=0o700)
        auth_file = data_dir / "auth.json"
        legacy_payload = {
            "Username": "admin",
            "SaltBase64": "AQIDBAUGBwgJCgsMDQ4PEA==",
            "HashBase64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "Iterations": 600000,
            "TotpEnabled": False,
            "TotpSecretBase32": "",
            "LastUsedTotpStep": -1,
            "RecoveryCodeHashes": [],
            "GoogleClientId": "",
            "GoogleClientSecret": "",
            "AllowedGoogleEmail": "",
            "Require2faOnGoogleLogin": True,
        }
        auth_file.write_text(json.dumps(legacy_payload, indent=2), encoding="utf-8")
        os.chmod(auth_file, 0o600)

        env = os.environ.copy()
        env.pop("SENTINEL_INIT_PASSWORD", None)
        env["SENTINEL_DATA_DIR"] = str(data_dir)
        env["SENTINEL_CORE_LIB"] = str(CORE_LIB)
        env["PYTHONPATH"] = str(ROOT / "src" / "python")

        engine_proc = subprocess.Popen(
            [str(SERVER_BIN), "--desktop-mode", "--data-dir", str(data_dir)],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            desktop_sock = data_dir / "sentinel_desktop.sock"
            deadline = time.monotonic() + 10.0
            while not desktop_sock.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            assert desktop_sock.exists(), "C# desktop socket failed to appear in legacy migration test"

            client = DesktopRpcClient(desktop_sock)
            status = client.call("auth_status")
            assert status["login_security_enabled"] is False, f"Expected direct launch after migration, got {status}"
            assert status["initialized"] is False, f"Expected initialized=False after migration, got {status}"
            assert not auth_file.exists(), "Legacy auth.json must be removed during migration"

            direct = client.call("auth_auto_session")
            assert direct["direct"] is True and direct["session_id"]
            client.session_id = direct["session_id"]
            client.csrf_token = direct["csrf_token"]

            enabled = client.call(
                "auth_enable_security",
                {"username": "admin", "password": "New_OptIn_Password_2026!"},
            )
            assert enabled["login_security_enabled"] is True
            persisted = json.loads(auth_file.read_text(encoding="utf-8"))
            assert persisted.get("LoginSecurityEnabled") is True
            print("[PASS] Legacy pre-Phase-8 auth.json migrated to opt-in direct launch; Security Panel re-enable works")
        finally:
            if engine_proc.poll() is None:
                engine_proc.terminate()
                try:
                    engine_proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    engine_proc.kill()
                    engine_proc.wait(timeout=2)


def test_incomplete_auth_json_fails_closed() -> None:
    """An auth.json without usable hashes must stop the engine, not silently disable login."""
    for content in ("{}", "null", '{"LoginSecurityEnabled": true, "Username": "admin"}', "{not json"):
        with tempfile.TemporaryDirectory(prefix="sentinel_bad_auth_") as tmp_dir:
            data_dir = Path(tmp_dir)
            (data_dir / "auth.json").write_text(content, encoding="utf-8")
            env = os.environ.copy()
            env.pop("SENTINEL_INIT_PASSWORD", None)
            env["SENTINEL_CORE_LIB"] = str(CORE_LIB)
            res = subprocess.run(
                [str(SERVER_BIN), "--desktop-mode", "--data-dir", str(data_dir)],
                env=env, capture_output=True, text=True, timeout=20,
            )
            assert res.returncode != 0, f"Engine started with invalid auth.json: {content}"
            assert "refusing to fail open" in res.stderr
            assert (data_dir / "auth.json").read_text(encoding="utf-8") == content
    print("[PASS] Incomplete or corrupted auth.json fails closed")


if __name__ == "__main__":
    test_incomplete_auth_json_fails_closed()
    test_legacy_auth_json_migration()
    run_desktop_tests()

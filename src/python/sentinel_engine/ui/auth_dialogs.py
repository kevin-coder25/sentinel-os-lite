"""Authentication, opt-in security panel, TOTP 2FA, and Google Sign-In dialogs."""

from __future__ import annotations

from typing import Any

from PyQt6.QtCore import Qt, QUrl, pyqtSignal
from PyQt6.QtGui import QDesktopServices, QFont
from PyQt6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from .ipc_client import DesktopRpcClient, DesktopRpcError, GooglePollWorker
from .theme import find_app_icon, make_mono_font


class SecuritySettingsDialog(QDialog):
    """In-App Security Panel: Opt-In Login/Password, 2FA Authenticator App, and Google Sign-In."""

    security_changed = pyqtSignal()

    def __init__(self, client: DesktopRpcClient, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.client = client
        self.setWindowTitle("SentinelOS Lite — Security Panel (Login Lock, 2FA & Google Sign-In)")
        self.setWindowIcon(find_app_icon())
        self.resize(620, 560)

        root = QVBoxLayout(self)
        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_password_tab(), "Login && Password")
        self.tabs.addTab(self._build_2fa_tab(), "2FA / Authenticator App")
        self.tabs.addTab(self._build_google_tab(), "Google Account Sign-In")
        root.addWidget(self.tabs, 1)

        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.accept)
        root.addWidget(close_btn, alignment=Qt.AlignmentFlag.AlignRight)

        self._refresh_security_state()

    def _build_password_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setSpacing(10)

        hdr = QHBoxLayout()
        hdr.addWidget(QLabel("Startup Sign-In Protection:"))
        self.login_sec_badge = QLabel("DISABLED (Direct Launch)")
        self.login_sec_badge.setObjectName("PillWarn")
        hdr.addWidget(self.login_sec_badge)
        hdr.addStretch(1)
        layout.addLayout(hdr)

        self.enable_login_box = QFrame()
        self.enable_login_box.setObjectName("PanelCard")
        ev = QVBoxLayout(self.enable_login_box)
        ev_note = QLabel(
            "Currently the app opens directly without a login screen. Enable Login Security below to require a password "
            "(and optionally 2FA / Google Sign-In) whenever SentinelOS Lite launches."
        )
        ev_note.setWordWrap(True)
        ev_note.setObjectName("MutedLabel")
        ev.addWidget(ev_note)

        ev.addWidget(QLabel("Operator Username"))
        self.enable_user_input = QLineEdit("admin")
        ev.addWidget(self.enable_user_input)

        ev.addWidget(QLabel("New Password (minimum 10 characters)"))
        self.enable_pw_input = QLineEdit()
        self.enable_pw_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.enable_pw_input.setPlaceholderText("Enter strong password")
        ev.addWidget(self.enable_pw_input)

        ev.addWidget(QLabel("Confirm Password"))
        self.enable_pw_confirm = QLineEdit()
        self.enable_pw_confirm.setEchoMode(QLineEdit.EchoMode.Password)
        self.enable_pw_confirm.setPlaceholderText("Re-enter password")
        ev.addWidget(self.enable_pw_confirm)

        show_en_chk = QCheckBox("Show passwords")
        show_en_chk.toggled.connect(
            lambda ch: (
                self.enable_pw_input.setEchoMode(QLineEdit.EchoMode.Normal if ch else QLineEdit.EchoMode.Password),
                self.enable_pw_confirm.setEchoMode(QLineEdit.EchoMode.Normal if ch else QLineEdit.EchoMode.Password),
            )
        )
        ev.addWidget(show_en_chk)

        en_btn = QPushButton("Enable Login Security")
        en_btn.setObjectName("PrimaryBtn")
        en_btn.clicked.connect(self._enable_login_security)
        ev.addWidget(en_btn)
        layout.addWidget(self.enable_login_box)

        self.manage_login_box = QFrame()
        self.manage_login_box.setObjectName("PanelCard")
        mv = QVBoxLayout(self.manage_login_box)

        mv.addWidget(QLabel("Change Operator Password"))
        self.cur_input = QLineEdit()
        self.cur_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.cur_input.setPlaceholderText("Current password")
        self.new_input = QLineEdit()
        self.new_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.new_input.setPlaceholderText("New password (min 10 chars)")
        self.confirm_input = QLineEdit()
        self.confirm_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.confirm_input.setPlaceholderText("Confirm new password")
        self.pw_err_label = QLabel("")
        self.pw_err_label.setStyleSheet("color: #FCA5A5; font-weight: 600;")
        self.pw_err_label.hide()

        mv.addWidget(self.cur_input)
        mv.addWidget(self.new_input)
        mv.addWidget(self.confirm_input)
        mv.addWidget(self.pw_err_label)
        save_btn = QPushButton("Update Password")
        save_btn.setObjectName("PrimaryBtn")
        save_btn.clicked.connect(self._submit_password)
        mv.addWidget(save_btn)

        mv.addWidget(QLabel("Disable Login Security (Returns App to Direct Launch)"))
        self.dis_sec_pw = QLineEdit()
        self.dis_sec_pw.setEchoMode(QLineEdit.EchoMode.Password)
        self.dis_sec_pw.setPlaceholderText("Current password")
        self.dis_sec_code = QLineEdit()
        self.dis_sec_code.setPlaceholderText("2FA / recovery code (required if 2FA is enabled)")
        dis_sec_btn = QPushButton("Disable Login Security")
        dis_sec_btn.setObjectName("DangerBtn")
        dis_sec_btn.clicked.connect(self._disable_login_security)
        mv.addWidget(self.dis_sec_pw)
        mv.addWidget(self.dis_sec_code)
        mv.addWidget(dis_sec_btn)

        layout.addWidget(self.manage_login_box)
        layout.addStretch(1)
        return w

    def _build_2fa_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setSpacing(10)

        hdr = QHBoxLayout()
        hdr.addWidget(QLabel("Authenticator App 2FA (RFC 6238 TOTP):"))
        self.totp_badge = QLabel("DISABLED")
        self.totp_badge.setObjectName("PillWarn")
        hdr.addWidget(self.totp_badge)
        hdr.addStretch(1)
        layout.addLayout(hdr)

        self.totp_prereq_label = QLabel(
            "Enable Login Security on the 'Login & Password' tab first to set up an Authenticator App (2FA)."
        )
        self.totp_prereq_label.setWordWrap(True)
        self.totp_prereq_label.setObjectName("MutedLabel")
        layout.addWidget(self.totp_prereq_label)

        self.enroll_box = QFrame()
        self.enroll_box.setObjectName("PanelCard")
        ev = QVBoxLayout(self.enroll_box)
        gen_btn = QPushButton("Generate 2FA Secret")
        gen_btn.setObjectName("PrimaryBtn")
        gen_btn.clicked.connect(self._begin_2fa_enroll)
        ev.addWidget(gen_btn)

        ev.addWidget(QLabel("Secret Key (Base32) / Authenticator URI (otpauth://):"))
        self.totp_secret_view = QPlainTextEdit()
        self.totp_secret_view.setReadOnly(True)
        self.totp_secret_view.setMaximumHeight(85)
        self.totp_secret_view.setFont(make_mono_font(9))
        self.totp_secret_view.setPlaceholderText("Click 'Generate 2FA Secret' to begin setup...")
        ev.addWidget(self.totp_secret_view)

        conf_row = QHBoxLayout()
        self.totp_verify_input = QLineEdit()
        self.totp_verify_input.setPlaceholderText("Enter 6-digit code from Authenticator app")
        conf_btn = QPushButton("Verify && Enable 2FA")
        conf_btn.setObjectName("PrimaryBtn")
        conf_btn.clicked.connect(self._confirm_2fa_enroll)
        conf_row.addWidget(self.totp_verify_input, 1)
        conf_row.addWidget(conf_btn)
        ev.addLayout(conf_row)

        self.recovery_view = QPlainTextEdit()
        self.recovery_view.setReadOnly(True)
        self.recovery_view.setMaximumHeight(110)
        self.recovery_view.setFont(make_mono_font(9))
        self.recovery_view.hide()
        ev.addWidget(self.recovery_view)
        layout.addWidget(self.enroll_box)

        self.disable_box = QFrame()
        self.disable_box.setObjectName("PanelCard")
        dv = QVBoxLayout(self.disable_box)
        dv.addWidget(QLabel("Disable 2FA (Requires Current Password + Active 2FA/Recovery Code):"))
        self.disable_pw_input = QLineEdit()
        self.disable_pw_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.disable_pw_input.setPlaceholderText("Current password")
        self.disable_code_input = QLineEdit()
        self.disable_code_input.setPlaceholderText("6-digit TOTP or XXXX-XXXX recovery code")
        dis_btn = QPushButton("Disable 2FA")
        dis_btn.setObjectName("DangerBtn")
        dis_btn.clicked.connect(self._disable_2fa)
        dv.addWidget(self.disable_pw_input)
        dv.addWidget(self.disable_code_input)
        dv.addWidget(dis_btn)
        layout.addWidget(self.disable_box)
        layout.addStretch(1)
        return w

    def _build_google_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setSpacing(9)

        self.google_prereq_label = QLabel(
            "Enable Login Security on the 'Login & Password' tab first to configure Google Account Sign-In."
        )
        self.google_prereq_label.setWordWrap(True)
        self.google_prereq_label.setObjectName("MutedLabel")
        layout.addWidget(self.google_prereq_label)

        self.google_form_box = QFrame()
        self.google_form_box.setObjectName("PanelCard")
        gv = QVBoxLayout(self.google_form_box)

        note = QLabel(
            "Optional OAuth 2.0 PKCE + OIDC RS256 Google Sign-In. Create a Desktop App OAuth Client ID in "
            "Google Cloud Console (uses ephemeral 127.0.0.1 loopback callback)."
        )
        note.setWordWrap(True)
        note.setObjectName("MutedLabel")
        gv.addWidget(note)

        gv.addWidget(QLabel("Google OAuth Client ID"))
        self.g_client_id = QLineEdit()
        self.g_client_id.setPlaceholderText("e.g. 1234567890-abc.apps.googleusercontent.com")
        gv.addWidget(self.g_client_id)

        gv.addWidget(QLabel("Google Client Secret (Optional for Desktop OAuth clients)"))
        self.g_client_secret = QLineEdit()
        self.g_client_secret.setEchoMode(QLineEdit.EchoMode.Password)
        self.g_client_secret.setPlaceholderText("Leave blank to keep existing or omit for PKCE-only")
        gv.addWidget(self.g_client_secret)

        gv.addWidget(QLabel("Authorized Google Email (Strict Allowlist)"))
        self.g_email = QLineEdit()
        self.g_email.setPlaceholderText("you@gmail.com")
        gv.addWidget(self.g_email)

        self.g_req_2fa = QCheckBox("Require 2FA code after Google Sign-In (when 2FA is enabled)")
        self.g_req_2fa.setChecked(True)
        gv.addWidget(self.g_req_2fa)

        btns = QHBoxLayout()
        save_btn = QPushButton("Save Google Sign-In Settings")
        save_btn.setObjectName("PrimaryBtn")
        save_btn.clicked.connect(self._save_google)
        dis_btn = QPushButton("Disable Google Sign-In")
        dis_btn.setObjectName("DangerBtn")
        dis_btn.clicked.connect(self._disable_google)
        btns.addWidget(save_btn)
        btns.addWidget(dis_btn)
        gv.addLayout(btns)
        layout.addWidget(self.google_form_box)
        layout.addStretch(1)
        return w

    def _refresh_security_state(self) -> None:
        try:
            st = self.client.call("auth_status")
            sec_on = bool(st.get("login_security_enabled", False))
            totp_on = bool(st.get("totp_enabled", False))
            rem = int(st.get("recovery_codes_remaining", 0))

            if sec_on:
                self.login_sec_badge.setText(f"ENABLED ({st.get('username', 'admin')})")
                self.login_sec_badge.setObjectName("PillOk")
            else:
                self.login_sec_badge.setText("DISABLED (Direct Launch)")
                self.login_sec_badge.setObjectName("PillWarn")
            self.login_sec_badge.style().unpolish(self.login_sec_badge)
            self.login_sec_badge.style().polish(self.login_sec_badge)

            self.enable_login_box.setVisible(not sec_on)
            self.manage_login_box.setVisible(sec_on)
            self.dis_sec_code.setVisible(totp_on)

            self.totp_prereq_label.setVisible(not sec_on)
            if not sec_on:
                self.totp_badge.setText("REQUIRES LOGIN SECURITY")
                self.totp_badge.setObjectName("PillWarn")
                self.enroll_box.setVisible(False)
                self.disable_box.setVisible(False)
            elif totp_on:
                self.totp_badge.setText(f"ENABLED ({rem} recovery codes left)")
                self.totp_badge.setObjectName("PillOk")
                self.enroll_box.setVisible(False)
                self.disable_box.setVisible(True)
            else:
                self.totp_badge.setText("DISABLED")
                self.totp_badge.setObjectName("PillWarn")
                self.enroll_box.setVisible(True)
                self.disable_box.setVisible(False)
            self.totp_badge.style().unpolish(self.totp_badge)
            self.totp_badge.style().polish(self.totp_badge)

            self.google_prereq_label.setVisible(not sec_on)
            self.google_form_box.setVisible(sec_on)
            if sec_on:
                g = self.client.call("google_config_get")
                self.g_client_id.setText(str(g.get("client_id", "")))
                self.g_email.setText(str(g.get("allowed_email", "")))
                self.g_req_2fa.setChecked(bool(g.get("require_2fa", True)))
        except Exception:
            pass

    def _enable_login_security(self) -> None:
        user = self.enable_user_input.text().strip()
        pw = self.enable_pw_input.text()
        if pw != self.enable_pw_confirm.text():
            QMessageBox.warning(self, "Mismatch", "Passwords do not match.")
            return
        try:
            res = self.client.call("auth_enable_security", {"username": user, "password": pw})
            self.client.session_id = res["session_id"]
            self.client.csrf_token = res["csrf_token"]
            self.client.username = res["username"]
            self.enable_pw_input.clear()
            self.enable_pw_confirm.clear()
            QMessageBox.information(
                self,
                "Login Security Enabled",
                "Sign-in protection is now enabled. You can also configure 2FA or Google Sign-In on the next tabs.",
            )
            self._refresh_security_state()
            self.security_changed.emit()
        except Exception as exc:
            QMessageBox.warning(self, "Enable Security Failed", str(exc))

    def _disable_login_security(self) -> None:
        try:
            res = self.client.call(
                "auth_disable_security",
                {"current_password": self.dis_sec_pw.text(), "code": self.dis_sec_code.text().strip()},
            )
            self.client.session_id = res["session_id"]
            self.client.csrf_token = res["csrf_token"]
            self.client.username = res["username"]
            self.dis_sec_pw.clear()
            self.dis_sec_code.clear()
            QMessageBox.information(
                self,
                "Login Security Disabled",
                "Login security, 2FA, and Google Sign-In were cleared. The app will now open directly on launch.",
            )
            self._refresh_security_state()
            self.security_changed.emit()
        except Exception as exc:
            QMessageBox.warning(self, "Disable Security Failed", str(exc))

    def _submit_password(self) -> None:
        self.pw_err_label.hide()
        if self.new_input.text() != self.confirm_input.text():
            self.pw_err_label.setText("New passwords do not match.")
            self.pw_err_label.show()
            return
        try:
            self.client.call(
                "auth_change_password",
                {"current_password": self.cur_input.text(), "new_password": self.new_input.text()},
            )
            self.cur_input.clear()
            self.new_input.clear()
            self.confirm_input.clear()
            QMessageBox.information(self, "Password Updated", "Operator password updated securely.")
        except Exception as exc:
            self.pw_err_label.setText(str(exc))
            self.pw_err_label.show()

    def _begin_2fa_enroll(self) -> None:
        try:
            res = self.client.call("totp_begin_enroll")
            self.totp_secret_view.setPlainText(
                f"Base32 Secret: {res['secret_base32']}\n\nOTPAuth URI:\n{res['otpauth_uri']}"
            )
        except Exception as exc:
            QMessageBox.warning(self, "2FA Enrollment Error", str(exc))

    def _confirm_2fa_enroll(self) -> None:
        try:
            res = self.client.call("totp_confirm_enroll", {"code": self.totp_verify_input.text().strip()})
            codes = res.get("recovery_codes") or []
            self.recovery_view.setPlainText(
                "SAVE THESE ONE-TIME RECOVERY CODES SAFELY:\n" + "  ".join(codes)
            )
            self.recovery_view.show()
            self.totp_verify_input.clear()
            QMessageBox.information(
                self,
                "2FA Enabled",
                "Two-Factor Authentication is now enabled.\nSave your recovery codes shown below!",
            )
            self._refresh_security_state()
            self.security_changed.emit()
        except Exception as exc:
            QMessageBox.warning(self, "2FA Verification Failed", str(exc))

    def _disable_2fa(self) -> None:
        try:
            self.client.call(
                "totp_disable",
                {
                    "current_password": self.disable_pw_input.text(),
                    "code": self.disable_code_input.text().strip(),
                },
            )
            self.disable_pw_input.clear()
            self.disable_code_input.clear()
            QMessageBox.information(self, "2FA Disabled", "Two-Factor Authentication has been disabled.")
            self._refresh_security_state()
            self.security_changed.emit()
        except Exception as exc:
            QMessageBox.warning(self, "Disable 2FA Failed", str(exc))

    def _save_google(self) -> None:
        try:
            secret = self.g_client_secret.text()
            payload: dict[str, Any] = {
                "client_id": self.g_client_id.text().strip(),
                "allowed_email": self.g_email.text().strip(),
                "require_2fa": self.g_req_2fa.isChecked(),
            }
            if secret:
                payload["client_secret"] = secret
            self.client.call("google_config_save", payload)
            self.g_client_secret.clear()
            QMessageBox.information(self, "Google Sign-In Saved", "Google OAuth Sign-In settings saved.")
            self._refresh_security_state()
            self.security_changed.emit()
        except Exception as exc:
            QMessageBox.warning(self, "Google Settings Error", str(exc))

    def _disable_google(self) -> None:
        try:
            self.client.call("google_config_disable")
            self.g_client_id.clear()
            self.g_client_secret.clear()
            self.g_email.clear()
            QMessageBox.information(self, "Google Sign-In Disabled", "Google Sign-In configuration cleared.")
            self._refresh_security_state()
            self.security_changed.emit()
        except Exception as exc:
            QMessageBox.warning(self, "Error", str(exc))


class AuthDialog(QDialog):
    """First-run PBKDF2 password setup or operator login dialog (with 2FA & optional Google Sign-In)."""

    def __init__(self, client: DesktopRpcClient, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.client = client
        status = self.client.call("auth_status")
        self.is_setup = not bool(status.get("initialized", False))
        self.totp_enabled = bool(status.get("totp_enabled", False))
        self.google_configured = bool(status.get("google_configured", False))
        self.pending_google_ticket: str | None = None
        self.google_worker: GooglePollWorker | None = None
        default_user = str(status.get("username") or "admin")

        self.setWindowTitle(
            "SentinelOS Lite — First-Time Operator Setup"
            if self.is_setup
            else "SentinelOS Lite — Operator Authentication"
        )
        self.setWindowIcon(find_app_icon())
        self.setMinimumWidth(480)

        layout = QVBoxLayout(self)
        layout.setSpacing(10)
        layout.setContentsMargins(26, 24, 26, 22)

        title = QLabel(
            "First-Time Setup — Create Operator Password"
            if self.is_setup
            else "SentinelOS Lite"
        )
        title.setObjectName("TitleLabel")
        subtitle = QLabel(
            "No password is set yet on this system. Choose an operator password (stored locally as a 0600 PBKDF2-SHA256 hash)."
            if self.is_setup
            else "Linux Process Security & File Integrity Monitor"
        )
        subtitle.setObjectName("MutedLabel")
        subtitle.setWordWrap(True)
        layout.addWidget(title)
        layout.addWidget(subtitle)

        layout.addWidget(QLabel("Username"))
        self.user_input = QLineEdit(default_user)
        layout.addWidget(self.user_input)

        layout.addWidget(QLabel("Password (minimum 10 characters)" if self.is_setup else "Password"))
        self.pass_input = QLineEdit()
        self.pass_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.pass_input.setPlaceholderText("Enter a strong password")
        layout.addWidget(self.pass_input)

        self.confirm_input: QLineEdit | None = None
        self.strength_label: QLabel | None = None
        if self.is_setup:
            layout.addWidget(QLabel("Confirm Password"))
            self.confirm_input = QLineEdit()
            self.confirm_input.setEchoMode(QLineEdit.EchoMode.Password)
            self.confirm_input.setPlaceholderText("Re-enter password")
            layout.addWidget(self.confirm_input)

            self.strength_label = QLabel("Length: 0 / 10 minimum characters")
            self.strength_label.setObjectName("MutedLabel")
            layout.addWidget(self.strength_label)
            self.pass_input.textChanged.connect(self._update_length_hint)

        self.totp_label = QLabel("2FA / Recovery Code")
        self.totp_input = QLineEdit()
        self.totp_input.setPlaceholderText("6-digit Authenticator code or XXXX-XXXX")
        self.totp_label.setVisible(not self.is_setup and self.totp_enabled)
        self.totp_input.setVisible(not self.is_setup and self.totp_enabled)
        layout.addWidget(self.totp_label)
        layout.addWidget(self.totp_input)

        self.show_pw_chk = QCheckBox("Show password" + ("s" if self.is_setup else ""))
        self.show_pw_chk.toggled.connect(self._toggle_password_visibility)
        layout.addWidget(self.show_pw_chk)

        self.err_label = QLabel("")
        self.err_label.setWordWrap(True)
        self.err_label.setStyleSheet("color: #FCA5A5; font-weight: 600;")
        self.err_label.hide()
        layout.addWidget(self.err_label)

        submit_btn = QPushButton("Create Operator Account && Launch" if self.is_setup else "Unlock SentinelOS Lite")
        submit_btn.setObjectName("PrimaryBtn")
        submit_btn.setDefault(True)
        submit_btn.clicked.connect(self._submit)
        layout.addWidget(submit_btn)

        if not self.is_setup and self.google_configured:
            self.google_btn = QPushButton("Sign in with Google")
            self.google_btn.clicked.connect(self._start_google_login)
            layout.addWidget(self.google_btn)
        else:
            self.google_btn = None

        footer_text = (
            "Standalone Desktop App · 0 Open TCP Ports · 0600 Unix IPC · PBKDF2-SHA256"
            if self.is_setup
            else "Standalone Desktop App · 0 Open TCP Ports · Reset anytime via: sentinel-os --reset-password"
        )
        footer = QLabel(footer_text)
        footer.setObjectName("MutedLabel")
        footer.setWordWrap(True)
        footer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(footer)

    def _toggle_password_visibility(self, checked: bool) -> None:
        mode = QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
        self.pass_input.setEchoMode(mode)
        if self.confirm_input is not None:
            self.confirm_input.setEchoMode(mode)

    def _update_length_hint(self, text: str) -> None:
        if self.strength_label is None:
            return
        n = len(text)
        if n >= 10:
            self.strength_label.setText(f"Length: {n} characters (meets 10-char minimum)")
            self.strength_label.setStyleSheet("color: #4ADE80; font-size: 12px; font-weight: 600;")
        else:
            self.strength_label.setText(f"Length: {n} / 10 minimum characters")
            self.strength_label.setStyleSheet("color: #94A3B8; font-size: 12px;")

    def _finish_auth(self, res: dict[str, Any]) -> None:
        self.client.session_id = res["session_id"]
        self.client.csrf_token = res["csrf_token"]
        self.client.username = res["username"]
        self.pass_input.clear()
        self.totp_input.clear()
        self.accept()

    def _submit(self) -> None:
        self.err_label.hide()
        if self.pending_google_ticket:
            try:
                res = self.client.call(
                    "google_login_complete_2fa",
                    {"ticket": self.pending_google_ticket, "code": self.totp_input.text().strip()},
                )
                self._finish_auth(res)
            except Exception as exc:
                self.err_label.setText(str(exc))
                self.err_label.show()
            return

        username = self.user_input.text().strip()
        password = self.pass_input.text()
        if self.is_setup and self.confirm_input is not None:
            if password != self.confirm_input.text():
                self.err_label.setText("Passwords do not match.")
                self.err_label.show()
                return
            payload: dict[str, Any] = {"username": username, "password": password}
            method = "auth_setup"
        else:
            payload = {"username": username, "password": password}
            totp_code = self.totp_input.text().strip()
            if totp_code:
                payload["totp_code"] = totp_code
            method = "auth_login"

        try:
            res = self.client.call(method, payload)
            self._finish_auth(res)
        except DesktopRpcError as exc:
            if exc.requires_2fa:
                self.totp_label.setVisible(True)
                self.totp_input.setVisible(True)
                self.totp_input.setFocus()
            self.err_label.setText(str(exc))
            self.err_label.show()
        except Exception as exc:
            self.err_label.setText(str(exc))
            self.err_label.show()

    def _start_google_login(self) -> None:
        self.err_label.hide()
        try:
            start = self.client.call("google_login_start")
            if self.google_btn:
                self.google_btn.setEnabled(False)
                self.google_btn.setText("Waiting for Google sign-in in browser...")
            QDesktopServices.openUrl(QUrl(start["auth_url"]))
            self.google_worker = GooglePollWorker(self.client, start["flow_id"], self)
            self.google_worker.finished_result.connect(self._on_google_result)
            self.google_worker.failed.connect(self._on_google_error)
            self.google_worker.start()
        except Exception as exc:
            self._on_google_error(str(exc))

    def _on_google_result(self, res: dict[str, Any]) -> None:
        if self.google_btn:
            self.google_btn.setEnabled(True)
            self.google_btn.setText("Sign in with Google")
        st = res.get("status")
        if st == "authenticated":
            self._finish_auth(res)
        elif st == "requires_2fa":
            self.pending_google_ticket = res.get("pending_ticket")
            self.totp_label.setVisible(True)
            self.totp_input.setVisible(True)
            self.totp_input.setFocus()
            self.err_label.setText("Google account verified. Enter your 2FA code and click Unlock.")
            self.err_label.setStyleSheet("color: #4ADE80; font-weight: 600;")
            self.err_label.show()
        else:
            self._on_google_error(str(res.get("error") or "Google Sign-In failed."))

    def _on_google_error(self, msg: str) -> None:
        if self.google_btn:
            self.google_btn.setEnabled(True)
            self.google_btn.setText("Sign in with Google")
        self.err_label.setStyleSheet("color: #FCA5A5; font-weight: 600;")
        self.err_label.setText(msg)
        self.err_label.show()

    def closeEvent(self, event: Any) -> None:
        if self.google_worker is not None:
            self.google_worker.cancel()
            self.google_worker.wait(1000)
        super().closeEvent(event)

"""Reusable PyQt6 widgets and dialogs for dark-clay telemetry graphs, detail views, and process termination."""

from __future__ import annotations

import json
import os
from typing import Any

from PyQt6.QtCore import QPointF, QRect, QRectF, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFont, QLinearGradient, QPainter, QPainterPath, QPen
from PyQt6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QDialog,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QRadioButton,
    QVBoxLayout,
    QWidget,
)

from .ipc_client import DesktopRpcClient
from .theme import find_app_icon, make_display_font, make_mono_font, make_sans_font


class SparklineWidget(QWidget):
    """Native Qt QPainter dark claymorphic telemetry card with recessed plot well and click-to-inspect."""

    clicked = pyqtSignal()

    def __init__(
        self,
        title: str,
        stroke_hex: str,
        selectable: bool = False,
        auto_scale: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.title = title
        self.stroke_color = QColor(stroke_hex)
        self.selectable = selectable
        self.auto_scale = auto_scale
        self.selected = False
        self._hovered = False
        self._pressed = False
        self.values: list[float] = []
        self.subtitle: str = ""
        self.value_text: str | None = None
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setMinimumHeight(184 if selectable else 118)
        if self.selectable:
            self.setCursor(Qt.CursorShape.PointingHandCursor)

    def set_selected(self, selected: bool) -> None:
        self.selected = selected
        self.update()

    def set_values(self, vals: list[float], subtitle: str = "", value_text: str | None = None) -> None:
        if self.auto_scale:
            self.values = [max(0.0, float(v)) for v in vals[-60:]]
        else:
            self.values = [max(0.0, min(100.0, float(v))) for v in vals[-60:]]
        self.subtitle = subtitle
        self.value_text = value_text
        self.update()

    def enterEvent(self, event: Any) -> None:
        if self.selectable:
            self._hovered = True
            self.update()
        super().enterEvent(event)

    def leaveEvent(self, event: Any) -> None:
        if self.selectable:
            self._hovered = False
            self._pressed = False
            self.update()
        super().leaveEvent(event)

    def mousePressEvent(self, event: Any) -> None:
        if self.selectable and event.button() == Qt.MouseButton.LeftButton:
            self._pressed = True
            self.update()
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseReleaseEvent(self, event: Any) -> None:
        if self.selectable and event.button() == Qt.MouseButton.LeftButton:
            was_pressed = self._pressed
            self._pressed = False
            self.update()
            if was_pressed and self.rect().contains(event.pos()):
                self.clicked.emit()
            event.accept()
            return
        super().mouseReleaseEvent(event)

    def paintEvent(self, _event: Any) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        rect = self.rect()
        dy = 1.5 if (self._pressed and self.selectable) else (-2.0 if (self._hovered and self.selectable) else 0.0)
        card_rect = QRectF(4.0, 4.0 + dy, max(20.0, rect.width() - 8.0), max(20.0, rect.height() - 11.0))
        radius = 18.0

        # Diffused dark clay shadow layers underneath
        for expand_y, alpha in ((5.0, 55), (3.0, 72), (1.5, 90)):
            sh_rect = card_rect.adjusted(-0.5, expand_y, 0.5, expand_y)
            sh_col = QColor("#040A0E")
            sh_col.setAlpha(alpha)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(sh_col)
            painter.drawRoundedRect(sh_rect, radius + 1.0, radius + 1.0)

        # Selection glow halo
        if self.selected:
            glow = QColor(self.stroke_color)
            glow.setAlpha(52)
            painter.setPen(QPen(glow, 5.5))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawRoundedRect(card_rect, radius + 1.0, radius + 1.0)

        # Dark teal-obsidian clay body gradient
        card_grad = QLinearGradient(card_rect.left(), card_rect.top(), card_rect.left(), card_rect.bottom())
        if self.selected:
            card_grad.setColorAt(0.0, QColor("#1A3545"))
            card_grad.setColorAt(1.0, QColor("#11232E"))
        elif self._hovered and self.selectable:
            card_grad.setColorAt(0.0, QColor("#193241"))
            card_grad.setColorAt(1.0, QColor("#10212C"))
        else:
            card_grad.setColorAt(0.0, QColor("#162B38"))
            card_grad.setColorAt(1.0, QColor("#0F1F29"))

        card_path = QPainterPath()
        card_path.addRoundedRect(card_rect, radius, radius)
        painter.fillPath(card_path, card_grad)

        # Inner top-left specular rim & bottom dark clay shade
        painter.save()
        painter.setClipPath(card_path)
        painter.setPen(QPen(QColor("#2B4C61"), 1.6))
        painter.drawLine(
            QPointF(card_rect.left() + 12, card_rect.top() + 1),
            QPointF(card_rect.right() - 12, card_rect.top() + 1),
        )
        painter.setPen(QPen(QColor("#060D12"), 2.2))
        painter.drawLine(
            QPointF(card_rect.left() + 12, card_rect.bottom() - 1),
            QPointF(card_rect.right() - 12, card_rect.bottom() - 1),
        )
        painter.restore()

        if self.selected:
            border_pen = QPen(self.stroke_color, 1.9)
        elif self._hovered and self.selectable:
            hover_col = QColor(self.stroke_color)
            hover_col.setAlpha(170)
            border_pen = QPen(hover_col, 1.4)
        else:
            border_pen = QPen(QColor("#203B4B"), 1.0)
        painter.setPen(border_pen)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawRoundedRect(card_rect, radius, radius)

        cl = int(card_rect.left())
        ct = int(card_rect.top())
        cw = int(card_rect.width())
        cb = int(card_rect.bottom())

        # Header left title + right KPI value
        current = self.values[-1] if self.values else 0.0
        painter.setPen(QColor("#F1F5F9"))
        painter.setFont(make_display_font(11, QFont.Weight.Bold))
        painter.drawText(
            QRect(cl + 16, ct + 11, max(70, cw - 170), 22),
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
            self.title,
        )

        val_str = self.value_text if self.value_text is not None else f"{current:5.1f}%"
        painter.setPen(self.stroke_color)
        painter.setFont(make_display_font(12, QFont.Weight.Bold))
        painter.drawText(
            QRect(cl + 16, ct + 10, cw - 32, 22),
            Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
            val_str,
        )

        if self.subtitle or self.selectable:
            painter.setFont(make_sans_font(9, QFont.Weight.Medium))
            if self.subtitle:
                painter.setPen(QColor("#94A3B8"))
                painter.drawText(
                    QRect(cl + 16, ct + 33, max(70, cw - 145), 18),
                    Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                    self.subtitle,
                )
            if self.selectable:
                hint_txt = "Click to hide details" if self.selected else "Click for details"
                painter.setPen(self.stroke_color if (self.selected or self._hovered) else QColor("#64748B"))
                painter.drawText(
                    QRect(cl + 16, ct + 33, cw - 32, 18),
                    Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                    hint_txt,
                )

        # Recessed Plot Well (#091319)
        well_top = ct + (58 if (self.subtitle or self.selectable) else 38)
        well_rect = QRectF(cl + 14.0, float(well_top), max(20.0, cw - 28.0), max(24.0, cb - well_top - 13.0))
        well_radius = 13.0
        well_path = QPainterPath()
        well_path.addRoundedRect(well_rect, well_radius, well_radius)
        painter.fillPath(well_path, QColor("#091319"))

        painter.save()
        painter.setClipPath(well_path)
        painter.setPen(QPen(QColor("#04080B"), 2.0))
        painter.drawLine(
            QPointF(well_rect.left() + 8, well_rect.top() + 1),
            QPointF(well_rect.right() - 8, well_rect.top() + 1),
        )
        painter.setPen(QPen(QColor("#1A3342"), 1.2))
        painter.drawLine(
            QPointF(well_rect.left() + 8, well_rect.bottom() - 1),
            QPointF(well_rect.right() - 8, well_rect.bottom() - 1),
        )
        painter.restore()

        painter.setPen(QPen(QColor("#162B38"), 1.0))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawRoundedRect(well_rect, well_radius, well_radius)

        left = int(well_rect.left()) + 8
        top = int(well_rect.top()) + 10
        right = int(well_rect.right()) - 8
        bottom = int(well_rect.bottom()) - 10
        w = max(10, right - left)
        h = max(10, bottom - top)

        painter.setPen(QPen(QColor("#172C39"), 1, Qt.PenStyle.DashLine))
        for frac in (0.0, 0.5, 1.0):
            y = int(top + frac * h)
            painter.drawLine(left, y, right, y)

        if not self.values:
            return

        y_max = max(10.0, max(self.values) * 1.15) if self.auto_scale else 100.0
        pts: list[tuple[float, float]] = []
        n = len(self.values)
        for i, val in enumerate(self.values):
            x = left + (w if n == 1 else (i / (n - 1)) * w)
            ratio = max(0.0, min(1.0, val / y_max))
            y = bottom - ratio * h
            pts.append((x, y))

        line_path = QPainterPath()
        line_path.moveTo(pts[0][0], pts[0][1])
        for x, y in pts[1:]:
            line_path.lineTo(x, y)

        fill_path = QPainterPath(line_path)
        fill_path.lineTo(pts[-1][0], bottom)
        fill_path.lineTo(pts[0][0], bottom)
        fill_path.closeSubpath()

        grad = QLinearGradient(0, top, 0, bottom)
        c_top = QColor(self.stroke_color)
        c_top.setAlpha(68)
        c_bot = QColor(self.stroke_color)
        c_bot.setAlpha(6)
        grad.setColorAt(0.0, c_top)
        grad.setColorAt(1.0, c_bot)
        painter.fillPath(fill_path, grad)

        stroke_pen = QPen(
            self.stroke_color,
            2.3,
            Qt.PenStyle.SolidLine,
            Qt.PenCapStyle.RoundCap,
            Qt.PenJoinStyle.RoundJoin,
        )
        painter.setPen(stroke_pen)
        painter.drawPath(line_path)

        lx, ly = pts[-1]
        dot_halo = QColor(self.stroke_color)
        dot_halo.setAlpha(70)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(dot_halo)
        painter.drawEllipse(QPointF(lx, ly), 5.0, 5.0)
        painter.setBrush(self.stroke_color)
        painter.drawEllipse(QPointF(lx, ly), 2.6, 2.6)


class DetailDialog(QDialog):
    def __init__(self, title: str, payload: Any, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(680, 460)
        layout = QVBoxLayout(self)
        viewer = QPlainTextEdit()
        viewer.setReadOnly(True)
        viewer.setFont(make_mono_font(10))
        viewer.setPlainText(payload if isinstance(payload, str) else json.dumps(payload, indent=2))
        layout.addWidget(viewer)
        close_btn = QPushButton("Close")
        close_btn.setFixedHeight(34)
        close_btn.clicked.connect(self.accept)
        layout.addWidget(close_btn, alignment=Qt.AlignmentFlag.AlignRight)


class KillProcessDialog(QDialog):
    """Terminate a process or reap a zombie parent with optional Sudo (pkexec) privilege."""

    def __init__(
        self,
        client: DesktopRpcClient,
        proc: dict[str, Any],
        default_sudo: bool = False,
        zombie_mode: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.client = client
        self.proc = proc
        self.zombie_mode = zombie_mode
        self.did_kill = False

        pid = int(proc.get("pid", 0))
        ppid = int(proc.get("ppid", 0))
        name = str(proc.get("name", "unknown"))
        uid = proc.get("uid", "?")

        self.setWindowTitle(f"Terminate Process — PID {pid} ({name})")
        self.setWindowIcon(find_app_icon())
        self.setMinimumWidth(470)

        layout = QVBoxLayout(self)
        layout.setSpacing(12)

        hdr = QLabel(
            f"<b>Process:</b> {name} &nbsp;|&nbsp; <b>PID:</b> {pid} &nbsp;|&nbsp; <b>PPID:</b> {ppid} &nbsp;|&nbsp; <b>UID:</b> {uid}"
        )
        hdr.setWordWrap(True)
        layout.addWidget(hdr)

        cmd_txt = str(proc.get("cmdline") or name)[:220]
        cmd_lbl = QLabel(cmd_txt)
        cmd_lbl.setObjectName("MutedLabel")
        cmd_lbl.setFont(make_mono_font(9))
        cmd_lbl.setWordWrap(True)
        layout.addWidget(cmd_lbl)

        self.mode_group = QButtonGroup(self)
        if zombie_mode:
            note = QLabel(
                "A zombie process has already exited; killing its parent PID (or sending SIGCHLD to parent) releases it from the process table."
            )
            note.setObjectName("MutedLabel")
            note.setWordWrap(True)
            layout.addWidget(note)

            self.rb_parent_kill = QRadioButton(f"Kill Parent Process PID {ppid} (SIGKILL — Reap Zombie)")
            self.rb_parent_sigchld = QRadioButton(f"Notify Parent Process PID {ppid} (SIGCHLD)")
            self.rb_self_kill = QRadioButton(f"Send SIGKILL to Zombie PID {pid}")
            self.rb_parent_kill.setChecked(ppid > 1)
            if ppid <= 1:
                self.rb_parent_kill.setEnabled(False)
                self.rb_parent_sigchld.setEnabled(False)
                self.rb_self_kill.setChecked(True)
            for rb in (self.rb_parent_kill, self.rb_parent_sigchld, self.rb_self_kill):
                self.mode_group.addButton(rb)
                layout.addWidget(rb)
        else:
            self.rb_sigterm = QRadioButton(f"Graceful Stop — SIGTERM (PID {pid})")
            self.rb_sigkill = QRadioButton(f"Force Kill — SIGKILL (PID {pid})")
            self.rb_sigterm.setChecked(True)
            for rb in (self.rb_sigterm, self.rb_sigkill):
                self.mode_group.addButton(rb)
                layout.addWidget(rb)

        is_other_user = str(uid).isdigit() and int(uid) != os.getuid()
        self.sudo_chk = QCheckBox("Use Sudo / Root Privilege (pkexec)")
        self.sudo_chk.setChecked(default_sudo or is_other_user or zombie_mode)
        layout.addWidget(self.sudo_chk)

        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        cancel_btn = QPushButton("Cancel")
        cancel_btn.setFixedHeight(34)
        cancel_btn.clicked.connect(self.reject)
        exec_btn = QPushButton("Execute Kill")
        exec_btn.setObjectName("DangerBtn")
        exec_btn.setFixedHeight(34)
        exec_btn.clicked.connect(self._execute)
        btn_row.addWidget(cancel_btn)
        btn_row.addWidget(exec_btn)
        layout.addLayout(btn_row)

    def _execute(self) -> None:
        pid = int(self.proc.get("pid", 0))
        ppid = int(self.proc.get("ppid", 0))
        if self.zombie_mode:
            if self.rb_parent_kill.isChecked():
                target_pid, sig_name = ppid, "SIGKILL"
            elif self.rb_parent_sigchld.isChecked():
                target_pid, sig_name = ppid, "SIGCHLD"
            else:
                target_pid, sig_name = pid, "SIGKILL"
        else:
            target_pid = pid
            sig_name = "SIGKILL" if self.rb_sigkill.isChecked() else "SIGTERM"

        use_sudo = self.sudo_chk.isChecked()
        try:
            res = self.client.call(
                "process_kill",
                {"pid": target_pid, "signal": sig_name, "use_sudo": use_sudo},
                timeout=60.0 if use_sudo else 15.0,
            )
        except Exception as exc:
            QMessageBox.warning(self, "Kill Failed", str(exc))
            return

        if res.get("killed"):
            self.did_kill = True
            QMessageBox.information(
                self,
                "Process Signaled",
                f"Sent {sig_name} to PID {target_pid}" + (" (with Sudo)" if res.get("sudo_used") else "") + ".",
            )
            self.accept()
            return

        if res.get("requires_sudo") and not use_sudo:
            ans = QMessageBox.question(
                self,
                "Sudo Privilege Required",
                f"{res.get('error')}\n\nRetry {sig_name} on PID {target_pid} using Sudo (pkexec)?",
            )
            if ans == QMessageBox.StandardButton.Yes:
                self.sudo_chk.setChecked(True)
                self._execute()
            return

        QMessageBox.warning(self, "Kill Failed", str(res.get("error") or "Operation failed."))

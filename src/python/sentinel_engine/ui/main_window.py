"""Main PyQt6 window for SentinelOS Lite standalone desktop console (Dark Teal-Obsidian Clay UI)."""

from __future__ import annotations

from datetime import datetime
import json
import os
import socket
from pathlib import Path
from typing import Any

from PyQt6.QtCore import QSize, Qt
from PyQt6.QtGui import QColor, QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .analytics_widgets import (
    AlertDonutWidget,
    AnalyticsKpiCard,
    MultiSeriesTrendWidget,
    ThermalEnvelopeWidget,
)
from .app_icons import ProcessCatalog
from .auth_dialogs import AuthDialog, SecuritySettingsDialog
from .icons import make_action_icon, make_brand_badge_pixmap, make_nav_icon
from .ipc_client import DesktopRpcClient, TelemetryWorker
from .theme import (
    apply_clay_shadow,
    find_app_icon,
    make_display_font,
    make_mono_font,
    make_sans_font,
)
from .widgets import DetailDialog, KillProcessDialog, SparklineWidget


def _format_bytes_human(num_bytes: int) -> str:
    """Format byte counts concisely for Analytics KPI cards."""
    val = float(max(0, num_bytes))
    for unit, threshold in (("TB", 1024.0**4), ("GB", 1024.0**3), ("MB", 1024.0**2), ("KB", 1024.0)):
        if val >= threshold:
            return f"{val / threshold:.2f} {unit}" if unit == "TB" else f"{val / threshold:.1f} {unit}"
    return f"{int(val)} B"


def _set_pill_style(label: QLabel, object_name: str, text: str | None = None) -> None:
    """Update a badge label's text and dynamically re-polish its QSS selector."""
    if text is not None:
        label.setText(text)
    label.setObjectName(object_name)
    label.style().unpolish(label)
    label.style().polish(label)


def _make_empty_well(headers: list[str], icon_kind: str, icon_hex: str, title: str, subtitle: str) -> QFrame:
    """Build a recessed table-style empty state card matching the Zombie & FIM mockups."""
    well = QFrame()
    well.setObjectName("RecessedWell")
    wl = QVBoxLayout(well)
    wl.setContentsMargins(0, 0, 0, 0)
    wl.setSpacing(0)

    hdr = QFrame()
    hdr.setStyleSheet(
        "background-color: #0D1C26; border-bottom: 1px solid #1B3444;"
        "border-top-left-radius: 14px; border-top-right-radius: 14px;"
    )
    hl = QHBoxLayout(hdr)
    hl.setContentsMargins(14, 10, 14, 10)
    hl.setSpacing(12)
    for idx, col_title in enumerate(headers):
        lbl = QLabel(col_title)
        lbl.setStyleSheet("color: #94A3B8; font-size: 11px; font-weight: 700;")
        hl.addWidget(lbl, 2 if "Cmdline" in col_title or col_title == "Path" else 1)
    wl.addWidget(hdr)

    body = QVBoxLayout()
    body.setContentsMargins(24, 40, 24, 48)
    body.setSpacing(10)
    body.addStretch(1)

    badge = QLabel()
    badge.setFixedSize(48, 48)
    badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
    badge.setStyleSheet(
        "background-color: #132734; border-radius: 24px;"
        "border-top: 1px solid #264559; border-bottom: 2px solid #071016;"
    )
    badge.setPixmap(make_action_icon(icon_kind, icon_hex, 24).pixmap(24, 24))
    body.addWidget(badge, alignment=Qt.AlignmentFlag.AlignCenter)

    t_lbl = QLabel(title)
    t_lbl.setFont(make_display_font(12, QFont.Weight.Bold))
    t_lbl.setStyleSheet("color: #F8FAFC; font-size: 15px; font-weight: 700;")
    t_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
    body.addWidget(t_lbl)

    s_lbl = QLabel(subtitle)
    s_lbl.setObjectName("MutedLabel")
    s_lbl.setWordWrap(True)
    s_lbl.setFixedWidth(540)
    s_lbl.setMinimumHeight(46)
    s_lbl.setAlignment(Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignTop)
    body.addWidget(s_lbl, alignment=Qt.AlignmentFlag.AlignHCenter)
    body.addStretch(1)

    wl.addLayout(body, 1)
    return well


class SentinelMainWindow(QMainWindow):
    def __init__(self, client: DesktopRpcClient) -> None:
        super().__init__()
        self.client = client
        self.latest_snapshot: dict[str, Any] = {"processes": []}
        self.latest_history: list[dict[str, Any]] = []
        self.device_specs: dict[str, Any] = {}
        self.hw_inventory: dict[str, Any] = {}
        self._disks_data: list[dict[str, Any]] = []
        self._net_row_by_iface: dict[str, int] = {}
        self._selected_disk_name: str | None = None
        self.gpu_charts: dict[str, SparklineWidget] = {}
        self.gpu_detail_labels: dict[str, QLabel] = {}
        self.gpu_util_history: dict[str, list[float]] = {}
        self.active_detail_key: str | None = None
        self._detail_charts: dict[str, SparklineWidget] = {}
        self._detail_index: dict[str, int] = {"cpu": 0, "ram": 1, "disk": 2, "gpu": 3, "network": 4}
        self._detail_titles: dict[str, str] = {
            "cpu": "CPU, Device Specifications & Firmware Security (Secure Boot / TPM)",
            "ram": "Memory (RAM DIMM Slots & Allocation)",
            "disk": "Storage & Physical Disks (Serial, Health, Partitions & Formats)",
            "gpu": "Graphics Adapters (Integrated & Dedicated GPUs)",
            "network": "Network Adapters & Live Connections",
        }
        self.tree_mode = False
        self._last_alert_count = -1
        self.analytics_window = "live"
        self._last_analytics_stats: dict[str, Any] = {}
        self.proc_category = "all"
        self.proc_catalog = ProcessCatalog()

        self.setWindowTitle("SentinelOS Lite — Independent Linux Security & Hardware Console")
        self.setWindowIcon(find_app_icon())
        self.resize(1460, 920)

        self._build_ui()

        self.worker = TelemetryWorker(self.client, self)
        self.worker.frame_ready.connect(self._on_frame)
        self.worker.analytics_ready.connect(self._apply_analytics_data)
        self.worker.connection_changed.connect(self._on_connection_changed)
        self.worker.set_analytics_state(self.pages.currentIndex() == 1, self.analytics_window)
        self.worker.start()

        # Initial data population
        self._refresh_device_specs()
        self._refresh_hardware_inventory()
        self._refresh_security_indicators()
        self._refresh_analytics()
        self._refresh_fim()
        self._refresh_alerts()
        self._refresh_audit()

    def _build_ui(self) -> None:
        central = QWidget()
        central.setObjectName("CentralCanvas")
        self.setCentralWidget(central)
        shell = QHBoxLayout(central)
        shell.setContentsMargins(0, 0, 0, 0)
        shell.setSpacing(0)

        # Left Persistent Navigation Sidebar (236px)
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(236)
        sb = QVBoxLayout(sidebar)
        sb.setContentsMargins(16, 18, 16, 18)
        sb.setSpacing(12)

        brand_row = QHBoxLayout()
        brand_row.setSpacing(10)
        brand_icon = QLabel()
        brand_icon.setFixedSize(36, 36)
        brand_icon.setPixmap(make_brand_badge_pixmap(36))
        brand_lbl = QLabel("SentinelOS Lite")
        brand_lbl.setObjectName("TitleLabel")
        brand_row.addWidget(brand_icon)
        brand_row.addWidget(brand_lbl)
        brand_row.addStretch(1)
        sb.addLayout(brand_row)

        self.conn_pill = QLabel("● CONNECTING IPC")
        self.conn_pill.setObjectName("PillWarn")
        self.conn_pill.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.conn_pill.setFixedHeight(30)
        sb.addWidget(self.conn_pill)

        self.nav_list = QListWidget()
        self.nav_list.setObjectName("NavList")
        self.nav_list.setIconSize(QSize(18, 18))
        self.nav_list.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.nav_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        nav_entries = (
            ("Dashboard", "dashboard"),
            ("Analytics & Usage", "analytics"),
            ("Processes", "processes"),
            ("Zombie Monitor", "zombies"),
            ("File Integrity", "fim"),
            ("Security Alerts", "alerts"),
            ("Audit & Lab", "lab"),
        )
        for label, icon_kind in nav_entries:
            item = QListWidgetItem(make_nav_icon(icon_kind, 18), label)
            self.nav_list.addItem(item)
        sb.addWidget(self.nav_list, 1)

        # Sidebar Footer: Access Lock & Security Panel
        self.security_pill = QLabel("Lock: OFF (Direct)")
        self.security_pill.setObjectName("PillWarn")
        self.security_pill.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.security_pill.setFixedHeight(32)
        sb.addWidget(self.security_pill)

        pw_btn = QPushButton("Security Panel")
        pw_btn.setObjectName("PrimaryBtn")
        pw_btn.setFixedHeight(36)
        pw_btn.clicked.connect(self._open_security_panel)
        sb.addWidget(pw_btn)

        self.lock_btn = QPushButton("Lock Session")
        self.lock_btn.setFixedHeight(34)
        self.lock_btn.clicked.connect(self._lock_session)
        self.lock_btn.hide()
        sb.addWidget(self.lock_btn)

        shell.addWidget(sidebar)

        # Right Workspace Column (Persistent Top KPI + Action Bar + 7 Stacked Pages)
        right_col = QWidget()
        rc = QVBoxLayout(right_col)
        rc.setContentsMargins(20, 18, 20, 18)
        rc.setSpacing(14)

        top_bar = QHBoxLayout()
        top_bar.setSpacing(10)
        for attr, caption in (
            ("kpi_procs", "PROCESSES"),
            ("kpi_zombies", "ZOMBIES"),
            ("kpi_fim", "FIM WATCHED"),
            ("kpi_alerts", "OPEN ALERTS"),
        ):
            card, val_lbl = self._make_inline_stat(caption)
            setattr(self, attr, val_lbl)
            top_bar.addWidget(card)
        top_bar.addStretch(1)

        ref_hw_btn = QPushButton(" Refresh Hardware")
        ref_hw_btn.setIcon(make_action_icon("refresh", "#E2E8F0", 14))
        ref_hw_btn.setIconSize(QSize(14, 14))
        ref_hw_btn.setFixedHeight(36)
        ref_hw_btn.setMinimumWidth(154)
        ref_hw_btn.clicked.connect(self._refresh_all_hardware)

        self.deep_scan_btn = QPushButton(" Deep Hardware Scan (Sudo)")
        self.deep_scan_btn.setObjectName("PrimaryBtn")
        self.deep_scan_btn.setIcon(make_action_icon("scan", "#052030", 15))
        self.deep_scan_btn.setIconSize(QSize(15, 15))
        self.deep_scan_btn.setFixedHeight(36)
        self.deep_scan_btn.setMinimumWidth(218)
        self.deep_scan_btn.clicked.connect(self._run_deep_hardware_scan)

        top_bar.addWidget(ref_hw_btn)
        top_bar.addWidget(self.deep_scan_btn)
        rc.addLayout(top_bar)

        self.pages = QStackedWidget()
        self.pages.addWidget(self._build_dashboard_tab())
        self.pages.addWidget(self._build_analytics_tab())
        self.pages.addWidget(self._build_processes_tab())
        self.pages.addWidget(self._build_zombies_tab())
        self.pages.addWidget(self._build_fim_tab())
        self.pages.addWidget(self._build_alerts_tab())
        self.pages.addWidget(self._build_lab_audit_tab())
        rc.addWidget(self.pages, 1)

        shell.addWidget(right_col, 1)

        self.nav_list.currentRowChanged.connect(self._on_tab_changed)
        self.nav_list.setCurrentRow(0)

    def _on_tab_changed(self, row: int) -> None:
        self.pages.setCurrentIndex(row)
        if hasattr(self, "worker"):
            self.worker.set_analytics_state(row == 1, self.analytics_window)
        if row == 1:
            self._refresh_analytics()
        elif row == 4:
            self._refresh_fim()
        elif row == 5:
            self._refresh_alerts()
        elif row == 6:
            self._refresh_audit()

    def _make_inline_stat(self, caption: str) -> tuple[QFrame, QLabel]:
        box = QFrame()
        box.setObjectName("KpiCard")
        box.setFixedHeight(36)
        hl = QHBoxLayout(box)
        hl.setContentsMargins(14, 4, 14, 4)
        hl.setSpacing(8)
        c_lbl = QLabel(caption)
        c_lbl.setObjectName("KpiTitle")
        v_lbl = QLabel("0")
        v_lbl.setFont(make_display_font(12, QFont.Weight.Bold))
        v_lbl.setStyleSheet("font-size: 15px; font-weight: 700; color: #F8FAFC;")
        hl.addWidget(c_lbl)
        hl.addWidget(v_lbl)
        return box, v_lbl

    # ------------------------------------------------------------------
    # Tab 0: Dashboard (Startup graphs + click-to-inspect detail drawer)
    # ------------------------------------------------------------------
    def _build_dashboard_tab(self) -> QWidget:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)

        content = QWidget()
        content.setObjectName("ScrollContent")
        v = QVBoxLayout(content)
        v.setContentsMargins(0, 2, 0, 8)
        v.setSpacing(14)

        chart_grid = QGridLayout()
        chart_grid.setSpacing(14)
        self.cpu_chart = SparklineWidget("CPU & System (60s)", "#38BDF8", selectable=True)
        self.ram_chart = SparklineWidget("RAM Usage (60s)", "#34D399", selectable=True)
        self.disk_chart = SparklineWidget("Disks Usage (60s)", "#A855F7", selectable=True)
        self.gpu_chart = SparklineWidget("GPU Usage (60s)", "#FBBF24", selectable=True)
        self.net_chart = SparklineWidget("Network Traffic (60s)", "#38BDF8", selectable=True, auto_scale=True)

        self._detail_charts = {
            "cpu": self.cpu_chart,
            "ram": self.ram_chart,
            "disk": self.disk_chart,
            "gpu": self.gpu_chart,
            "network": self.net_chart,
        }
        for key, ch in self._detail_charts.items():
            ch.clicked.connect(lambda k=key: self._toggle_dashboard_detail(k))

        chart_grid.addWidget(self.cpu_chart, 0, 0)
        chart_grid.addWidget(self.ram_chart, 0, 1)
        chart_grid.addWidget(self.disk_chart, 0, 2)
        chart_grid.addWidget(self.gpu_chart, 1, 0)
        chart_grid.addWidget(self.net_chart, 1, 1, 1, 2)
        v.addLayout(chart_grid)

        # Collapsible Per-Instance Detail Panel (hidden at startup)
        self.detail_container = QFrame()
        self.detail_container.setObjectName("PanelCard")
        apply_clay_shadow(self.detail_container, blur=24, y_offset=6, alpha=90)
        dc_layout = QVBoxLayout(self.detail_container)
        dc_layout.setContentsMargins(18, 16, 18, 18)
        dc_layout.setSpacing(12)

        dc_hdr = QHBoxLayout()
        self.detail_header_label = QLabel("Instance Details")
        self.detail_header_label.setObjectName("SectionTitle")
        close_detail_btn = QPushButton("×  Close Details")
        close_detail_btn.setFixedHeight(30)
        close_detail_btn.setMinimumWidth(120)
        close_detail_btn.clicked.connect(self._close_dashboard_detail)
        dc_hdr.addWidget(self.detail_header_label)
        dc_hdr.addStretch(1)
        dc_hdr.addWidget(close_detail_btn)
        dc_layout.addLayout(dc_hdr)

        self.detail_stack = QStackedWidget()

        # Page 0: CPU, Device Specifications & Firmware Security
        cpu_page = QWidget()
        cpu_row = QHBoxLayout(cpu_page)
        cpu_row.setContentsMargins(0, 0, 0, 0)
        cpu_row.setSpacing(14)

        dev_card = QFrame()
        dev_card.setObjectName("SubCard")
        devl = QVBoxLayout(dev_card)
        devl.setContentsMargins(14, 12, 14, 14)
        devl.setSpacing(8)
        dev_hdr = QLabel("Device Specifications")
        dev_hdr.setObjectName("SectionTitle")
        devl.addWidget(dev_hdr)

        self.specs_table = QTableWidget(0, 2)
        self.specs_table.setHorizontalHeaderLabels(["Component / Attribute", "Detected Specification"])
        self.specs_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.specs_table.setAlternatingRowColors(True)
        self.specs_table.verticalHeader().setVisible(False)
        self.specs_table.verticalHeader().setDefaultSectionSize(32)
        self.specs_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.specs_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.specs_table.setMinimumHeight(292)
        devl.addWidget(self.specs_table, 1)

        sec_card = QFrame()
        sec_card.setObjectName("SubCard")
        sl = QVBoxLayout(sec_card)
        sl.setContentsMargins(14, 12, 14, 14)
        sl.setSpacing(10)
        fw_hdr = QLabel("Firmware & Hardware Security")
        fw_hdr.setObjectName("SectionTitle")
        sl.addWidget(fw_hdr)

        sb_box = QFrame()
        sb_box.setObjectName("PanelCard")
        sbl = QVBoxLayout(sb_box)
        sbl.setContentsMargins(14, 10, 14, 12)
        sb_top = QHBoxLayout()
        sb_lbl = QLabel("UEFI Secure Boot")
        sb_lbl.setStyleSheet("font-weight: 700; color: #F1F5F9;")
        sb_top.addWidget(sb_lbl)
        sb_top.addStretch(1)
        self.sb_badge = QLabel("CHECKING...")
        self.sb_badge.setObjectName("PillWarn")
        sb_top.addWidget(self.sb_badge)
        sbl.addLayout(sb_top)
        self.sb_detail = QLabel("Inspecting firmware EFI variables...")
        self.sb_detail.setWordWrap(True)
        self.sb_detail.setObjectName("MutedLabel")
        sbl.addWidget(self.sb_detail)
        sl.addWidget(sb_box)

        tpm_box = QFrame()
        tpm_box.setObjectName("PanelCard")
        tpl = QVBoxLayout(tpm_box)
        tpl.setContentsMargins(14, 10, 14, 12)
        tpm_top = QHBoxLayout()
        tpm_lbl = QLabel("TPM Security Module")
        tpm_lbl.setStyleSheet("font-weight: 700; color: #F1F5F9;")
        tpm_top.addWidget(tpm_lbl)
        tpm_top.addStretch(1)
        self.tpm_ver_badge = QLabel("CHECKING...")
        self.tpm_ver_badge.setObjectName("PillMeta")
        self.tpm_state_badge = QLabel("CHECKING...")
        self.tpm_state_badge.setObjectName("PillWarn")
        tpm_top.addWidget(self.tpm_ver_badge)
        tpm_top.addWidget(self.tpm_state_badge)
        tpl.addLayout(tpm_top)
        self.tpm_detail = QLabel("Inspecting /sys/class/tpm/tpm0...")
        self.tpm_detail.setWordWrap(True)
        self.tpm_detail.setObjectName("MutedLabel")
        tpl.addWidget(self.tpm_detail)
        sl.addWidget(tpm_box)

        app_box = QFrame()
        app_box.setObjectName("PanelCard")
        apl = QVBoxLayout(app_box)
        apl.setContentsMargins(14, 10, 14, 12)
        ap_top = QHBoxLayout()
        ap_lbl = QLabel("SentinelOS Access Lock")
        ap_lbl.setStyleSheet("font-weight: 700; color: #F1F5F9;")
        ap_top.addWidget(ap_lbl)
        ap_top.addStretch(1)
        open_sec_btn = QPushButton("Security Panel")
        open_sec_btn.setObjectName("PrimaryBtn")
        open_sec_btn.setFixedHeight(34)
        open_sec_btn.setMinimumWidth(128)
        open_sec_btn.clicked.connect(self._open_security_panel)
        ap_top.addWidget(open_sec_btn)
        apl.addLayout(ap_top)
        self.app_sec_summary = QLabel("Login Security: OFF (Direct) | 2FA: OFF | Google Sign-In: OFF")
        self.app_sec_summary.setWordWrap(True)
        self.app_sec_summary.setObjectName("MutedLabel")
        apl.addWidget(self.app_sec_summary)
        sl.addWidget(app_box)
        sl.addStretch(1)

        cpu_row.addWidget(dev_card, 3)
        cpu_row.addWidget(sec_card, 2)
        self.detail_stack.addWidget(cpu_page)

        # Page 1: Memory (RAM DIMM Slots)
        ram_page = QWidget()
        rl = QVBoxLayout(ram_page)
        rl.setContentsMargins(0, 0, 0, 0)
        rl.setSpacing(10)
        rh = QHBoxLayout()
        self.ram_summary_label = QLabel("Inspecting RAM slots...")
        self.ram_summary_label.setObjectName("PillMeta")
        self.ram_sudo_btn = QPushButton("Scan RAM Slots (Sudo)")
        self.ram_sudo_btn.setObjectName("PrimaryBtn")
        self.ram_sudo_btn.setFixedHeight(34)
        self.ram_sudo_btn.setMinimumWidth(168)
        self.ram_sudo_btn.clicked.connect(self._run_deep_hardware_scan)
        rh.addWidget(self.ram_summary_label)
        rh.addStretch(1)
        rh.addWidget(self.ram_sudo_btn)
        rl.addLayout(rh)

        self.ram_slots_table = QTableWidget(0, 6)
        self.ram_slots_table.setHorizontalHeaderLabels(
            ["Slot", "Size", "Type", "Speed", "Manufacturer", "Part / Serial"]
        )
        self.ram_slots_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.ram_slots_table.setAlternatingRowColors(True)
        self.ram_slots_table.verticalHeader().setVisible(False)
        self.ram_slots_table.verticalHeader().setDefaultSectionSize(34)
        self.ram_slots_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.ram_slots_table.setMinimumHeight(200)
        rl.addWidget(self.ram_slots_table, 1)
        self.detail_stack.addWidget(ram_page)

        # Page 2: Storage & Physical Disks
        disk_page = QWidget()
        dl = QVBoxLayout(disk_page)
        dl.setContentsMargins(0, 0, 0, 0)
        dl.setSpacing(12)

        self.disks_table = QTableWidget(0, 8)
        self.disks_table.setHorizontalHeaderLabels(
            ["Device", "Model", "Capacity", "Bus", "Serial Number", "Temp", "Health", "Partitions"]
        )
        self.disks_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.disks_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.disks_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.disks_table.setAlternatingRowColors(True)
        self.disks_table.verticalHeader().setVisible(False)
        self.disks_table.verticalHeader().setDefaultSectionSize(34)
        self.disks_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.disks_table.setMinimumHeight(110)
        self.disks_table.setMaximumHeight(165)
        self.disks_table.itemSelectionChanged.connect(self._on_disk_selected)
        self.disks_table.cellClicked.connect(lambda row, _col: self._select_disk_row(row))
        self.disks_table.cellDoubleClicked.connect(self._inspect_disk_row)
        dl.addWidget(self.disks_table)

        part_box = QFrame()
        part_box.setObjectName("SubCard")
        pl = QVBoxLayout(part_box)
        pl.setContentsMargins(14, 12, 14, 12)
        pl.setSpacing(8)
        ph = QVBoxLayout()
        ph.setSpacing(3)
        self.disk_detail_title = QLabel("Select a disk above to view its partitions & filesystem format details")
        self.disk_detail_title.setStyleSheet("font-weight: 700; color: #38BDF8;")
        self.disk_detail_title.setWordWrap(True)
        self.disk_health_detail = QLabel("")
        self.disk_health_detail.setObjectName("MutedLabel")
        self.disk_health_detail.setWordWrap(True)
        ph.addWidget(self.disk_detail_title)
        ph.addWidget(self.disk_health_detail)
        pl.addLayout(ph)

        self.partitions_table = QTableWidget(0, 8)
        self.partitions_table.setHorizontalHeaderLabels(
            ["Partition", "Format (FS)", "Partition Type", "Size", "Used / Free", "Mount Point", "Label", "UUID"]
        )
        self.partitions_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.partitions_table.setAlternatingRowColors(True)
        self.partitions_table.verticalHeader().setVisible(False)
        self.partitions_table.verticalHeader().setDefaultSectionSize(32)
        self.partitions_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.partitions_table.setMinimumHeight(170)
        pl.addWidget(self.partitions_table, 1)
        dl.addWidget(part_box, 1)
        self.detail_stack.addWidget(disk_page)

        # Page 3: Graphics Adapters
        gpu_page = QWidget()
        gl = QVBoxLayout(gpu_page)
        gl.setContentsMargins(0, 0, 0, 0)
        gl.setSpacing(10)
        self.gpu_cards_layout = QVBoxLayout()
        self.gpu_cards_layout.setSpacing(10)
        gl.addLayout(self.gpu_cards_layout)
        gl.addStretch(1)
        self.detail_stack.addWidget(gpu_page)

        # Page 4: Network Adapters
        net_page = QWidget()
        nl = QVBoxLayout(net_page)
        nl.setContentsMargins(0, 0, 0, 0)
        nl.setSpacing(10)
        self.net_table = QTableWidget(0, 9)
        self.net_table.setHorizontalHeaderLabels(
            ["Interface", "Adapter / Hardware", "Type", "State", "IPv4 / IPv6", "Gateway", "MAC Address", "Link / Wi-Fi", "Traffic (RX / TX)"]
        )
        self.net_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.net_table.setAlternatingRowColors(True)
        self.net_table.verticalHeader().setVisible(False)
        self.net_table.verticalHeader().setDefaultSectionSize(34)
        self.net_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.net_table.setMinimumHeight(200)
        nl.addWidget(self.net_table, 1)
        self.detail_stack.addWidget(net_page)

        dc_layout.addWidget(self.detail_stack, 1)
        self.detail_container.hide()
        v.addWidget(self.detail_container)
        v.addStretch(1)

        scroll.setWidget(content)
        return scroll

    def _toggle_dashboard_detail(self, key: str) -> None:
        if self.active_detail_key == key and self.detail_container.isVisible():
            self._close_dashboard_detail()
            return
        idx = self._detail_index.get(key)
        if idx is None:
            return
        self.active_detail_key = key
        self.detail_stack.setCurrentIndex(idx)
        self.detail_header_label.setText(self._detail_titles.get(key, "Instance Details"))
        for k, ch in self._detail_charts.items():
            ch.set_selected(k == key)
        self.detail_container.show()

    def _close_dashboard_detail(self) -> None:
        self.active_detail_key = None
        for ch in self._detail_charts.values():
            ch.set_selected(False)
        self.detail_container.hide()

    # ------------------------------------------------------------------
    # Tab 1: Analytics & Usage (Historical rollups, donut, top consumers, thermals)
    # ------------------------------------------------------------------
    def _build_analytics_tab(self) -> QWidget:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)

        content = QWidget()
        content.setObjectName("ScrollContent")
        v = QVBoxLayout(content)
        v.setContentsMargins(0, 2, 0, 8)
        v.setSpacing(14)

        # Header + 24h / 7d / 30d window selector
        hdr_row = QHBoxLayout()
        hdr_titles = QVBoxLayout()
        hdr_titles.setSpacing(2)
        h_lbl = QLabel("Analytics & Usage Stats")
        h_lbl.setObjectName("PageTitle")
        self.analytics_sub_lbl = QLabel(
            f"Historical resource utilization, thermal envelope, and rule telemetry on {socket.gethostname()}"
        )
        self.analytics_sub_lbl.setObjectName("MutedLabel")
        hdr_titles.addWidget(h_lbl)
        hdr_titles.addWidget(self.analytics_sub_lbl)
        hdr_row.addLayout(hdr_titles)
        hdr_row.addStretch(1)

        seg_wrap = QFrame()
        seg_wrap.setObjectName("RecessedWell")
        seg_l = QHBoxLayout(seg_wrap)
        seg_l.setContentsMargins(4, 4, 4, 4)
        seg_l.setSpacing(4)
        self._window_btns: dict[str, QPushButton] = {}
        for win_key, win_lbl in (("live", "Live"), ("24h", "24h"), ("7d", "7d"), ("30d", "30d")):
            btn = QPushButton(win_lbl)
            btn.setObjectName("SegBtnActive" if win_key == self.analytics_window else "SegBtn")
            btn.setFixedSize(48, 28)
            btn.clicked.connect(lambda _c=False, wk=win_key: self._set_analytics_window(wk))
            self._window_btns[win_key] = btn
            seg_l.addWidget(btn)
        hdr_row.addWidget(seg_wrap)
        v.addLayout(hdr_row)

        # 4 Summary KPI Cards
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(14)
        self.ana_kpi_cpu = AnalyticsKpiCard("Live CPU Load", "cpu", "#38BDF8")
        self.ana_kpi_mem = AnalyticsKpiCard("Live Memory", "ram", "#34D399")
        self.ana_kpi_disk = AnalyticsKpiCard("Disk I/O Volume", "disk", "#A855F7")
        self.ana_kpi_alerts = AnalyticsKpiCard("Alert Triggers", "alert_tri", "#FBBF24")
        for card in (self.ana_kpi_cpu, self.ana_kpi_mem, self.ana_kpi_disk, self.ana_kpi_alerts):
            kpi_row.addWidget(card, 1)
        v.addLayout(kpi_row)

        # Middle Row: Trend Line Chart (left) + Alert Rule Donut (right)
        mid_row = QHBoxLayout()
        mid_row.setSpacing(14)
        self.analytics_trend = MultiSeriesTrendWidget()
        self.analytics_trend.setMinimumHeight(290)
        self.analytics_donut = AlertDonutWidget()
        self.analytics_donut.setMinimumHeight(290)
        mid_row.addWidget(self.analytics_trend, 7)
        mid_row.addWidget(self.analytics_donut, 4)
        v.addLayout(mid_row)

        # Bottom Row: Top Resource Consumers (left) + Thermal Envelope (right)
        bot_row = QHBoxLayout()
        bot_row.setSpacing(14)

        cons_card = QFrame()
        cons_card.setObjectName("PanelCard")
        apply_clay_shadow(cons_card, blur=22, y_offset=6, alpha=85)
        cl = QVBoxLayout(cons_card)
        cl.setContentsMargins(18, 16, 18, 16)
        cl.setSpacing(10)
        ch = QHBoxLayout()
        ct_lbl = QLabel("Top Resource Consumers")
        ct_lbl.setObjectName("SectionTitle")
        self.top_consumers_badge = QLabel("0 Processes")
        self.top_consumers_badge.setObjectName("PillMeta")
        ch.addWidget(ct_lbl)
        ch.addStretch(1)
        ch.addWidget(self.top_consumers_badge)
        cl.addLayout(ch)

        self.top_consumers_table = QTableWidget(0, 4)
        self.top_consumers_table.setHorizontalHeaderLabels(["Process", "Avg CPU", "Peak RSS", "Threads"])
        self.top_consumers_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.top_consumers_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.top_consumers_table.setAlternatingRowColors(True)
        self.top_consumers_table.verticalHeader().setVisible(False)
        self.top_consumers_table.verticalHeader().setDefaultSectionSize(34)
        self.top_consumers_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.top_consumers_table.setMinimumHeight(210)
        cl.addWidget(self.top_consumers_table, 1)

        self.analytics_thermals = ThermalEnvelopeWidget()
        self.analytics_thermals.setMinimumHeight(260)

        bot_row.addWidget(cons_card, 6)
        bot_row.addWidget(self.analytics_thermals, 5)
        v.addLayout(bot_row)

        scroll.setWidget(content)
        return scroll

    def _set_analytics_window(self, window: str) -> None:
        self.analytics_window = window
        if hasattr(self, "worker"):
            self.worker.set_analytics_state(self.pages.currentIndex() == 1, window)
        for wk, btn in self._window_btns.items():
            btn.setObjectName("SegBtnActive" if wk == window else "SegBtn")
            btn.style().unpolish(btn)
            btn.style().polish(btn)
        self._refresh_analytics()
        if window == "live" and self.latest_history:
            self._update_live_analytics_from_frame(
                {
                    "snapshot": self.latest_snapshot,
                    "history": self.latest_history,
                    "summary": {
                        "total_cpu_percent": self.latest_snapshot.get("total_cpu_percent", 0.0),
                        "mem_used_percent": self.latest_snapshot.get("mem_used_percent", 0.0),
                        "disk_read_kbps": self.latest_snapshot.get("disk_read_kbps", 0.0),
                        "disk_write_kbps": self.latest_snapshot.get("disk_write_kbps", 0.0),
                        "open_alerts": self.kpi_alerts.text(),
                    },
                }
            )

    def _refresh_analytics(self) -> None:
        try:
            data = self.client.call("analytics_summary", {"window": self.analytics_window})
            if isinstance(data, dict):
                self._apply_analytics_data(data)
        except Exception:
            pass

    @staticmethod
    def _format_sev_subtitle(sevs: dict[str, Any]) -> str:
        sev_bits = []
        if sevs.get("CRITICAL", 0):
            sev_bits.append(f"{sevs['CRITICAL']} Crit")
        if sevs.get("HIGH", 0):
            sev_bits.append(f"{sevs['HIGH']} High")
        if sevs.get("MEDIUM", 0):
            sev_bits.append(f"{sevs['MEDIUM']} Med")
        if sevs.get("LOW", 0):
            sev_bits.append(f"{sevs['LOW']} Low")
        return " · ".join(sev_bits) if sev_bits else "No active triggers"

    def _render_consumers_rows(self, consumers: list[dict[str, Any]], col_hdr: str) -> None:
        self.top_consumers_table.setHorizontalHeaderLabels(["Process", col_hdr, "Peak RSS" if col_hdr == "Avg CPU" else "Memory RSS", "Threads"])
        shown = consumers[:6]
        self.top_consumers_badge.setText(f"{len(shown)} Processes")
        self.top_consumers_table.setRowCount(len(shown))
        for r, c_item in enumerate(shown):
            cpu_v = float(c_item.get("avg_cpu", 0.0))
            rss_v = float(c_item.get("peak_rss_mb", 0.0))
            thr_v = int(c_item.get("threads", 1))
            vals = [
                str(c_item.get("name", "")),
                f"{cpu_v:.1f}%",
                f"{rss_v:.1f} MB",
                str(thr_v),
            ]
            for col_idx, val in enumerate(vals):
                it = QTableWidgetItem(val)
                if col_idx >= 1:
                    it.setFont(make_mono_font(10))
                if col_idx == 1:
                    it.setForeground(QColor("#38BDF8" if cpu_v >= 10.0 else "#34D399"))
                self.top_consumers_table.setItem(r, col_idx, it)
        self.top_consumers_table.resizeColumnsToContents()
        self.top_consumers_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)

    def _update_live_analytics_from_frame(self, frame: dict[str, Any]) -> None:
        """Synchronize Analytics & Usage instantaneously with every 1 Hz Dashboard frame when Live is active."""
        if self.analytics_window != "live":
            return
        snap = frame.get("snapshot") or {}
        summary = frame.get("summary") or {}
        hist = frame.get("history") or []
        stats = self._last_analytics_stats

        cpu = float(summary.get("total_cpu_percent", snap.get("total_cpu_percent", 0.0)))
        ram_pct = float(summary.get("mem_used_percent", snap.get("mem_used_percent", 0.0)))
        mem_used_gb = float(summary.get("mem_used_gb", float(snap.get("mem_used_kb", 0)) / (1024.0 * 1024.0)))
        mem_total_gb = float(summary.get("mem_total_gb", float(snap.get("mem_total_kb", 0)) / (1024.0 * 1024.0)))
        disk_r = float(summary.get("disk_read_kbps", snap.get("disk_read_kbps", 0.0)))
        disk_w = float(summary.get("disk_write_kbps", snap.get("disk_write_kbps", 0.0)))
        try:
            open_al = int(summary.get("open_alerts", 0))
        except (TypeError, ValueError):
            open_al = 0

        self.ana_kpi_cpu.set_title("Live CPU Load")
        avg_ctx = float(stats.get("avg_cpu_percent", cpu))
        pk_ctx = float(stats.get("peak_cpu_percent", cpu))
        self.ana_kpi_cpu.set_data(f"{cpu:.1f}%", f"24h Avg {avg_ctx:.1f}% · Peak {pk_ctx:.1f}%")

        self.ana_kpi_mem.set_title("Live Memory")
        self.ana_kpi_mem.set_data(f"{mem_used_gb:.2f} GB", f"{ram_pct:.1f}% of {mem_total_gb:.2f} GB")

        dr_b = int(stats.get("disk_read_bytes", 0))
        dw_b = int(stats.get("disk_write_bytes", 0))
        dt_b = int(stats.get("disk_total_bytes", dr_b + dw_b))
        if dt_b > 0:
            self.ana_kpi_disk.set_data(
                _format_bytes_human(dt_b),
                f"Live R:{disk_r:.0f} W:{disk_w:.0f} KB/s · {_format_bytes_human(dr_b)}/{_format_bytes_human(dw_b)}",
            )
        else:
            self.ana_kpi_disk.set_data(f"{disk_r + disk_w:.0f} KB/s", f"R: {disk_r:.0f} · W: {disk_w:.0f} KB/s")

        sevs = stats.get("severity_counts") or {}
        self.ana_kpi_alerts.set_data(str(open_al), self._format_sev_subtitle(sevs))

        if hist:
            trend_pts = []
            for item in hist[-60:]:
                ts_ms = int(item.get("timestamp_epoch_ms", 0) or 0)
                lbl = datetime.fromtimestamp(ts_ms / 1000.0).strftime("%H:%M:%S") if ts_ms > 0 else ""
                trend_pts.append(
                    {
                        "label": lbl,
                        "cpu": round(float(item.get("total_cpu_percent", 0.0)), 1),
                        "ram": round(float(item.get("mem_used_percent", 0.0)), 1),
                        "gpu": round(float(item.get("gpu_usage_percent", 0.0)), 1),
                    }
                )
            self.analytics_trend.set_trend(trend_pts, "live")

        live_procs = snap.get("processes") or []
        if live_procs:
            live_rows = [
                {
                    "name": str(p.get("name", "")),
                    "avg_cpu": round(float(p.get("cpu_percent", 0.0)), 1),
                    "peak_rss_mb": round(float(p.get("rss_kb", 0)) / 1024.0, 1),
                    "threads": int(p.get("threads", 1)),
                }
                for p in live_procs
            ]
            live_rows.sort(key=lambda x: (x["avg_cpu"], x["peak_rss_mb"]), reverse=True)
            self._render_consumers_rows(live_rows, "Live CPU")

    def _apply_analytics_data(self, data: dict[str, Any]) -> None:
        try:
            win = str(data.get("window", self.analytics_window))
            if win != self.analytics_window:
                return

            self._last_analytics_stats = data
            host = str(data.get("hostname") or socket.gethostname())
            if win == "live":
                self.analytics_sub_lbl.setText(
                    f"Real-time 1 Hz resource utilization, thermal envelope, and rule telemetry on {host}"
                )
            else:
                self.analytics_sub_lbl.setText(
                    f"Historical resource utilization, thermal envelope, and rule telemetry on {host}"
                )

            open_tot = int(data.get("open_alerts_total", 0))
            sevs = data.get("severity_counts") or {}
            self.analytics_donut.set_breakdown(open_tot, data.get("alert_breakdown") or [])
            self.analytics_thermals.set_sensors(data.get("thermals") or [])

            if win != "live":
                self.ana_kpi_cpu.set_title("Avg CPU Load")
                avg_cpu = float(data.get("avg_cpu_percent", 0.0))
                peak_cpu = float(data.get("peak_cpu_percent", 0.0))
                self.ana_kpi_cpu.set_data(f"{avg_cpu:.1f}%", f"Peak {peak_cpu:.1f}%")

                self.ana_kpi_mem.set_title("Memory Peak")
                peak_mem = float(data.get("peak_mem_gb", 0.0))
                peak_mem_pct = float(data.get("peak_mem_percent", 0.0))
                tot_mem = float(data.get("total_mem_gb", 0.0))
                self.ana_kpi_mem.set_data(f"{peak_mem:.1f} GB", f"{peak_mem_pct:.1f}% of {tot_mem:.2f} GB")

                dr_b = int(data.get("disk_read_bytes", 0))
                dw_b = int(data.get("disk_write_bytes", 0))
                dt_b = int(data.get("disk_total_bytes", dr_b + dw_b))
                self.ana_kpi_disk.set_data(
                    _format_bytes_human(dt_b),
                    f"R: {_format_bytes_human(dr_b)} · W: {_format_bytes_human(dw_b)}",
                )

                self.ana_kpi_alerts.set_data(str(open_tot), self._format_sev_subtitle(sevs))
                self.analytics_trend.set_trend(data.get("trend") or [], win)
                self._render_consumers_rows(data.get("top_consumers") or [], "Avg CPU")
            else:
                # Populate live cards immediately on first load before next 1 Hz frame arrives
                self.ana_kpi_alerts.set_data(str(open_tot), self._format_sev_subtitle(sevs))
                if not self.latest_history:
                    self.analytics_trend.set_trend(data.get("trend") or [], "live")
                if not (self.latest_snapshot.get("processes") or []):
                    self._render_consumers_rows(data.get("top_consumers") or [], "Live CPU")
                else:
                    self._update_live_analytics_from_frame(
                        {
                            "snapshot": self.latest_snapshot,
                            "history": self.latest_history,
                            "summary": {
                                "total_cpu_percent": self.latest_snapshot.get("total_cpu_percent", 0.0),
                                "mem_used_percent": self.latest_snapshot.get("mem_used_percent", 0.0),
                                "mem_used_gb": float(self.latest_snapshot.get("mem_used_kb", 0)) / (1024.0 * 1024.0),
                                "mem_total_gb": float(self.latest_snapshot.get("mem_total_kb", 0)) / (1024.0 * 1024.0),
                                "disk_read_kbps": self.latest_snapshot.get("disk_read_kbps", 0.0),
                                "disk_write_kbps": self.latest_snapshot.get("disk_write_kbps", 0.0),
                                "open_alerts": open_tot,
                            },
                        }
                    )
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Tab 2: Processes (Applications / System Processes / All Processes)
    # ------------------------------------------------------------------
    def _build_processes_tab(self) -> QWidget:
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(14)

        tb_card = QFrame()
        tb_card.setObjectName("PanelCard")
        tb_root = QVBoxLayout(tb_card)
        tb_root.setContentsMargins(14, 12, 14, 12)
        tb_root.setSpacing(10)

        row1 = QHBoxLayout()
        row1.setSpacing(10)

        cat_wrap = QFrame()
        cat_wrap.setObjectName("RecessedWell")
        cat_l = QHBoxLayout(cat_wrap)
        cat_l.setContentsMargins(4, 4, 4, 4)
        cat_l.setSpacing(4)
        self.proc_cat_btns: dict[str, QPushButton] = {}
        for cat_key, cat_lbl, min_w in (
            ("applications", "Applications", 104),
            ("system", "System Processes", 136),
            ("all", "All Processes", 112),
        ):
            btn = QPushButton(cat_lbl)
            btn.setObjectName("SegBtnActive" if cat_key == self.proc_category else "SegBtn")
            btn.setFixedHeight(28)
            btn.setMinimumWidth(min_w)
            btn.clicked.connect(lambda _c=False, ck=cat_key: self._set_proc_category(ck))
            self.proc_cat_btns[cat_key] = btn
            cat_l.addWidget(btn)

        self.proc_search = QLineEdit()
        self.proc_search.setFixedHeight(34)
        self.proc_search.setPlaceholderText("Search processes by name, PID, PPID, or cmdline...")
        self.proc_search.textChanged.connect(self._render_processes)

        self.proc_cat_summary = QLabel("0 Apps · 0 System")
        self.proc_cat_summary.setObjectName("PillMeta")
        self.proc_cat_summary.setFixedHeight(30)

        row1.addWidget(cat_wrap)
        row1.addWidget(self.proc_search, 1)
        row1.addWidget(self.proc_cat_summary)
        tb_root.addLayout(row1)

        row2 = QHBoxLayout()
        row2.setSpacing(10)

        self.proc_state_combo = QComboBox()
        self.proc_state_combo.addItems(["ALL", "R", "S", "D", "Z", "T", "I"])
        self.proc_state_combo.setFixedSize(88, 34)
        self.proc_state_combo.currentTextChanged.connect(self._render_processes)

        self.proc_view_btn = QPushButton("View: Flat Table")
        self.proc_view_btn.setFixedHeight(34)
        self.proc_view_btn.setMinimumWidth(152)
        self.proc_view_btn.clicked.connect(self._toggle_proc_view)

        kill_btn = QPushButton("Kill Selected")
        kill_btn.setObjectName("DangerBtn")
        kill_btn.setFixedHeight(34)
        kill_btn.setMinimumWidth(116)
        kill_btn.clicked.connect(lambda: self._kill_selected_process(default_sudo=False))

        kill_sudo_btn = QPushButton("Kill Selected (Sudo)")
        kill_sudo_btn.setObjectName("DangerBtn")
        kill_sudo_btn.setFixedHeight(34)
        kill_sudo_btn.setMinimumWidth(156)
        kill_sudo_btn.clicked.connect(lambda: self._kill_selected_process(default_sudo=True))

        row2.addWidget(self.proc_state_combo)
        row2.addWidget(self.proc_view_btn)
        row2.addStretch(1)
        row2.addWidget(kill_btn)
        row2.addWidget(kill_sudo_btn)
        tb_root.addLayout(row2)
        v.addWidget(tb_card)

        tbl_card = QFrame()
        tbl_card.setObjectName("PanelCard")
        apply_clay_shadow(tbl_card, blur=22, y_offset=6, alpha=85)
        tl = QVBoxLayout(tbl_card)
        tl.setContentsMargins(14, 14, 14, 14)

        self.proc_stack = QStackedWidget()
        self.proc_table = QTableWidget(0, 10)
        self.proc_table.setHorizontalHeaderLabels(
            ["Name", "PID", "PPID", "State", "CPU %", "RSS (MB)", "Threads", "Type", "Cmdline", "Actions"]
        )
        self.proc_table.setIconSize(QSize(20, 20))
        self.proc_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.proc_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.proc_table.setAlternatingRowColors(True)
        self.proc_table.verticalHeader().setVisible(False)
        self.proc_table.verticalHeader().setDefaultSectionSize(38)
        self.proc_table.horizontalHeader().setSectionResizeMode(8, QHeaderView.ResizeMode.Stretch)
        self.proc_table.setColumnWidth(0, 232)
        self.proc_table.setColumnWidth(1, 64)
        self.proc_table.setColumnWidth(2, 64)
        self.proc_table.setColumnWidth(3, 52)
        self.proc_table.setColumnWidth(4, 68)
        self.proc_table.setColumnWidth(5, 78)
        self.proc_table.setColumnWidth(6, 66)
        self.proc_table.setColumnWidth(7, 74)
        self.proc_table.setColumnWidth(9, 86)
        self.proc_table.cellDoubleClicked.connect(self._inspect_proc_row)

        self.proc_tree = QTreeWidget()
        self.proc_tree.setIconSize(QSize(18, 18))
        self.proc_tree.setHeaderLabels(["Name (Tree)", "PID", "PPID", "State", "CPU %", "RSS (MB)", "Cmdline"])
        self.proc_tree.setAlternatingRowColors(True)
        self.proc_tree.itemDoubleClicked.connect(self._inspect_proc_tree_item)

        self.proc_stack.addWidget(self.proc_table)
        self.proc_stack.addWidget(self.proc_tree)
        tl.addWidget(self.proc_stack, 1)
        v.addWidget(tbl_card, 1)
        return w

    # ------------------------------------------------------------------
    # Tab 3: Zombie Monitor
    # ------------------------------------------------------------------
    def _build_zombies_tab(self) -> QWidget:
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(14)

        hdr_card = QFrame()
        hdr_card.setObjectName("PanelCard")
        hl = QVBoxLayout(hdr_card)
        hl.setContentsMargins(18, 14, 18, 14)
        hl.setSpacing(6)

        top = QHBoxLayout()
        t_lbl = QLabel("Live Zombie Process Detector (State == 'Z')")
        t_lbl.setObjectName("PageTitle")
        self.zombie_banner = QLabel("● No Zombies Active")
        self.zombie_banner.setObjectName("PillOk")
        self.zombie_banner.setFixedHeight(30)
        top.addWidget(t_lbl)
        top.addStretch(1)
        top.addWidget(self.zombie_banner)
        hl.addLayout(top)

        note = QLabel(
            "A Linux zombie process occurs when a child terminates via exit() and stays in the process table "
            "until its parent calls wait()/waitpid(). Use 'Kill / Reap (Sudo)' to signal or terminate the parent."
        )
        note.setWordWrap(True)
        note.setObjectName("MutedLabel")
        hl.addWidget(note)
        v.addWidget(hdr_card)

        tbl_card = QFrame()
        tbl_card.setObjectName("PanelCard")
        apply_clay_shadow(tbl_card, blur=22, y_offset=6, alpha=85)
        tl = QVBoxLayout(tbl_card)
        tl.setContentsMargins(14, 14, 14, 14)

        self.zombie_stack = QStackedWidget()
        empty_z = _make_empty_well(
            ["Zombie PID", "Parent PID (PPID)", "UID", "Name", "Cmdline", "Actions"],
            "check_circle",
            "#34D399",
            "Process Table Clean",
            f"Zero unreaped child processes detected on {socket.gethostname()}. The kernel process table is healthy.",
        )

        self.zombie_table = QTableWidget(0, 6)
        self.zombie_table.setHorizontalHeaderLabels(
            ["Zombie PID", "Parent PID (PPID)", "UID", "Name", "Cmdline", "Actions"]
        )
        self.zombie_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.zombie_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.zombie_table.setAlternatingRowColors(True)
        self.zombie_table.verticalHeader().setVisible(False)
        self.zombie_table.verticalHeader().setDefaultSectionSize(38)
        self.zombie_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.zombie_table.setColumnWidth(5, 152)

        self.zombie_stack.addWidget(empty_z)
        self.zombie_stack.addWidget(self.zombie_table)
        tl.addWidget(self.zombie_stack, 1)
        v.addWidget(tbl_card, 1)
        return w

    # ------------------------------------------------------------------
    # Tab 4: File Integrity (FIM)
    # ------------------------------------------------------------------
    def _build_fim_tab(self) -> QWidget:
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(14)

        tb_card = QFrame()
        tb_card.setObjectName("PanelCard")
        tb = QHBoxLayout(tb_card)
        tb.setContentsMargins(14, 12, 14, 12)
        tb.setSpacing(10)

        self.fim_path_input = QLineEdit()
        self.fim_path_input.setFixedHeight(34)
        self.fim_path_input.setPlaceholderText("/path/to/monitored_file (no .. traversal, no /proc)")

        browse_btn = QPushButton("Browse File...")
        browse_btn.setFixedHeight(34)
        browse_btn.setMinimumWidth(114)
        browse_btn.clicked.connect(self._browse_fim_file)

        add_btn = QPushButton("Add Watch && Baseline")
        add_btn.setObjectName("PrimarySoftBtn")
        add_btn.setFixedHeight(34)
        add_btn.setMinimumWidth(164)
        add_btn.clicked.connect(self._add_fim_watch)

        scan_btn = QPushButton("Force Full Scan")
        scan_btn.setFixedHeight(34)
        scan_btn.setMinimumWidth(128)
        scan_btn.clicked.connect(self._force_fim_scan)

        tb.addWidget(self.fim_path_input, 1)
        tb.addWidget(browse_btn)
        tb.addWidget(add_btn)
        tb.addWidget(scan_btn)
        v.addWidget(tb_card)

        self.fim_feedback = QLabel("")
        self.fim_feedback.setObjectName("MutedLabel")
        self.fim_feedback.hide()
        v.addWidget(self.fim_feedback)

        tbl_card = QFrame()
        tbl_card.setObjectName("PanelCard")
        apply_clay_shadow(tbl_card, blur=22, y_offset=6, alpha=85)
        tl = QVBoxLayout(tbl_card)
        tl.setContentsMargins(14, 14, 14, 14)

        self.fim_stack = QStackedWidget()
        empty_fim = _make_empty_well(
            ["Path", "Status", "SHA-256 (Prefix)", "Size", "Mode", "UID:GID", "Updated", "Actions"],
            "shield",
            "#38BDF8",
            "No Files Under Baseline Watch",
            "Enter an absolute path above (such as /etc/passwd or /etc/ssh/sshd_config) and click Add Watch & Baseline to record its cryptographic SHA-256 hash.",
        )

        self.fim_table = QTableWidget(0, 8)
        self.fim_table.setHorizontalHeaderLabels(
            ["Path", "Status", "SHA-256 (Prefix)", "Size", "Mode", "UID:GID", "Updated", "Actions"]
        )
        self.fim_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.fim_table.setAlternatingRowColors(True)
        self.fim_table.verticalHeader().setVisible(False)
        self.fim_table.verticalHeader().setDefaultSectionSize(40)
        self.fim_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.fim_table.setColumnWidth(7, 196)

        self.fim_stack.addWidget(empty_fim)
        self.fim_stack.addWidget(self.fim_table)
        tl.addWidget(self.fim_stack, 1)
        v.addWidget(tbl_card, 1)
        return w

    # ------------------------------------------------------------------
    # Tab 5: Security Alerts
    # ------------------------------------------------------------------
    def _build_alerts_tab(self) -> QWidget:
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(14)

        tb_card = QFrame()
        tb_card.setObjectName("PanelCard")
        tb = QHBoxLayout(tb_card)
        tb.setContentsMargins(14, 12, 14, 12)
        tb.setSpacing(10)

        self.alert_search = QLineEdit()
        self.alert_search.setFixedHeight(34)
        self.alert_search.setPlaceholderText("Search rule, resource, or summary...")

        self.alert_sev_combo = QComboBox()
        self.alert_sev_combo.addItems(["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
        self.alert_sev_combo.setFixedSize(102, 34)

        self.alert_st_combo = QComboBox()
        self.alert_st_combo.addItems(["ALL", "OPEN", "ACKNOWLEDGED", "RESOLVED"])
        self.alert_st_combo.setFixedSize(128, 34)

        ref_btn = QPushButton("Refresh")
        ref_btn.setFixedHeight(34)
        ref_btn.setMinimumWidth(86)
        ref_btn.clicked.connect(self._refresh_alerts)

        exp_csv_btn = QPushButton("Export CSV...")
        exp_csv_btn.setFixedHeight(34)
        exp_csv_btn.setMinimumWidth(112)
        exp_csv_btn.clicked.connect(lambda: self._export_report("csv"))

        exp_json_btn = QPushButton("Export JSON...")
        exp_json_btn.setFixedHeight(34)
        exp_json_btn.setMinimumWidth(118)
        exp_json_btn.clicked.connect(lambda: self._export_report("json"))

        self.alert_search.textChanged.connect(self._refresh_alerts)
        self.alert_sev_combo.currentTextChanged.connect(self._refresh_alerts)
        self.alert_st_combo.currentTextChanged.connect(self._refresh_alerts)

        tb.addWidget(self.alert_search, 1)
        tb.addWidget(self.alert_sev_combo)
        tb.addWidget(self.alert_st_combo)
        tb.addWidget(ref_btn)
        tb.addWidget(exp_csv_btn)
        tb.addWidget(exp_json_btn)
        v.addWidget(tb_card)

        tbl_card = QFrame()
        tbl_card.setObjectName("PanelCard")
        apply_clay_shadow(tbl_card, blur=22, y_offset=6, alpha=85)
        tl = QVBoxLayout(tbl_card)
        tl.setContentsMargins(14, 14, 14, 14)

        self.alerts_table = QTableWidget(0, 8)
        self.alerts_table.setHorizontalHeaderLabels(
            ["ID", "Timestamp", "Rule", "Severity", "Resource", "Summary", "Status", "Actions"]
        )
        self.alerts_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.alerts_table.setAlternatingRowColors(True)
        self.alerts_table.verticalHeader().setVisible(False)
        self.alerts_table.verticalHeader().setDefaultSectionSize(42)
        self.alerts_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.alerts_table.setColumnWidth(0, 44)
        self.alerts_table.setColumnWidth(1, 150)
        self.alerts_table.setColumnWidth(2, 134)
        self.alerts_table.setColumnWidth(3, 86)
        self.alerts_table.setColumnWidth(4, 155)
        self.alerts_table.setColumnWidth(6, 102)
        self.alerts_table.setColumnWidth(7, 114)
        tl.addWidget(self.alerts_table, 1)
        v.addWidget(tbl_card, 1)
        return w

    # ------------------------------------------------------------------
    # Tab 6: Audit & Lab
    # ------------------------------------------------------------------
    def _build_lab_audit_tab(self) -> QWidget:
        splitter = QSplitter(Qt.Orientation.Horizontal)

        left = QFrame()
        left.setObjectName("PanelCard")
        apply_clay_shadow(left, blur=22, y_offset=6, alpha=85)
        lv = QVBoxLayout(left)
        lv.setContentsMargins(18, 16, 18, 16)
        lv.setSpacing(12)
        lh = QLabel("Controlled OS Lab & Native Syscall Demonstrator")
        lh.setObjectName("SectionTitle")
        lv.addWidget(lh)

        grid = QGridLayout()
        grid.setSpacing(10)
        scenarios = [
            ("Run All 6 Lab Tests", "all", True),
            ("1. Harmless Process", "harmless_process", False),
            ("2. Parent-Child PPID", "parent_child", False),
            ("3. FIM Modify", "fim_modify", False),
            ("4. FIM Delete", "fim_delete", False),
            ("5. Controlled Zombie", "controlled_zombie", False),
            ("6. Export Verify", "export_reports", False),
        ]
        for idx, (label, sc, primary) in enumerate(scenarios):
            btn = QPushButton(label)
            btn.setFixedHeight(36)
            if primary:
                btn.setObjectName("PrimarySoftBtn")
            btn.clicked.connect(lambda _chk=False, s=sc: self._run_lab_scenario(s))
            grid.addWidget(btn, idx // 2, idx % 2)

        sys_btn = QPushButton("Run C++ Syscall Demo")
        sys_btn.setFixedHeight(36)
        sys_btn.clicked.connect(self._run_syscall_demo)
        grid.addWidget(sys_btn, 3, 1)
        lv.addLayout(grid)

        self.lab_output = QPlainTextEdit()
        self.lab_output.setReadOnly(True)
        self.lab_output.setFont(make_mono_font(10))
        self.lab_output.setPlainText("Select a controlled lab scenario or run the C++ syscall demo.")
        lv.addWidget(self.lab_output, 1)

        right = QFrame()
        right.setObjectName("PanelCard")
        apply_clay_shadow(right, blur=22, y_offset=6, alpha=85)
        rv = QVBoxLayout(right)
        rv.setContentsMargins(18, 16, 18, 16)
        rv.setSpacing(10)

        at_lbl = QLabel("Tamper-Evident Audit Log (SHA-256 Chain)")
        at_lbl.setObjectName("SectionTitle")
        rv.addWidget(at_lbl)

        self.audit_banner = QLabel("Click 'Verify Hash Chain' to cryptographically validate every audit record.")
        self.audit_banner.setObjectName("MutedLabel")
        self.audit_banner.setWordWrap(True)
        rv.addWidget(self.audit_banner)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(10)
        ver_btn = QPushButton("Verify Hash Chain")
        ver_btn.setObjectName("PrimarySoftBtn")
        ver_btn.setFixedHeight(34)
        ver_btn.setMinimumWidth(148)
        ver_btn.clicked.connect(self._verify_audit)
        ref_btn = QPushButton("Refresh")
        ref_btn.setFixedHeight(34)
        ref_btn.setMinimumWidth(88)
        ref_btn.clicked.connect(self._refresh_audit)
        btn_row.addWidget(ver_btn)
        btn_row.addWidget(ref_btn)
        btn_row.addStretch(1)
        rv.addLayout(btn_row)

        self.audit_table = QTableWidget(0, 7)
        self.audit_table.setHorizontalHeaderLabels(["ID", "Timestamp", "Actor", "Action", "Resource", "Outcome", "Entry Hash"])
        self.audit_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.audit_table.setAlternatingRowColors(True)
        self.audit_table.verticalHeader().setVisible(False)
        self.audit_table.verticalHeader().setDefaultSectionSize(36)
        self.audit_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.audit_table.setColumnWidth(0, 42)
        self.audit_table.setColumnWidth(1, 146)
        self.audit_table.setColumnWidth(2, 102)
        self.audit_table.setColumnWidth(3, 128)
        self.audit_table.setColumnWidth(5, 82)
        self.audit_table.setColumnWidth(6, 130)
        rv.addWidget(self.audit_table, 1)

        splitter.addWidget(left)
        splitter.addWidget(right)
        splitter.setSizes([470, 710])
        return splitter

    # ------------------------------------------------------------------
    # Live Data Updates & Handlers
    # ------------------------------------------------------------------
    def _on_connection_changed(self, ok: bool, _label: str) -> None:
        _set_pill_style(
            self.conn_pill,
            "PillOk" if ok else "PillCrit",
            "● LIVE · 0 Open Ports" if ok else "● RECONNECTING",
        )

    def _on_frame(self, frame: dict[str, Any]) -> None:
        snap = frame.get("snapshot") or {}
        summary = frame.get("summary") or {}
        hist = frame.get("history") or []
        live_hw = frame.get("live_hw") or {}

        self.latest_snapshot = snap
        self.latest_history = hist

        procs = summary.get("process_count", snap.get("process_count", 0))
        zombies = summary.get("zombie_count", snap.get("zombie_count", 0))
        fim_cnt = summary.get("fim_watch_count", 0)
        open_al = summary.get("open_alerts", 0)
        cpu = float(summary.get("total_cpu_percent", snap.get("total_cpu_percent", 0.0)))
        mem_used_gb = float(summary.get("mem_used_gb", float(snap.get("mem_used_kb", 0)) / (1024.0 * 1024.0)))
        mem_total_gb = float(summary.get("mem_total_gb", float(snap.get("mem_total_kb", 0)) / (1024.0 * 1024.0)))
        disk_pct = float(summary.get("disk_used_percent", snap.get("disk_used_percent", 0.0)))
        disk_used_gb = float(summary.get("disk_used_gb", snap.get("disk_used_gb", 0.0)))
        disk_total_gb = float(summary.get("disk_total_gb", snap.get("disk_total_gb", 0.0)))
        disk_r = float(summary.get("disk_read_kbps", snap.get("disk_read_kbps", 0.0)))
        disk_w = float(summary.get("disk_write_kbps", snap.get("disk_write_kbps", 0.0)))
        gpu_pct = float(summary.get("gpu_usage_percent", live_hw.get("gpu_max_percent", 0.0)))

        self.kpi_procs.setText(str(procs))
        self.kpi_zombies.setText(str(zombies))
        self.kpi_fim.setText(str(fim_cnt))
        self.kpi_alerts.setText(str(open_al))

        cores_txt = ""
        if self.device_specs:
            cores_txt = f"{self.device_specs.get('cpu_physical_cores', '?')}C / {self.device_specs.get('cpu_logical_threads', '?')}T"
        self.cpu_chart.set_values([float(x.get("total_cpu_percent", 0.0)) for x in hist], cores_txt or f"{cpu:.1f}%")
        self.ram_chart.set_values(
            [float(x.get("mem_used_percent", 0.0)) for x in hist],
            f"{mem_used_gb:.2f} / {mem_total_gb:.2f} GB used",
        )

        live_gpus = live_hw.get("gpus") or []
        gpu_sub = "No GPU detected"
        if live_gpus:
            gpu_sub = " | ".join(
                f"{g.get('kind', '')[:4]}: {float(g.get('utilization_percent', 0.0)):.0f}%"
                for g in live_gpus[:2]
            )
        gpu_hist = [float(x.get("gpu_usage_percent", gpu_pct)) for x in hist] or [gpu_pct]
        self.gpu_chart.set_values(gpu_hist, gpu_sub)

        self.disk_chart.set_values(
            [float(x.get("disk_used_percent", disk_pct)) for x in hist],
            f"{disk_used_gb:.1f} / {disk_total_gb:.1f} GB · R:{disk_r:.0f} W:{disk_w:.0f} KB/s",
        )

        net_rx = float(summary.get("net_rx_kbps", live_hw.get("net_rx_kbps", 0.0)))
        net_tx = float(summary.get("net_tx_kbps", live_hw.get("net_tx_kbps", 0.0)))
        live_nets = live_hw.get("net_interfaces") or []
        net_hist = [float(x.get("net_rx_kbps", 0.0)) + float(x.get("net_tx_kbps", 0.0)) for x in hist] or [net_rx + net_tx]
        up_nics = [n.get("interface", "") for n in live_nets if n.get("operstate") == "UP"]
        net_sub = f"UP: {', '.join(up_nics)}" if up_nics else f"{len(live_nets)} adapter(s)"
        self.net_chart.set_values(
            net_hist,
            net_sub,
            value_text=f"↓{net_rx:.0f} ↑{net_tx:.0f} KB/s",
        )

        self._update_live_gpu_cards(live_gpus)
        self._update_live_net_traffic(live_nets)

        self._render_processes()
        self._render_zombies()
        self._update_live_analytics_from_frame(frame)

        if self._last_alert_count != -1 and open_al != self._last_alert_count:
            self._refresh_alerts()
            self._refresh_fim()
        self._last_alert_count = open_al

    def _set_proc_category(self, category: str) -> None:
        if category not in {"applications", "system", "all"}:
            return
        self.proc_category = category
        for ck, btn in self.proc_cat_btns.items():
            btn.setObjectName("SegBtnActive" if ck == category else "SegBtn")
            btn.style().unpolish(btn)
            btn.style().polish(btn)
        self._render_processes()

    def _toggle_proc_view(self) -> None:
        self.tree_mode = not self.tree_mode
        self.proc_view_btn.setText("View: Parent-Child Tree" if self.tree_mode else "View: Flat Table")
        self.proc_stack.setCurrentIndex(1 if self.tree_mode else 0)
        self._render_processes()

    def _classify_and_filter_processes(self) -> tuple[list[tuple[dict[str, Any], str, str, Any]], int, int]:
        procs = self.latest_snapshot.get("processes") or []
        q = self.proc_search.text().strip().lower()
        st = self.proc_state_combo.currentText()
        my_uid = os.getuid()
        app_cnt = 0
        sys_cnt = 0
        out: list[tuple[dict[str, Any], str, str, Any]] = []

        for p in procs:
            cat, display_name, icon = self.proc_catalog.classify_and_describe(p, my_uid)
            if cat == "applications":
                app_cnt += 1
            else:
                sys_cnt += 1

            if self.proc_category != "all" and cat != self.proc_category:
                continue
            if st != "ALL" and p.get("state") != st:
                continue
            if q:
                if (
                    q not in display_name.lower()
                    and q not in str(p.get("pid", ""))
                    and q not in str(p.get("ppid", ""))
                    and q not in str(p.get("name", "")).lower()
                    and q not in str(p.get("cmdline", "")).lower()
                ):
                    continue
            out.append((p, cat, display_name, icon))
        return out, app_cnt, sys_cnt

    def _filtered_processes(self) -> list[dict[str, Any]]:
        rows, _, _ = self._classify_and_filter_processes()
        return [p for p, _c, _n, _i in rows]

    def _render_processes(self) -> None:
        entries, app_cnt, sys_cnt = self._classify_and_filter_processes()
        if hasattr(self, "proc_cat_summary"):
            self.proc_cat_summary.setText(f"{app_cnt} Apps · {sys_cnt} System")

        if not self.tree_mode:
            selected_pid = None
            cur_row = self.proc_table.currentRow()
            if cur_row >= 0:
                cur_it = self.proc_table.item(cur_row, 0)
                if cur_it is not None:
                    pdata = cur_it.data(Qt.ItemDataRole.UserRole)
                    if isinstance(pdata, dict):
                        selected_pid = pdata.get("pid")
            vscroll = self.proc_table.verticalScrollBar().value()

            shown = entries[:180]
            self.proc_table.setRowCount(len(shown))
            restore_row = -1
            for r, (p, cat, display_name, icon) in enumerate(shown):
                if selected_pid is not None and p.get("pid") == selected_pid:
                    restore_row = r
                cpu_val = float(p.get("cpu_percent", 0.0))
                st_val = str(p.get("state", ""))
                cat_label = "App" if cat == "applications" else "System"

                name_item = QTableWidgetItem(icon, display_name)
                name_item.setData(Qt.ItemDataRole.UserRole, p)
                name_item.setFont(make_sans_font(10, QFont.Weight.DemiBold))
                name_item.setForeground(QColor("#F8FAFC" if cat == "applications" else "#E2E8F0"))
                self.proc_table.setItem(r, 0, name_item)

                vals = [
                    str(p.get("pid", "")),
                    str(p.get("ppid", "")),
                    st_val,
                    f"{cpu_val:.1f}",
                    f"{float(p.get('rss_kb', 0)) / 1024.0:.1f}",
                    str(p.get("threads", 1)),
                    cat_label,
                    str(p.get("cmdline", ""))[:85],
                ]
                for offset, val in enumerate(vals):
                    c = offset + 1
                    item = QTableWidgetItem(val)
                    item.setData(Qt.ItemDataRole.UserRole, p)
                    if c in (1, 2, 4, 5, 6):
                        item.setFont(make_mono_font(10))
                    if c == 3:
                        state_colors = {
                            "S": "#34D399",
                            "R": "#38BDF8",
                            "I": "#FBBF24",
                            "Z": "#F87171",
                            "D": "#FB7185",
                            "T": "#CBD5E1",
                        }
                        if val in state_colors:
                            item.setForeground(QColor(state_colors[val]))
                    elif c == 4 and cpu_val >= 5.0:
                        item.setForeground(QColor("#38BDF8"))
                    elif c == 7:
                        item.setForeground(QColor("#38BDF8" if cat == "applications" else "#94A3B8"))
                    self.proc_table.setItem(r, c, item)

                act_wrap = QWidget()
                hl = QHBoxLayout(act_wrap)
                hl.setContentsMargins(4, 2, 4, 2)
                hl.setAlignment(Qt.AlignmentFlag.AlignCenter)
                kill_btn = QPushButton("Kill")
                kill_btn.setObjectName("TableDangerBtn")
                kill_btn.setFixedSize(56, 24)
                kill_btn.clicked.connect(lambda _c=False, proc=p: self._open_kill_dialog(proc, default_sudo=False))
                hl.addWidget(kill_btn)
                self.proc_table.setCellWidget(r, 9, act_wrap)

            if restore_row >= 0:
                self.proc_table.selectRow(restore_row)
            self.proc_table.verticalScrollBar().setValue(vscroll)
        else:
            self.proc_tree.clear()
            items_by_pid: dict[int, QTreeWidgetItem] = {}
            for p, _cat, display_name, icon in entries:
                pid = int(p["pid"])
                it = QTreeWidgetItem([
                    display_name,
                    str(pid),
                    str(p.get("ppid", 0)),
                    str(p.get("state", "")),
                    f"{float(p.get('cpu_percent', 0.0)):.1f}",
                    f"{float(p.get('rss_kb', 0)) / 1024.0:.1f}",
                    str(p.get("cmdline", ""))[:80],
                ])
                it.setIcon(0, icon)
                it.setData(0, Qt.ItemDataRole.UserRole, p)
                items_by_pid[pid] = it
            for p, _cat, _dn, _ic in entries:
                pid = int(p["pid"])
                ppid = int(p.get("ppid", 0))
                it = items_by_pid[pid]
                if ppid in items_by_pid and ppid != pid:
                    items_by_pid[ppid].addChild(it)
                else:
                    self.proc_tree.addTopLevelItem(it)
            self.proc_tree.expandAll()

    def _inspect_proc_row(self, row: int, _col: int) -> None:
        item = self.proc_table.item(row, 0)
        if item:
            p = item.data(Qt.ItemDataRole.UserRole)
            DetailDialog(f"Process PID {p.get('pid')} ({p.get('name')})", p, self).exec()

    def _inspect_proc_tree_item(self, item: QTreeWidgetItem, _col: int) -> None:
        p = item.data(0, Qt.ItemDataRole.UserRole)
        if p:
            DetailDialog(f"Process PID {p.get('pid')} ({p.get('name')})", p, self).exec()

    def _kill_selected_process(self, default_sudo: bool = False) -> None:
        proc: dict[str, Any] | None = None
        if not self.tree_mode:
            row = self.proc_table.currentRow()
            if row >= 0:
                it = self.proc_table.item(row, 0)
                if it is not None:
                    proc = it.data(Qt.ItemDataRole.UserRole)
        else:
            it = self.proc_tree.currentItem()
            if it is not None:
                proc = it.data(0, Qt.ItemDataRole.UserRole)

        if not isinstance(proc, dict):
            QMessageBox.information(self, "Select Process", "Select a process row first.")
            return
        self._open_kill_dialog(proc, default_sudo=default_sudo)

    def _open_kill_dialog(
        self,
        proc: dict[str, Any],
        default_sudo: bool = False,
        zombie_mode: bool = False,
    ) -> None:
        dlg = KillProcessDialog(self.client, proc, default_sudo=default_sudo, zombie_mode=zombie_mode, parent=self)
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.did_kill:
            self._refresh_audit()

    def _render_zombies(self) -> None:
        zombies = [p for p in (self.latest_snapshot.get("processes") or []) if p.get("state") == "Z"]
        if zombies:
            _set_pill_style(self.zombie_banner, "PillCrit", f"● {len(zombies)} Zombie(s) Detected")
            self.zombie_stack.setCurrentIndex(1)
        else:
            _set_pill_style(self.zombie_banner, "PillOk", "● No Zombies Active")
            self.zombie_stack.setCurrentIndex(0)

        self.zombie_table.setRowCount(len(zombies))
        for r, z in enumerate(zombies):
            for c, val in enumerate([z.get("pid"), z.get("ppid"), z.get("uid"), z.get("name"), z.get("cmdline")]):
                it = QTableWidgetItem(str(val or ""))
                if c in (0, 1, 2):
                    it.setFont(make_mono_font(10))
                self.zombie_table.setItem(r, c, it)

            act_wrap = QWidget()
            hl = QHBoxLayout(act_wrap)
            hl.setContentsMargins(4, 2, 4, 2)
            hl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            reap_btn = QPushButton("Kill / Reap (Sudo)")
            reap_btn.setObjectName("TableDangerBtn")
            reap_btn.setFixedSize(134, 26)
            reap_btn.clicked.connect(lambda _c=False, zp=z: self._open_kill_dialog(zp, default_sudo=True, zombie_mode=True))
            hl.addWidget(reap_btn)
            self.zombie_table.setCellWidget(r, 5, act_wrap)

    def _refresh_all_hardware(self) -> None:
        self._refresh_device_specs()
        self._refresh_hardware_inventory()
        if self.pages.currentIndex() == 1:
            self._refresh_analytics()

    def _refresh_hardware_inventory(self) -> None:
        try:
            inv = self.client.call("get_hardware_inventory")
            if not isinstance(inv, dict):
                return
            self.hw_inventory = inv
            self._render_disks(inv.get("disks") or [])
            self._render_memory_slots(inv.get("memory") or {})
            self._rebuild_gpu_cards(inv.get("gpus") or [])
            self._render_network_table(inv.get("network") or [])
        except Exception:
            pass

    def _run_deep_hardware_scan(self) -> None:
        self.deep_scan_btn.setEnabled(False)
        self.deep_scan_btn.setText("Scanning Hardware (Sudo)...")
        QApplication.processEvents()
        try:
            inv = self.client.call("deep_hardware_scan", {}, timeout=60.0)
            if isinstance(inv, dict):
                self.hw_inventory = inv
                self._render_disks(inv.get("disks") or [])
                self._render_memory_slots(inv.get("memory") or {})
                self._rebuild_gpu_cards(inv.get("gpus") or [])
                self._render_network_table(inv.get("network") or [])
                self._refresh_audit()
        except Exception as exc:
            QMessageBox.warning(self, "Deep Hardware Scan", str(exc))
        finally:
            self.deep_scan_btn.setEnabled(True)
            self.deep_scan_btn.setText(" Deep Hardware Scan (Sudo)")

    def _render_disks(self, disks: list[dict[str, Any]]) -> None:
        self._disks_data = disks
        self.disks_table.blockSignals(True)
        self.disks_table.setRowCount(len(disks))
        target_row = 0 if disks else -1
        for r, d in enumerate(disks):
            if self._selected_disk_name and d.get("name") == self._selected_disk_name:
                target_row = r
            temp = d.get("temp_c")
            temp_str = f"{temp:.1f}°C" if isinstance(temp, (int, float)) else "—"
            hp = d.get("health_percent")
            health_txt = str(d.get("health_status", "UNKNOWN"))
            if isinstance(hp, (int, float)):
                health_txt += f" ({hp}%)"
            parts_cnt = len(d.get("partitions") or [])
            vals = [
                str(d.get("path", "")),
                str(d.get("model", "")),
                str(d.get("capacity_label", "")),
                f"{d.get('transport', '')} ({d.get('partition_table', 'GPT')})",
                str(d.get("serial", "")),
                temp_str,
                health_txt,
                f"{parts_cnt} partition(s)",
            ]
            for c, val in enumerate(vals):
                it = QTableWidgetItem(val)
                it.setData(Qt.ItemDataRole.UserRole, d)
                if c in (0, 4, 5):
                    it.setFont(make_mono_font(10))
                if c == 6:
                    st = str(d.get("health_status", ""))
                    if st == "HEALTHY":
                        it.setForeground(QColor("#34D399"))
                    elif st in {"WARNING", "CRITICAL"}:
                        it.setForeground(QColor("#F87171"))
                self.disks_table.setItem(r, c, it)
        self.disks_table.blockSignals(False)

        if target_row >= 0:
            self.disks_table.resizeColumnsToContents()
            self.disks_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
            self.disks_table.selectRow(target_row)
            self._select_disk_row(target_row)
        else:
            self.partitions_table.setRowCount(0)

    def _on_disk_selected(self) -> None:
        row = self.disks_table.currentRow()
        if row >= 0:
            self._select_disk_row(row)

    def _select_disk_row(self, row: int) -> None:
        if row < 0 or row >= len(self._disks_data):
            return
        disk = self._disks_data[row]
        self._selected_disk_name = str(disk.get("name", ""))
        self.disk_detail_title.setText(
            f"Partitions & Format Types — {disk.get('path')} ({disk.get('model')} · Serial: {disk.get('serial')})"
        )
        self.disk_health_detail.setText(
            f"Health: {disk.get('health_status')} · {disk.get('health_summary')} · FW: {disk.get('firmware')}"
        )

        parts = disk.get("partitions") or []
        self.partitions_table.setRowCount(len(parts))
        for r, pt in enumerate(parts):
            used_gb = pt.get("used_gb")
            avail_gb = pt.get("avail_gb")
            use_pct = pt.get("use_percent")
            if isinstance(used_gb, (int, float)) and isinstance(avail_gb, (int, float)):
                usage_str = f"{used_gb:.1f} GB used / {avail_gb:.1f} GB free ({use_pct or 0:.0f}%)"
            else:
                usage_str = "—"

            fmt_str = str(pt.get("fstype", "Unknown"))
            if pt.get("fsver"):
                fmt_str = f"{fmt_str} ({pt.get('fsver')})"

            vals = [
                str(pt.get("path", pt.get("name", ""))),
                fmt_str,
                str(pt.get("part_type", "")),
                f"{float(pt.get('size_gb', 0.0)):.2f} GB",
                usage_str,
                str(pt.get("mountpoint", "Not Mounted")),
                str(pt.get("label", "—")),
                str(pt.get("uuid", "—")),
            ]
            for c, val in enumerate(vals):
                it = QTableWidgetItem(val)
                if c in (0, 3, 7):
                    it.setFont(make_mono_font(10))
                if c == 1 and "Unmounted" not in val:
                    it.setForeground(QColor("#34D399"))
                self.partitions_table.setItem(r, c, it)
        self.partitions_table.resizeColumnsToContents()
        self.partitions_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)

    def _inspect_disk_row(self, row: int, _col: int) -> None:
        if 0 <= row < len(self._disks_data):
            d = self._disks_data[row]
            DetailDialog(f"Disk Details — {d.get('path')} ({d.get('model')})", d, self).exec()

    def _render_memory_slots(self, mem: dict[str, Any]) -> None:
        total_gb = float(mem.get("total_gb", 0.0))
        slots = mem.get("slots") or []
        pop_cnt = int(mem.get("populated_slots", 0))
        slot_cnt = int(mem.get("slot_count", 0))

        if slot_cnt > 0:
            _set_pill_style(
                self.ram_summary_label,
                "PillOk",
                f"{total_gb:.1f} GB · {pop_cnt} / {slot_cnt} Slots Populated",
            )
        else:
            _set_pill_style(
                self.ram_summary_label,
                "PillWarn",
                f"{total_gb:.1f} GB Total (Sudo needed for DIMM slots)",
            )
        self.ram_sudo_btn.setVisible(slot_cnt == 0 or mem.get("source") == "deep-scan-cache")

        if slots:
            self.ram_slots_table.setRowCount(len(slots))
            for r, s in enumerate(slots):
                pn = str(s.get("part_number") or "").strip()
                sn = str(s.get("serial_number") or "").strip()
                ps_txt = " / ".join(x for x in (pn, sn) if x) or "—"
                spd = s.get("configured_speed_mts") or s.get("speed_mts") or "—"
                vals = [
                    str(s.get("slot", "")),
                    str(s.get("size_label", "")),
                    str(s.get("type", "—")),
                    str(spd),
                    str(s.get("manufacturer") or "—"),
                    ps_txt,
                ]
                for c, val in enumerate(vals):
                    it = QTableWidgetItem(val)
                    if c in (3, 5):
                        it.setFont(make_mono_font(10))
                    if not s.get("populated", True):
                        it.setForeground(QColor("#64748B"))
                    self.ram_slots_table.setItem(r, c, it)
        else:
            self.ram_slots_table.setRowCount(1)
            self.ram_slots_table.setItem(0, 0, QTableWidgetItem("DMI / SMBIOS"))
            self.ram_slots_table.setItem(0, 1, QTableWidgetItem(f"{total_gb:.1f} GB"))
            self.ram_slots_table.setItem(0, 2, QTableWidgetItem("Restricted"))
            self.ram_slots_table.setItem(0, 3, QTableWidgetItem("—"))
            self.ram_slots_table.setItem(0, 4, QTableWidgetItem("Requires Sudo"))
            self.ram_slots_table.setItem(0, 5, QTableWidgetItem("Click 'Scan RAM Slots (Sudo)' for per-slot DIMM specs"))
        self.ram_slots_table.resizeColumnsToContents()
        self.ram_slots_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)

    def _rebuild_gpu_cards(self, gpus: list[dict[str, Any]]) -> None:
        while self.gpu_cards_layout.count():
            item = self.gpu_cards_layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.deleteLater()
        self.gpu_charts.clear()
        self.gpu_detail_labels.clear()

        if not gpus:
            lbl = QLabel("No GPU adapters reported in /sys/class/drm.")
            lbl.setObjectName("MutedLabel")
            self.gpu_cards_layout.addWidget(lbl)
            return

        for g in gpus:
            gid = str(g.get("id") or g.get("card") or g.get("name"))
            box = QFrame()
            box.setObjectName("SubCard")
            bv = QVBoxLayout(box)
            bv.setContentsMargins(14, 12, 14, 12)
            bv.setSpacing(6)

            top = QHBoxLayout()
            name_lbl = QLabel(str(g.get("name", gid)))
            name_lbl.setStyleSheet("font-weight: 700; font-size: 14px; color: #F8FAFC;")
            kind = str(g.get("kind", "GPU")).upper()
            kind_badge = QLabel(kind)
            kind_badge.setObjectName("PillOk" if kind == "DEDICATED" else "PillMeta")
            drv_lbl = QLabel(
                f"Driver: {g.get('driver', '')}"
                + (f" ({g.get('driver_version')})" if g.get("driver_version") else "")
                + f" · PCI: {g.get('pci_slot', '')}"
            )
            drv_lbl.setObjectName("MutedLabel")
            top.addWidget(name_lbl)
            top.addStretch(1)
            top.addWidget(kind_badge)
            bv.addLayout(top)
            bv.addWidget(drv_lbl)

            stroke = "#34D399" if kind == "DEDICATED" else "#38BDF8"
            chart = SparklineWidget(f"{g.get('vendor', '')} {kind.title()} Utilization", stroke)
            chart.setMinimumHeight(104)
            chart.setMaximumHeight(118)
            bv.addWidget(chart)

            detail_lbl = QLabel("")
            detail_lbl.setWordWrap(True)
            detail_lbl.setObjectName("MutedLabel")
            bv.addWidget(detail_lbl)

            self.gpu_charts[gid] = chart
            self.gpu_detail_labels[gid] = detail_lbl
            self.gpu_util_history.setdefault(gid, []).append(float(g.get("utilization_percent", 0.0)))
            self.gpu_cards_layout.addWidget(box)

        self._update_live_gpu_cards(gpus)

    def _update_live_gpu_cards(self, gpus: list[dict[str, Any]]) -> None:
        if not gpus:
            return
        if not self.gpu_charts:
            self._rebuild_gpu_cards(gpus)
            return

        for g in gpus:
            gid = str(g.get("id") or g.get("card") or g.get("name"))
            chart = self.gpu_charts.get(gid)
            detail_lbl = self.gpu_detail_labels.get(gid)
            if chart is None or detail_lbl is None:
                continue

            util = float(g.get("utilization_percent", 0.0))
            hist = self.gpu_util_history.setdefault(gid, [])
            hist.append(util)
            if len(hist) > 60:
                del hist[:-60]

            sub_bits = []
            if isinstance(g.get("vram_used_mb"), (int, float)) and isinstance(g.get("vram_total_mb"), (int, float)):
                sub_bits.append(f"VRAM: {g['vram_used_mb']:.0f}/{g['vram_total_mb']:.0f} MB")
            if isinstance(g.get("clock_mhz"), (int, float)):
                mx = f"/{g['max_clock_mhz']:.0f}" if isinstance(g.get("max_clock_mhz"), (int, float)) else ""
                sub_bits.append(f"Core: {g['clock_mhz']:.0f}{mx} MHz")
            if isinstance(g.get("temp_c"), (int, float)):
                sub_bits.append(f"{g['temp_c']:.1f}°C")
            chart.set_values(hist, " · ".join(sub_bits) or f"{util:.1f}%")

            spec_bits = []
            if isinstance(g.get("mem_clock_mhz"), (int, float)):
                spec_bits.append(f"Mem Clock: {g['mem_clock_mhz']:.0f} MHz")
            if isinstance(g.get("power_w"), (int, float)):
                pl = f"/{g['power_limit_w']:.0f}W" if isinstance(g.get("power_limit_w"), (int, float)) else ""
                spec_bits.append(f"Power: {g['power_w']:.1f}W{pl}")
            if g.get("pstate"):
                spec_bits.append(f"P-State: {g['pstate']}")
            if g.get("displays"):
                spec_bits.append("Displays: " + ", ".join(g["displays"]))
            if g.get("pci_id"):
                spec_bits.append(f"ID: {g['pci_id']}")
            detail_lbl.setText(" · ".join(spec_bits) if spec_bits else "Active DRM adapter")

    def _render_network_table(self, nets: list[dict[str, Any]]) -> None:
        self._net_row_by_iface.clear()
        self.net_table.setRowCount(len(nets))
        for r, n in enumerate(nets):
            ifname = str(n.get("interface", ""))
            self._net_row_by_iface[ifname] = r
            ips = ", ".join((n.get("ipv4") or []) + (n.get("ipv6") or [])[:1]) or "—"
            state = str(n.get("operstate", ""))
            traf = f"↓ {float(n.get('rx_kbps', 0.0)):.1f}  ↑ {float(n.get('tx_kbps', 0.0)):.1f} KB/s"
            vals = [
                ifname,
                f"{n.get('hardware', ifname)} ({n.get('driver', '—')})",
                str(n.get("kind", "")),
                state,
                ips,
                str(n.get("gateway", "—")),
                str(n.get("mac", "—")),
                str(n.get("link_summary", "")),
                traf,
            ]
            for c, val in enumerate(vals):
                it = QTableWidgetItem(val)
                if c in (0, 4, 5, 6, 8):
                    it.setFont(make_mono_font(10))
                if c == 3:
                    it.setForeground(QColor("#34D399" if state == "UP" else "#FBBF24"))
                self.net_table.setItem(r, c, it)
        self.net_table.resizeColumnsToContents()
        self.net_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)

    def _update_live_net_traffic(self, live_nets: list[dict[str, Any]]) -> None:
        for n in live_nets:
            r = self._net_row_by_iface.get(str(n.get("interface", "")))
            if r is None or r >= self.net_table.rowCount():
                continue
            traf = f"↓ {float(n.get('rx_kbps', 0.0)):.1f}  ↑ {float(n.get('tx_kbps', 0.0)):.1f} KB/s"
            it = self.net_table.item(r, 8)
            if it is not None:
                it.setText(traf)
            st = str(n.get("operstate", ""))
            st_it = self.net_table.item(r, 3)
            if st_it is not None and st:
                st_it.setText(st)
                st_it.setForeground(QColor("#34D399" if st == "UP" else "#FBBF24"))

    def _browse_fim_file(self) -> None:
        chosen, _ = QFileDialog.getOpenFileName(self, "Select File to Monitor (SHA-256 + inotify)")
        if chosen:
            self.fim_path_input.setText(chosen)

    def _add_fim_watch(self) -> None:
        path = self.fim_path_input.text().strip()
        if not path:
            return
        try:
            res = self.client.call("fim_add", {"path": path})
            self.fim_path_input.clear()
            canon = (res.get("baseline") or {}).get("path", path)
            self.fim_feedback.setText(f"Baselined & watching via C++ inotify: {canon}")
            self.fim_feedback.setStyleSheet("color: #34D399; font-size: 12px; font-weight: 600;")
            self.fim_feedback.show()
            self._refresh_fim()
            self._refresh_audit()
        except Exception as exc:
            self.fim_feedback.setText(f"Error: {exc}")
            self.fim_feedback.setStyleSheet("color: #F87171; font-size: 12px; font-weight: 600;")
            self.fim_feedback.show()

    def _force_fim_scan(self) -> None:
        try:
            self.client.call("fim_scan")
            self._refresh_fim()
            self._refresh_alerts()
        except Exception as exc:
            QMessageBox.warning(self, "FIM Scan Error", str(exc))

    def _refresh_fim(self) -> None:
        try:
            res = self.client.call("fim_list")
            baselines = res.get("baselines") or []
            self.kpi_fim.setText(str(len(baselines)))
            self.fim_stack.setCurrentIndex(1 if baselines else 0)
            self.fim_table.setRowCount(len(baselines))
            for r, b in enumerate(baselines):
                vals = [
                    b.get("path", ""),
                    b.get("status", "OK"),
                    str(b.get("sha256", ""))[:16] + "...",
                    f"{b.get('size_bytes', 0)} B",
                    b.get("mode_octal", ""),
                    f"{b.get('uid', 0)}:{b.get('gid', 0)}",
                    str(b.get("updated_at", ""))[:19].replace("T", " "),
                ]
                for c, v in enumerate(vals):
                    it = QTableWidgetItem(str(v))
                    if c in (2, 3, 4, 5):
                        it.setFont(make_mono_font(10))
                    if c == 1:
                        st = str(v).upper()
                        it.setForeground(QColor("#34D399" if st == "OK" else "#F87171"))
                    self.fim_table.setItem(r, c, it)

                act = QWidget()
                hl = QHBoxLayout(act)
                hl.setContentsMargins(4, 2, 4, 2)
                hl.setSpacing(6)
                hl.setAlignment(Qt.AlignmentFlag.AlignCenter)
                reb = QPushButton("Re-baseline")
                reb.setFixedSize(92, 26)
                reb.clicked.connect(lambda _c=False, p=b["path"]: self._rebaseline_fim(p))
                rem = QPushButton("Remove")
                rem.setObjectName("TableDangerBtn")
                rem.setFixedSize(76, 26)
                rem.clicked.connect(lambda _c=False, p=b["path"]: self._remove_fim(p))
                hl.addWidget(reb)
                hl.addWidget(rem)
                self.fim_table.setCellWidget(r, 7, act)
        except Exception:
            pass

    def _rebaseline_fim(self, path: str) -> None:
        try:
            self.client.call("fim_rebaseline", {"path": path})
            self._refresh_fim()
            self._refresh_audit()
        except Exception as exc:
            QMessageBox.warning(self, "Re-baseline Error", str(exc))

    def _remove_fim(self, path: str) -> None:
        try:
            self.client.call("fim_remove", {"path": path})
            self._refresh_fim()
            self._refresh_audit()
        except Exception as exc:
            QMessageBox.warning(self, "Remove Error", str(exc))

    def _refresh_alerts(self) -> None:
        try:
            sev = self.alert_sev_combo.currentText()
            st = self.alert_st_combo.currentText()
            res = self.client.call(
                "alerts_list",
                {
                    "severity": "" if sev == "ALL" else sev,
                    "status": "" if st == "ALL" else st,
                    "search": self.alert_search.text().strip(),
                    "limit": 200,
                },
            )
            alerts = res.get("alerts") or []
            self.kpi_alerts.setText(str(res.get("open_count", 0)))
            self.alerts_table.setRowCount(len(alerts))
            for r, a in enumerate(alerts):
                vals = [
                    str(a.get("id", "")),
                    str(a.get("timestamp", ""))[:19].replace("T", " "),
                    str(a.get("rule_id", "")),
                    str(a.get("severity", "")),
                    str(a.get("resource", "")),
                    str(a.get("summary", "")),
                    str(a.get("status", "")),
                ]
                for c, v in enumerate(vals):
                    it = QTableWidgetItem(v)
                    if c in (0, 1):
                        it.setFont(make_mono_font(10))
                    if c == 3:
                        if v == "CRITICAL":
                            it.setForeground(QColor("#F87171"))
                        elif v == "HIGH":
                            it.setForeground(QColor("#FB7185"))
                        elif v == "MEDIUM":
                            it.setForeground(QColor("#FBBF24"))
                        elif v == "LOW":
                            it.setForeground(QColor("#38BDF8"))
                    self.alerts_table.setItem(r, c, it)

                act = QWidget()
                hl = QHBoxLayout(act)
                hl.setContentsMargins(4, 2, 4, 2)
                hl.setSpacing(6)
                hl.setAlignment(Qt.AlignmentFlag.AlignCenter)

                ev_btn = QPushButton()
                ev_btn.setObjectName("IconActionBtn")
                ev_btn.setFixedSize(28, 28)
                ev_btn.setToolTip("Inspect Forensic Evidence")
                ev_btn.setIcon(make_action_icon("eye", "#CBD5E1", 14))
                ev_btn.setIconSize(QSize(14, 14))
                ev_btn.clicked.connect(lambda _c=False, al=a: self._show_alert_evidence(al))

                ack_btn = QPushButton()
                ack_btn.setObjectName("IconActionBtn")
                ack_btn.setFixedSize(28, 28)
                ack_btn.setToolTip("Acknowledge Alert")
                ack_btn.setIcon(make_action_icon("ack", "#38BDF8", 14))
                ack_btn.setIconSize(QSize(14, 14))
                ack_btn.clicked.connect(lambda _c=False, aid=a["id"]: self._set_alert_status(aid, "ACKNOWLEDGED"))

                res_btn = QPushButton()
                res_btn.setObjectName("IconActionBtn")
                res_btn.setFixedSize(28, 28)
                res_btn.setToolTip("Resolve Alert")
                res_btn.setIcon(make_action_icon("check", "#34D399", 14))
                res_btn.setIconSize(QSize(14, 14))
                res_btn.clicked.connect(lambda _c=False, aid=a["id"]: self._set_alert_status(aid, "RESOLVED"))

                hl.addWidget(ev_btn)
                hl.addWidget(ack_btn)
                hl.addWidget(res_btn)
                self.alerts_table.setCellWidget(r, 7, act)
        except Exception:
            pass

    def _show_alert_evidence(self, alert: dict[str, Any]) -> None:
        ev = alert.get("evidence_json", "")
        try:
            ev = json.loads(ev)
        except Exception:
            pass
        DetailDialog(
            f"Alert #{alert.get('id')} — {alert.get('rule_id')}",
            {
                "timestamp": alert.get("timestamp"),
                "severity": alert.get("severity"),
                "resource": alert.get("resource"),
                "summary": alert.get("summary"),
                "evidence": ev,
            },
            self,
        ).exec()

    def _set_alert_status(self, alert_id: int, status: str) -> None:
        try:
            self.client.call("alert_update_status", {"id": int(alert_id), "status": status})
            self._refresh_alerts()
            self._refresh_audit()
            if self.pages.currentIndex() == 1:
                self._refresh_analytics()
        except Exception as exc:
            QMessageBox.warning(self, "Alert Update Error", str(exc))

    def _export_report(self, fmt: str) -> None:
        try:
            res = self.client.call("export_report", {"format": fmt})
            default_name = res.get("filename", f"sentinel_alerts.{fmt}")
            dest, _ = QFileDialog.getSaveFileName(self, f"Save {fmt.upper()} Forensic Report", default_name)
            if not dest:
                return
            Path(dest).write_text(res.get("content", ""), encoding="utf-8")
            QMessageBox.information(
                self,
                "Report Exported",
                f"Saved {res.get('record_count', 0)} records to:\n{dest}\n\nSHA-256: {res.get('sha256', '')}",
            )
            self._refresh_audit()
        except Exception as exc:
            QMessageBox.warning(self, "Export Error", str(exc))

    def _run_lab_scenario(self, scenario: str) -> None:
        self.lab_output.setPlainText(f"Running controlled OS lab scenario: {scenario}...")
        QApplication.processEvents()
        try:
            res = self.client.call("lab_run", {"scenario": scenario})
            self.lab_output.setPlainText(json.dumps(res, indent=2))
            self._refresh_alerts()
            self._refresh_audit()
        except Exception as exc:
            self.lab_output.setPlainText(f"Error: {exc}")

    def _run_syscall_demo(self) -> None:
        try:
            res = self.client.call("get_syscall_demo")
            self.lab_output.setPlainText(json.dumps(res, indent=2))
        except Exception as exc:
            self.lab_output.setPlainText(f"Error: {exc}")

    def _refresh_audit(self) -> None:
        try:
            res = self.client.call("audit_list", {"limit": 100})
            entries = res.get("entries") or []
            self.audit_table.setRowCount(len(entries))
            for r, e in enumerate(entries):
                outcome = str(e.get("outcome", ""))
                vals = [
                    str(e.get("id", "")),
                    str(e.get("timestamp", ""))[:19].replace("T", " "),
                    str(e.get("actor", "")),
                    str(e.get("action", "")),
                    str(e.get("resource", "")),
                    outcome,
                    str(e.get("entry_hash", ""))[:14] + "...",
                ]
                for c, v in enumerate(vals):
                    it = QTableWidgetItem(v)
                    if c in (0, 1, 6):
                        it.setFont(make_mono_font(10))
                    if c == 5:
                        up = outcome.upper()
                        if up == "SUCCESS":
                            it.setForeground(QColor("#34D399"))
                        elif up == "PASS":
                            it.setForeground(QColor("#38BDF8"))
                        elif up in {"FAILURE", "FAIL", "DENIED"}:
                            it.setForeground(QColor("#F87171"))
                    self.audit_table.setItem(r, c, it)
        except Exception:
            pass

    def _verify_audit(self) -> None:
        try:
            res = self.client.call("audit_verify")
            if res.get("valid"):
                head = str(res.get("head_hash", ""))[:16]
                self.audit_banner.setText(
                    f"VALID: Cryptographically verified {res.get('checked_rows', 0)} hash-chained rows (Head: {head}...)"
                )
                self.audit_banner.setStyleSheet("color: #34D399; font-weight: 700; font-size: 12px;")
            else:
                self.audit_banner.setText(
                    f"TAMPER DETECTED at row #{res.get('broken_at_id')}: {res.get('reason')}"
                )
                self.audit_banner.setStyleSheet("color: #F87171; font-weight: 700; font-size: 12px;")
            self._refresh_audit()
        except Exception as exc:
            QMessageBox.warning(self, "Audit Verification Error", str(exc))

    def _open_security_panel(self) -> None:
        dlg = SecuritySettingsDialog(self.client, self)
        dlg.security_changed.connect(self._refresh_security_indicators)
        dlg.exec()
        self._refresh_security_indicators()

    def _refresh_security_indicators(self) -> None:
        try:
            st = self.client.call("auth_status")
            sec_on = bool(st.get("login_security_enabled", False))
            totp_on = bool(st.get("totp_enabled", False))
            google_on = bool(st.get("google_configured", False))
            self.lock_btn.setVisible(sec_on)

            if sec_on:
                _set_pill_style(
                    self.security_pill,
                    "PillOk",
                    "Lock: ON" + (" · 2FA" if totp_on else ""),
                )
            else:
                _set_pill_style(self.security_pill, "PillWarn", "Lock: OFF (Direct)")

            self.app_sec_summary.setText(
                f"Login Security: {'ENABLED (' + str(st.get('username', 'admin')) + ')' if sec_on else 'DISABLED (Direct Launch)'}  |  "
                f"Authenticator 2FA: {'ENABLED' if totp_on else 'OFF'}  |  "
                f"Google Sign-In: {'ENABLED (' + str(st.get('allowed_google_email', '')) + ')' if google_on else 'OFF'}"
            )
        except Exception:
            pass

    def _refresh_device_specs(self) -> None:
        try:
            d = self.client.call("get_device_specs")
            if not isinstance(d, dict):
                return
            self.device_specs = d

            up_sec = int(d.get("uptime_seconds", 0))
            hrs, rem = divmod(up_sec, 3600)
            mins, _ = divmod(rem, 60)

            vendor_model = " ".join(x for x in [str(d.get("sys_vendor", "")), str(d.get("product_name", ""))] if x).strip() or "N/A"
            board = " ".join(x for x in [str(d.get("board_vendor", "")), str(d.get("board_name", ""))] if x).strip() or "N/A"
            bios = " ".join(x for x in [str(d.get("bios_vendor", "")), str(d.get("bios_version", "")), str(d.get("bios_date", ""))] if x).strip() or "N/A"

            rows = [
                ("Hostname", d.get("hostname", "")),
                ("Operating System", d.get("os_pretty_name", "")),
                ("Kernel & Arch", f"{d.get('kernel_release', '')} ({d.get('architecture', '')})"),
                ("Device / System", vendor_model),
                ("Motherboard", board),
                ("BIOS / Firmware", bios),
                ("Processor (CPU)", f"{d.get('cpu_model', '')} ({d.get('cpu_physical_cores', 0)} Cores / {d.get('cpu_logical_threads', 0)} Threads)"),
                ("Total Memory (RAM)", f"{float(d.get('mem_total_gb', 0)):.2f} GB"),
                ("System Uptime", f"{hrs}h {mins}m"),
            ]
            self.specs_table.setRowCount(len(rows))
            for r, (k, v) in enumerate(rows):
                self.specs_table.setItem(r, 0, QTableWidgetItem(str(k)))
                self.specs_table.setItem(r, 1, QTableWidgetItem(str(v)))

            sb_status = str(d.get("secure_boot_status", "UNAVAILABLE")).upper()
            _set_pill_style(
                self.sb_badge,
                "PillOk" if sb_status == "ENABLED" else ("PillCrit" if sb_status == "DISABLED" else "PillWarn"),
                sb_status,
            )
            self.sb_detail.setText(str(d.get("secure_boot_detail", "")))

            tpm_present = bool(d.get("tpm_present", False))
            tpm_ver = str(d.get("tpm_version", "Not Detected"))
            tpm_st = str(d.get("tpm_status", "NOT DETECTED"))
            self.tpm_ver_badge.setText(tpm_ver)
            _set_pill_style(
                self.tpm_state_badge,
                "PillOk" if (tpm_present and "ACTIVE" in tpm_st) else ("PillWarn" if tpm_present else "PillCrit"),
                tpm_st,
            )
            self.tpm_detail.setText(str(d.get("tpm_detail", "")))
        except Exception:
            pass

    def _lock_session(self) -> None:
        try:
            self.client.call("auth_logout")
        except Exception:
            pass
        self.client.clear_session()
        self.hide()
        dlg = AuthDialog(self.client, self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            self.show()
        else:
            self.close()

    def closeEvent(self, event: Any) -> None:
        try:
            if self.client.session_id:
                self.client.call("auth_logout")
        except Exception:
            pass
        self.worker.stop()
        event.accept()

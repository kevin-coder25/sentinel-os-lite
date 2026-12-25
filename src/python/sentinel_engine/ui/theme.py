"""SentinelOS Lite Dark Teal-Obsidian Claymorphism theme, tokens, fonts, and icon discovery."""

from __future__ import annotations

from pathlib import Path

from PyQt6.QtGui import QColor, QFont, QFontDatabase, QIcon
from PyQt6.QtWidgets import QGraphicsDropShadowEffect, QWidget


CLAY_COLORS: dict[str, str] = {
    "primary": "#38BDF8",
    "on_primary": "#052030",
    "primary_container": "#0EA5E9",
    "on_primary_container": "#E0F2FE",
    "secondary": "#34D399",
    "on_secondary": "#052019",
    "tertiary": "#FBBF24",
    "on_tertiary": "#2B1904",
    "error": "#F87171",
    "on_error": "#450A0A",
    "success": "#34D399",
    "warning": "#FBBF24",
    "disk_accent": "#A855F7",
    "network_accent": "#38BDF8",
    "background": "#0B161E",
    "canvas": "#0E1D26",
    "surface_well": "#091319",
    "surface_card_top": "#162B38",
    "surface_card_bottom": "#10202A",
    "on_surface": "#E2E8F0",
    "on_surface_strong": "#F8FAFC",
    "on_surface_variant": "#94A3B8",
    "outline": "#233F50",
    "outline_light": "#2C4D62",
    "shadow": "#040A0E",
}

FONT_DISPLAY = "Wix Madefor Display"
FONT_SANS = "Instrument Sans"
FONT_MONO = "Spline Sans Mono"

DISPLAY_FONT_STACK = "'Wix Madefor Display', 'Cantarell', 'Noto Sans', 'Liberation Sans', sans-serif"
SANS_FONT_STACK = "'Instrument Sans', 'Cantarell', 'Noto Sans', 'Liberation Sans', sans-serif"
MONO_FONT_STACK = "'Spline Sans Mono', 'Noto Sans Mono', 'Liberation Mono', monospace"

_FONT_CACHE: dict[str, str] = {}


def _resolve_font_family(preferred: str, fallbacks: tuple[str, ...]) -> str:
    """Resolve an installed font family offline without external lookups."""
    if preferred in _FONT_CACHE:
        return _FONT_CACHE[preferred]
    try:
        available = set(QFontDatabase.families())
        for candidate in (preferred, *fallbacks):
            if candidate in available:
                _FONT_CACHE[preferred] = candidate
                return candidate
    except Exception:
        pass
    _FONT_CACHE[preferred] = fallbacks[0] if fallbacks else preferred
    return _FONT_CACHE[preferred]


def make_display_font(point_size: int, weight: QFont.Weight = QFont.Weight.Bold) -> QFont:
    """Build a sculpted display font for headings and KPI values."""
    family = _resolve_font_family(FONT_DISPLAY, ("Cantarell", "Noto Sans", "Liberation Sans"))
    font = QFont(family, point_size, int(weight))
    font.setStyleStrategy(QFont.StyleStrategy.PreferAntialias)
    return font


def make_sans_font(point_size: int, weight: QFont.Weight = QFont.Weight.Normal) -> QFont:
    """Build a crisp UI font for labels, cards, and navigation."""
    family = _resolve_font_family(FONT_SANS, ("Cantarell", "Noto Sans", "Liberation Sans"))
    font = QFont(family, point_size, int(weight))
    font.setStyleStrategy(QFont.StyleStrategy.PreferAntialias)
    return font


def make_mono_font(point_size: int, weight: QFont.Weight = QFont.Weight.Medium) -> QFont:
    """Build a tabular monospace font for PIDs, hashes, MACs, and serials."""
    family = _resolve_font_family(FONT_MONO, ("Noto Sans Mono", "Liberation Mono", "DejaVu Sans Mono", "Monospace"))
    font = QFont(family, point_size, int(weight))
    font.setFixedPitch(True)
    font.setStyleHint(QFont.StyleHint.Monospace)
    font.setStyleStrategy(QFont.StyleStrategy.PreferAntialias)
    return font


def apply_clay_shadow(
    widget: QWidget,
    blur: int = 24,
    y_offset: int = 8,
    alpha: int = 95,
    tint_hex: str = "#040A0E",
) -> QGraphicsDropShadowEffect:
    """Attach a soft dark clay drop shadow to a raised container widget."""
    effect = QGraphicsDropShadowEffect(widget)
    color = QColor(tint_hex)
    color.setAlpha(max(0, min(255, alpha)))
    effect.setColor(color)
    effect.setBlurRadius(blur)
    effect.setOffset(0, y_offset)
    widget.setGraphicsEffect(effect)
    return effect


CLAY_STYLESHEET = f"""
QWidget {{
    background-color: transparent;
    color: #E2E8F0;
    font-family: {SANS_FONT_STACK};
    font-size: 13px;
}}
QMainWindow, QDialog {{
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #0F202A, stop:0.65 #0B171F, stop:1 #081218);
}}
QWidget#CentralCanvas, QWidget#ScrollContent {{
    background-color: transparent;
}}
QScrollArea {{
    background-color: transparent;
    border: none;
}}
QFrame#Sidebar {{
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #0E1C25, stop:1 #081218);
    border-right: 1px solid #1B3444;
}}
QFrame#PanelCard {{
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #152936, stop:1 #0F202A);
    border-top: 1px solid #264356;
    border-left: 1px solid #203A4B;
    border-right: 1px solid #162B38;
    border-bottom: 2px solid #071016;
    border-radius: 20px;
}}
QFrame#KpiCard {{
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #172C3A, stop:1 #11222D);
    border-top: 1px solid #28475B;
    border-left: 1px solid #213D4E;
    border-right: 1px solid #162B38;
    border-bottom: 2px solid #071016;
    border-radius: 18px;
}}
QFrame#SubCard {{
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #142733, stop:1 #0E1D27);
    border-top: 1px solid #244052;
    border-left: 1px solid #1C3545;
    border-right: 1px solid #132531;
    border-bottom: 2px solid #060E14;
    border-radius: 16px;
}}
QFrame#RecessedWell {{
    background-color: #091319;
    border-top: 2px solid #050B0F;
    border-left: 1px solid #071016;
    border-right: 1px solid #162B38;
    border-bottom: 1px solid #1D3747;
    border-radius: 16px;
}}
QLabel {{
    background-color: transparent;
    color: #E2E8F0;
}}
QLabel#TitleLabel {{
    font-family: {DISPLAY_FONT_STACK};
    font-size: 18px;
    font-weight: 700;
    color: #F8FAFC;
}}
QLabel#SectionTitle {{
    font-family: {DISPLAY_FONT_STACK};
    font-size: 15px;
    font-weight: 700;
    color: #F8FAFC;
}}
QLabel#PageTitle {{
    font-family: {DISPLAY_FONT_STACK};
    font-size: 20px;
    font-weight: 700;
    color: #F8FAFC;
}}
QLabel#KpiTitle {{
    color: #94A3B8;
    font-size: 11px;
    font-weight: 700;
}}
QLabel#MutedLabel {{
    color: #94A3B8;
    font-size: 12px;
    font-weight: 500;
}}
QLabel#PillOk {{
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #13392F, stop:1 #0C2821);
    color: #4ADE80;
    border-top: 1px solid #235D4E;
    border-left: 1px solid #1C4E41;
    border-right: 1px solid #153D33;
    border-bottom: 2px solid #071A15;
    border-radius: 14px;
    padding: 5px 12px;
    font-weight: 700;
    font-size: 12px;
}}
QLabel#PillWarn {{
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #4A3114, stop:1 #33210B);
    color: #FBBF24;
    border-top: 1px solid #6E4A21;
    border-left: 1px solid #593B19;
    border-right: 1px solid #442C12;
    border-bottom: 2px solid #211507;
    border-radius: 14px;
    padding: 5px 12px;
    font-weight: 700;
    font-size: 12px;
}}
QLabel#PillCrit {{
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #4F1A22, stop:1 #361015);
    color: #FCA5A5;
    border-top: 1px solid #7A2B36;
    border-left: 1px solid #61212A;
    border-right: 1px solid #4B1920;
    border-bottom: 2px solid #240A0E;
    border-radius: 14px;
    padding: 5px 12px;
    font-weight: 700;
    font-size: 12px;
}}
QLabel#PillMeta {{
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #183242, stop:1 #112430);
    color: #CBD5E1;
    border-top: 1px solid #284C62;
    border-left: 1px solid #203E50;
    border-right: 1px solid #172E3B;
    border-bottom: 2px solid #09151C;
    border-radius: 14px;
    padding: 4px 12px;
    font-weight: 600;
    font-size: 12px;
}}
QPushButton {{
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #1A3342, stop:1 #11232E);
    color: #E2E8F0;
    border-top: 1px solid #2E5268;
    border-left: 1px solid #254457;
    border-right: 1px solid #18303E;
    border-bottom: 2px solid #071016;
    border-radius: 17px;
    padding: 6px 15px;
    font-weight: 600;
    font-size: 12.5px;
}}
QPushButton:hover {{
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #224154, stop:1 #162E3C);
    color: #F8FAFC;
    border-top: 1px solid #3B6B88;
}}
QPushButton:pressed {{
    background-color: #0D1C26;
    border-top: 2px solid #060E14;
    border-bottom: 1px solid #244052;
}}
QPushButton:disabled {{
    background-color: #10202A;
    color: #64748B;
    border: 1px solid #18303F;
}}
QPushButton#PrimaryBtn {{
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #49CAFF, stop:1 #0EA5E9);
    color: #052030;
    border-top: 1px solid #A5E8FF;
    border-left: 1px solid #7DD3FC;
    border-right: 1px solid #0284C7;
    border-bottom: 2px solid #0369A1;
    border-radius: 16px;
    font-weight: 700;
}}
QPushButton#PrimaryBtn:hover {{
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #67D5FF, stop:1 #38BDF8);
    color: #041926;
}}
QPushButton#PrimaryBtn:pressed {{
    background-color: #0EA5E9;
    border-top: 2px solid #0369A1;
}}
QPushButton#PrimarySoftBtn {{
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #BAE6FD, stop:1 #7DD3FC);
    color: #06253A;
    border-top: 1px solid #E0F2FE;
    border-bottom: 2px solid #0284C7;
    border-radius: 17px;
    font-weight: 700;
}}
QPushButton#PrimarySoftBtn:hover {{
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #E0F2FE, stop:1 #BAE6FD);
}}
QPushButton#DangerBtn {{
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #5C1C22, stop:1 #3E1115);
    color: #FCA5A5;
    border-top: 1px solid #8D2F38;
    border-left: 1px solid #72252D;
    border-right: 1px solid #531A1F;
    border-bottom: 2px solid #22080A;
    border-radius: 17px;
    font-weight: 700;
}}
QPushButton#DangerBtn:hover {{
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #73232A, stop:1 #4E151A);
    color: #FECACA;
}}
QPushButton#TableDangerBtn {{
    background-color: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #5E1D23, stop:1 #431317);
    color: #FCA5A5;
    border-top: 1px solid #8A2F38;
    border-bottom: 1px solid #24080A;
    border-radius: 12px;
    padding: 3px 10px;
    font-weight: 700;
    font-size: 11.5px;
}}
QPushButton#TableDangerBtn:hover {{
    background-color: #77252D;
    color: #FFFFFF;
}}
QPushButton#IconActionBtn {{
    background-color: #162E3C;
    border-top: 1px solid #2A4E63;
    border-bottom: 1px solid #091319;
    border-radius: 14px;
    padding: 0px;
}}
QPushButton#IconActionBtn:hover {{
    background-color: #214356;
    border-top: 1px solid #38BDF8;
}}
QPushButton#SegBtn {{
    background-color: transparent;
    color: #94A3B8;
    border: none;
    border-radius: 14px;
    padding: 4px 12px;
    font-weight: 600;
    font-size: 12px;
}}
QPushButton#SegBtn:hover {{
    color: #E2E8F0;
    background-color: #162D3B;
}}
QPushButton#SegBtnActive {{
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #BAE6FD, stop:1 #7DD3FC);
    color: #052030;
    border-top: 1px solid #FFFFFF;
    border-bottom: 1px solid #0284C7;
    border-radius: 14px;
    padding: 4px 12px;
    font-weight: 700;
    font-size: 12px;
}}
QTableWidget QPushButton {{
    padding: 3px 10px;
    border-radius: 12px;
    font-size: 11.5px;
}}
QListWidget#NavList {{
    background-color: transparent;
    border: none;
    outline: none;
    padding: 4px 0px;
}}
QListWidget#NavList::item {{
    background-color: transparent;
    color: #94A3B8;
    border-radius: 17px;
    padding: 10px 14px;
    margin: 3px 0px;
    font-weight: 600;
    font-size: 13px;
}}
QListWidget#NavList::item:hover {{
    background-color: #132633;
    color: #E2E8F0;
}}
QListWidget#NavList::item:selected {{
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #49CAFF, stop:1 #0EA5E9);
    color: #052030;
    font-weight: 700;
    border-top: 1px solid #93E2FF;
    border-bottom: 2px solid #0284C7;
}}
QLineEdit, QComboBox, QSpinBox, QPlainTextEdit, QTextEdit {{
    background-color: #091319;
    color: #E2E8F0;
    border-top: 2px solid #050B0F;
    border-left: 1px solid #081217;
    border-right: 1px solid #18303E;
    border-bottom: 1px solid #1E3B4D;
    border-radius: 14px;
    padding: 6px 12px;
    selection-background-color: #0EA5E9;
    selection-color: #052030;
}}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QPlainTextEdit:focus {{
    background-color: #0B171F;
    border: 1px solid #38BDF8;
}}
QComboBox::drop-down {{
    border: none;
    width: 24px;
}}
QComboBox QAbstractItemView {{
    background-color: #10202A;
    color: #E2E8F0;
    border: 1px solid #28475B;
    border-radius: 10px;
    selection-background-color: #0EA5E9;
    selection-color: #052030;
}}
QTableWidget, QTreeWidget {{
    background-color: #091319;
    alternate-background-color: #0D1B24;
    gridline-color: #142834;
    color: #E2E8F0;
    border-top: 2px solid #050B0F;
    border-left: 1px solid #081217;
    border-right: 1px solid #172E3B;
    border-bottom: 1px solid #1E3B4D;
    border-radius: 16px;
    selection-background-color: #16394E;
    selection-color: #F8FAFC;
}}
QTableWidget::item, QTreeWidget::item {{
    padding: 4px 8px;
    border-bottom: 1px solid #12242F;
}}
QTableWidget::item:selected, QTreeWidget::item:selected {{
    background-color: #173B50;
    color: #F8FAFC;
}}
QHeaderView::section {{
    background-color: #0D1C26;
    color: #94A3B8;
    border: none;
    border-bottom: 1px solid #1B3444;
    border-right: 1px solid #132531;
    padding: 7px 10px;
    font-weight: 700;
    font-size: 11px;
}}
QTableCornerButton::section {{
    background-color: #0D1C26;
    border: none;
    border-bottom: 1px solid #1B3444;
}}
QTabWidget::pane {{
    border-top: 1px solid #264356;
    border-left: 1px solid #203A4B;
    border-right: 1px solid #162B38;
    border-bottom: 2px solid #071016;
    background-color: #11222D;
    border-radius: 18px;
    padding: 8px;
}}
QTabBar::tab {{
    background-color: #0D1B24;
    color: #94A3B8;
    padding: 8px 16px;
    border-top-left-radius: 12px;
    border-top-right-radius: 12px;
    margin-right: 4px;
    font-weight: 600;
}}
QTabBar::tab:selected {{
    background-color: #0EA5E9;
    color: #052030;
    font-weight: 700;
}}
QCheckBox, QRadioButton {{
    spacing: 8px;
    color: #E2E8F0;
    background-color: transparent;
}}
QCheckBox::indicator {{
    width: 17px;
    height: 17px;
    border-radius: 6px;
    border: 1px solid #2E5268;
    background-color: #091319;
}}
QCheckBox::indicator:checked {{
    background-color: #38BDF8;
    border-color: #38BDF8;
}}
QScrollBar:vertical {{
    background-color: #091319;
    width: 10px;
    border-radius: 5px;
    margin: 2px;
}}
QScrollBar::handle:vertical {{
    background-color: #233F50;
    border-radius: 5px;
    min-height: 28px;
}}
QScrollBar::handle:vertical:hover {{
    background-color: #345C74;
}}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{
    background: none;
    border: none;
    height: 0px;
}}
QScrollBar:horizontal {{
    background-color: #091319;
    height: 10px;
    border-radius: 5px;
    margin: 2px;
}}
QScrollBar::handle:horizontal {{
    background-color: #233F50;
    border-radius: 5px;
    min-width: 28px;
}}
QScrollBar::handle:horizontal:hover {{
    background-color: #345C74;
}}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal,
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {{
    background: none;
    border: none;
    width: 0px;
}}
QSplitter::handle {{
    background-color: transparent;
    width: 14px;
}}
QToolTip {{
    background-color: #11222D;
    color: #F8FAFC;
    border: 1px solid #2E5268;
    border-radius: 10px;
    padding: 6px 10px;
}}
"""

DARK_STYLESHEET = CLAY_STYLESHEET


def find_app_icon() -> QIcon:
    """Locate packaged PNG/SVG logo across source tree and installed prefixes."""
    candidates = [
        Path(__file__).resolve().parents[4] / "packaging" / "icons" / "sentinelos-lite.png",
        Path(__file__).resolve().parents[4] / "packaging" / "icons" / "sentinelos-lite.svg",
        Path("/usr/share/icons/hicolor/256x256/apps/sentinelos-lite.png"),
        Path("/usr/share/icons/hicolor/scalable/apps/sentinelos-lite.svg"),
        Path("/app/usr/share/icons/hicolor/256x256/apps/sentinelos-lite.png"),
    ]
    for path in candidates:
        if path.exists():
            icon = QIcon(str(path))
            if not icon.isNull():
                return icon
    return QIcon()

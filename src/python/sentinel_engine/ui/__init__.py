"""Modular PyQt6 UI subpackage for SentinelOS Lite."""

from .analytics_widgets import (
    AlertDonutWidget,
    AnalyticsKpiCard,
    MultiSeriesTrendWidget,
    ThermalEnvelopeWidget,
)
from .app_icons import ProcessCatalog
from .auth_dialogs import AuthDialog, SecuritySettingsDialog
from .icons import (
    make_action_icon,
    make_brand_badge_pixmap,
    make_nav_icon,
    make_process_fallback_icon,
    make_sentinel_icon,
)
from .ipc_client import MAX_FRAME_BYTES, DesktopRpcClient, DesktopRpcError, GooglePollWorker, TelemetryWorker
from .main_window import SentinelMainWindow
from .theme import (
    CLAY_COLORS,
    CLAY_STYLESHEET,
    DARK_STYLESHEET,
    DISPLAY_FONT_STACK,
    MONO_FONT_STACK,
    SANS_FONT_STACK,
    apply_clay_shadow,
    find_app_icon,
    make_display_font,
    make_mono_font,
    make_sans_font,
)
from .widgets import DetailDialog, KillProcessDialog, SparklineWidget

__all__ = [
    "AlertDonutWidget",
    "AnalyticsKpiCard",
    "AuthDialog",
    "CLAY_COLORS",
    "CLAY_STYLESHEET",
    "DARK_STYLESHEET",
    "DISPLAY_FONT_STACK",
    "DesktopRpcClient",
    "DesktopRpcError",
    "DetailDialog",
    "GooglePollWorker",
    "KillProcessDialog",
    "MAX_FRAME_BYTES",
    "MONO_FONT_STACK",
    "MultiSeriesTrendWidget",
    "ProcessCatalog",
    "SANS_FONT_STACK",
    "SecuritySettingsDialog",
    "SentinelMainWindow",
    "SparklineWidget",
    "TelemetryWorker",
    "ThermalEnvelopeWidget",
    "apply_clay_shadow",
    "find_app_icon",
    "make_action_icon",
    "make_brand_badge_pixmap",
    "make_display_font",
    "make_mono_font",
    "make_nav_icon",
    "make_process_fallback_icon",
    "make_sans_font",
    "make_sentinel_icon",
]

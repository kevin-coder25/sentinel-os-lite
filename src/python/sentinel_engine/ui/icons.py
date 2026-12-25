"""Pure-Qt vector icon builders for SentinelOS Lite navigation, actions, and KPI cards."""

from __future__ import annotations

from PyQt6.QtCore import QPointF, QRectF, Qt
from PyQt6.QtGui import QColor, QIcon, QLinearGradient, QPainter, QPainterPath, QPen, QPixmap, QPolygonF


def make_brand_badge_pixmap(size: int = 36) -> QPixmap:
    """Render the glowing sky-blue SentinelOS shield emblem badge."""
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)

    grad = QLinearGradient(0, 0, size, size)
    grad.setColorAt(0.0, QColor("#60D5FF"))
    grad.setColorAt(1.0, QColor("#0284C7"))
    p.setPen(QPen(QColor("#93E2FF"), 1.2))
    p.setBrush(grad)
    p.drawEllipse(QRectF(1.5, 1.5, size - 3.0, size - 3.0))

    cx = size * 0.5
    cy = size * 0.5
    r = size * 0.28
    shield = QPainterPath()
    shield.moveTo(cx, cy - r)
    shield.lineTo(cx + r * 0.85, cy - r * 0.55)
    shield.lineTo(cx + r * 0.85, cy + r * 0.15)
    shield.quadTo(cx + r * 0.65, cy + r * 0.78, cx, cy + r)
    shield.quadTo(cx - r * 0.65, cy + r * 0.78, cx - r * 0.85, cy + r * 0.15)
    shield.lineTo(cx - r * 0.85, cy - r * 0.55)
    shield.closeSubpath()

    p.setPen(QPen(QColor("#052030"), max(1.4, size * 0.06), Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
    p.setBrush(QColor(5, 32, 48, 35))
    p.drawPath(shield)
    p.drawEllipse(QPointF(cx, cy), r * 0.22, r * 0.22)
    p.end()
    return pm


def _draw_vector_glyph(p: QPainter, kind: str, size: int, color: QColor) -> None:
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    pen = QPen(color, max(1.4, size * 0.095), Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)
    u = size / 20.0

    if kind == "dashboard":
        p.drawRoundedRect(QRectF(3 * u, 3 * u, 6 * u, 6 * u), 1.4 * u, 1.4 * u)
        p.drawRoundedRect(QRectF(11 * u, 3 * u, 6 * u, 4 * u), 1.4 * u, 1.4 * u)
        p.drawRoundedRect(QRectF(3 * u, 11 * u, 6 * u, 6 * u), 1.4 * u, 1.4 * u)
        p.drawRoundedRect(QRectF(11 * u, 9 * u, 6 * u, 8 * u), 1.4 * u, 1.4 * u)
    elif kind == "analytics":
        p.drawRoundedRect(QRectF(3 * u, 3 * u, 14 * u, 14 * u), 2 * u, 2 * u)
        p.drawLine(QPointF(6.5 * u, 13.5 * u), QPointF(6.5 * u, 10.5 * u))
        p.drawLine(QPointF(10 * u, 13.5 * u), QPointF(10 * u, 7 * u))
        p.drawLine(QPointF(13.5 * u, 13.5 * u), QPointF(13.5 * u, 9 * u))
    elif kind == "processes":
        p.drawRoundedRect(QRectF(6 * u, 6 * u, 8 * u, 8 * u), 1.5 * u, 1.5 * u)
        p.drawRect(QRectF(8.5 * u, 8.5 * u, 3 * u, 3 * u))
        for offset in (8, 12):
            p.drawLine(QPointF(offset * u, 3.2 * u), QPointF(offset * u, 5.8 * u))
            p.drawLine(QPointF(offset * u, 14.2 * u), QPointF(offset * u, 16.8 * u))
            p.drawLine(QPointF(3.2 * u, offset * u), QPointF(5.8 * u, offset * u))
            p.drawLine(QPointF(14.2 * u, offset * u), QPointF(16.8 * u, offset * u))
    elif kind == "zombies":
        p.drawArc(QRectF(4.2 * u, 3.2 * u, 11.6 * u, 10.5 * u), 0, 180 * 16)
        p.drawLine(QPointF(4.2 * u, 8.5 * u), QPointF(4.2 * u, 13.5 * u))
        p.drawLine(QPointF(15.8 * u, 8.5 * u), QPointF(15.8 * u, 13.5 * u))
        p.drawLine(QPointF(4.2 * u, 13.5 * u), QPointF(6.5 * u, 16 * u))
        p.drawLine(QPointF(15.8 * u, 13.5 * u), QPointF(13.5 * u, 16 * u))
        p.drawLine(QPointF(7.2 * u, 16 * u), QPointF(12.8 * u, 16 * u))
        p.setBrush(color)
        p.drawEllipse(QPointF(7.8 * u, 9.2 * u), 1.0 * u, 1.0 * u)
        p.drawEllipse(QPointF(12.2 * u, 9.2 * u), 1.0 * u, 1.0 * u)
    elif kind in ("fim", "shield"):
        path = QPainterPath()
        path.moveTo(10 * u, 2.8 * u)
        path.lineTo(16 * u, 5.2 * u)
        path.lineTo(16 * u, 10.2 * u)
        path.quadTo(15.2 * u, 15.2 * u, 10 * u, 17.4 * u)
        path.quadTo(4.8 * u, 15.2 * u, 4 * u, 10.2 * u)
        path.lineTo(4 * u, 5.2 * u)
        path.closeSubpath()
        p.drawPath(path)
        p.drawLine(QPointF(7.6 * u, 10.2 * u), QPointF(9.4 * u, 12.0 * u))
        p.drawLine(QPointF(9.4 * u, 12.0 * u), QPointF(12.8 * u, 8.4 * u))
    elif kind == "alerts":
        bell = QPainterPath()
        bell.moveTo(6 * u, 12 * u)
        bell.lineTo(6 * u, 8.5 * u)
        bell.quadTo(6 * u, 4 * u, 10 * u, 4 * u)
        bell.quadTo(14 * u, 4 * u, 14 * u, 8.5 * u)
        bell.lineTo(14 * u, 12 * u)
        bell.lineTo(15.8 * u, 14.4 * u)
        bell.lineTo(4.2 * u, 14.4 * u)
        bell.closeSubpath()
        p.drawPath(bell)
        p.drawLine(QPointF(8.6 * u, 16.6 * u), QPointF(11.4 * u, 16.6 * u))
    elif kind == "lab":
        flask = QPainterPath()
        flask.moveTo(8 * u, 3.2 * u)
        flask.lineTo(12 * u, 3.2 * u)
        flask.moveTo(8.6 * u, 3.4 * u)
        flask.lineTo(8.6 * u, 8.0 * u)
        flask.lineTo(4.6 * u, 15.8 * u)
        flask.lineTo(15.4 * u, 15.8 * u)
        flask.lineTo(11.4 * u, 8.0 * u)
        flask.lineTo(11.4 * u, 3.4 * u)
        p.drawPath(flask)
        p.drawLine(QPointF(6.5 * u, 13.0 * u), QPointF(13.5 * u, 13.0 * u))
    elif kind == "refresh":
        p.drawArc(QRectF(4 * u, 4 * u, 12 * u, 12 * u), 35 * 16, 285 * 16)
        p.drawLine(QPointF(14 * u, 3.8 * u), QPointF(16 * u, 6.4 * u))
        p.drawLine(QPointF(16 * u, 6.4 * u), QPointF(12.8 * u, 7.2 * u))
    elif kind == "scan":
        p.drawEllipse(QPointF(10 * u, 10 * u), 6.2 * u, 6.2 * u)
        p.drawEllipse(QPointF(10 * u, 10 * u), 2.5 * u, 2.5 * u)
        p.drawLine(QPointF(10 * u, 10 * u), QPointF(14.5 * u, 5.5 * u))
    elif kind == "eye":
        eye = QPainterPath()
        eye.moveTo(3 * u, 10 * u)
        eye.quadTo(10 * u, 4.2 * u, 17 * u, 10 * u)
        eye.quadTo(10 * u, 15.8 * u, 3 * u, 10 * u)
        p.drawPath(eye)
        p.setBrush(color)
        p.drawEllipse(QPointF(10 * u, 10 * u), 1.8 * u, 1.8 * u)
    elif kind == "check":
        p.drawLine(QPointF(4.8 * u, 10.4 * u), QPointF(8.4 * u, 14.0 * u))
        p.drawLine(QPointF(8.4 * u, 14.0 * u), QPointF(15.4 * u, 6.5 * u))
    elif kind == "check_circle":
        p.drawEllipse(QPointF(10 * u, 10 * u), 6.8 * u, 6.8 * u)
        p.drawLine(QPointF(7.0 * u, 10.2 * u), QPointF(9.2 * u, 12.5 * u))
        p.drawLine(QPointF(9.2 * u, 12.5 * u), QPointF(13.2 * u, 7.8 * u))
    elif kind == "ack":
        p.drawEllipse(QPointF(10 * u, 10 * u), 6.4 * u, 6.4 * u)
        p.drawLine(QPointF(7.2 * u, 10.0 * u), QPointF(9.4 * u, 12.2 * u))
        p.drawLine(QPointF(9.4 * u, 12.2 * u), QPointF(13.0 * u, 8.2 * u))
    elif kind == "cpu":
        p.drawRoundedRect(QRectF(5.5 * u, 5.5 * u, 9 * u, 9 * u), 1.5 * u, 1.5 * u)
        p.drawRect(QRectF(8.2 * u, 8.2 * u, 3.6 * u, 3.6 * u))
        for pt in (7.8, 12.2):
            p.drawLine(QPointF(pt * u, 3.2 * u), QPointF(pt * u, 5.5 * u))
            p.drawLine(QPointF(pt * u, 14.5 * u), QPointF(pt * u, 16.8 * u))
    elif kind == "ram":
        p.drawRoundedRect(QRectF(3.2 * u, 6.2 * u, 13.6 * u, 6.6 * u), 1.2 * u, 1.2 * u)
        for x in (6.5, 10.0, 13.5):
            p.drawRect(QRectF((x - 1) * u, 7.8 * u, 2 * u, 2.8 * u))
        for x in (5.0, 8.0, 11.0, 14.0):
            p.drawLine(QPointF(x * u, 12.8 * u), QPointF(x * u, 14.8 * u))
    elif kind == "disk":
        p.drawRoundedRect(QRectF(3.6 * u, 4.5 * u, 12.8 * u, 11 * u), 1.6 * u, 1.6 * u)
        p.drawLine(QPointF(3.8 * u, 11.8 * u), QPointF(16.2 * u, 11.8 * u))
        p.setBrush(color)
        p.drawEllipse(QPointF(13.2 * u, 13.6 * u), 0.9 * u, 0.9 * u)
    elif kind == "alert_tri":
        poly = QPolygonF([QPointF(10 * u, 3.5 * u), QPointF(16.8 * u, 15.8 * u), QPointF(3.2 * u, 15.8 * u)])
        p.drawPolygon(poly)
        p.drawLine(QPointF(10 * u, 8.2 * u), QPointF(10 * u, 11.8 * u))
        p.setBrush(color)
        p.drawEllipse(QPointF(10 * u, 13.6 * u), 0.75 * u, 0.75 * u)


def make_action_icon(kind: str, color_hex: str = "#CBD5E1", size: int = 16) -> QIcon:
    """Create a monochrome vector QIcon for buttons and cards."""
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    _draw_vector_glyph(p, kind, size, QColor(color_hex))
    p.end()
    return QIcon(pm)


def make_sentinel_icon(size: int = 20) -> QIcon:
    """Wrap the SentinelOS shield badge pixmap into a scalable QIcon."""
    return QIcon(make_brand_badge_pixmap(size))


def make_process_fallback_icon(is_app: bool, size: int = 20) -> QIcon:
    """Create a crisp rounded tile badge for applications or system daemon processes."""
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)

    rect = QRectF(1.0, 1.0, size - 2.0, size - 2.0)
    u = size / 20.0
    if is_app:
        grad = QLinearGradient(0, 0, size, size)
        grad.setColorAt(0.0, QColor("#38BDF8"))
        grad.setColorAt(1.0, QColor("#0284C7"))
        p.setPen(QPen(QColor("#7DD3FC"), 0.8))
        p.setBrush(grad)
        p.drawRoundedRect(rect, 5.0 * u, 5.0 * u)

        p.setPen(QPen(QColor("#052030"), max(1.2, 1.3 * u), Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawRoundedRect(QRectF(4.8 * u, 5.2 * u, 10.4 * u, 9.6 * u), 1.6 * u, 1.6 * u)
        p.drawLine(QPointF(5.0 * u, 8.2 * u), QPointF(15.0 * u, 8.2 * u))
    else:
        p.setPen(QPen(QColor("#94A3B8"), 0.8))
        p.setBrush(QColor("#CBD5E1"))
        p.drawRoundedRect(rect, 4.5 * u, 4.5 * u)

        # Crisp dark gear cog inside rounded silver tile (matching reference screenshot)
        cx = size * 0.5
        cy = size * 0.5
        p.setPen(QPen(QColor("#1E293B"), max(1.4, 1.6 * u), Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawEllipse(QPointF(cx, cy), 3.1 * u, 3.1 * u)
        for deg in range(0, 360, 45):
            import math

            rad = math.radians(deg)
            p.drawLine(
                QPointF(cx + math.cos(rad) * 3.8 * u, cy + math.sin(rad) * 3.8 * u),
                QPointF(cx + math.cos(rad) * 5.6 * u, cy + math.sin(rad) * 5.6 * u),
            )
    p.end()
    return QIcon(pm)


def make_nav_icon(kind: str, size: int = 18) -> QIcon:
    """Create a dual-state QIcon for normal vs active-selected sidebar pill items."""
    icon = QIcon()
    for mode, hex_col in ((QIcon.Mode.Normal, "#94A3B8"), (QIcon.Mode.Selected, "#052030")):
        pm = QPixmap(size, size)
        pm.fill(Qt.GlobalColor.transparent)
        p = QPainter(pm)
        _draw_vector_glyph(p, kind, size, QColor(hex_col))
        p.end()
        icon.addPixmap(pm, mode, QIcon.State.Off)
        icon.addPixmap(pm, mode, QIcon.State.On)
    return icon

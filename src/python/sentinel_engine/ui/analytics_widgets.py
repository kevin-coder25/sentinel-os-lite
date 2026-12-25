"""Custom dark-clay data visualization widgets for the Analytics & Usage tab."""

from __future__ import annotations

from typing import Any

from PyQt6.QtCore import QPointF, QRect, QRectF, Qt
from PyQt6.QtGui import QColor, QFont, QLinearGradient, QPainter, QPainterPath, QPen
from PyQt6.QtWidgets import QFrame, QHBoxLayout, QLabel, QSizePolicy, QVBoxLayout, QWidget

from .icons import make_action_icon
from .theme import apply_clay_shadow, make_display_font, make_mono_font, make_sans_font


class AnalyticsKpiCard(QFrame):
    """Dark clay summary card showing a title, large accent value, subtitle, and corner glyph."""

    def __init__(
        self,
        title: str,
        icon_kind: str,
        accent_hex: str,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("KpiCard")
        self.accent_hex = accent_hex
        self.setMinimumHeight(98)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(6)

        top = QHBoxLayout()
        top.setSpacing(6)
        self.title_lbl = QLabel(title)
        self.title_lbl.setObjectName("MutedLabel")
        self.icon_lbl = QLabel()
        self.icon_lbl.setPixmap(make_action_icon(icon_kind, accent_hex, 16).pixmap(16, 16))
        top.addWidget(self.title_lbl)
        top.addStretch(1)
        top.addWidget(self.icon_lbl)
        layout.addLayout(top)

        self.value_lbl = QLabel("--")
        self.value_lbl.setFont(make_display_font(18, QFont.Weight.Bold))
        self.value_lbl.setStyleSheet(f"font-size: 23px; font-weight: 700; color: {accent_hex};")
        layout.addWidget(self.value_lbl)

        self.sub_lbl = QLabel("--")
        self.sub_lbl.setObjectName("MutedLabel")
        self.sub_lbl.setFont(make_sans_font(9, QFont.Weight.Medium))
        layout.addWidget(self.sub_lbl)

    def set_title(self, title: str) -> None:
        self.title_lbl.setText(title)

    def set_data(self, value_text: str, sub_text: str) -> None:
        self.value_lbl.setText(value_text)
        self.sub_lbl.setText(sub_text)


class _TrendPlotCanvas(QWidget):
    """Recessed dark plot well rendering CPU, RAM, and GPU smooth trend curves."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.points: list[dict[str, Any]] = []
        self.setMinimumHeight(210)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

    def set_points(self, pts: list[dict[str, Any]]) -> None:
        self.points = pts or []
        self.update()

    def paintEvent(self, _event: Any) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        rect = QRectF(0.0, 0.0, float(self.width()), float(self.height()))
        well_path = QPainterPath()
        well_path.addRoundedRect(rect, 14.0, 14.0)
        painter.fillPath(well_path, QColor("#091319"))

        painter.save()
        painter.setClipPath(well_path)
        painter.setPen(QPen(QColor("#04080B"), 2.0))
        painter.drawLine(QPointF(10, 1), QPointF(rect.width() - 10, 1))
        painter.setPen(QPen(QColor("#1A3342"), 1.2))
        painter.drawLine(QPointF(10, rect.height() - 1), QPointF(rect.width() - 10, rect.height() - 1))
        painter.restore()

        painter.setPen(QPen(QColor("#172D3B"), 1.0))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawRoundedRect(rect.adjusted(0.5, 0.5, -0.5, -0.5), 14.0, 14.0)

        left = 18
        right = max(left + 20, self.width() - 18)
        top = 18
        bottom = max(top + 20, self.height() - 32)
        w = right - left
        h = bottom - top

        # Dashed horizontal grid
        painter.setPen(QPen(QColor("#152A37"), 1, Qt.PenStyle.DashLine))
        for frac in (0.0, 0.25, 0.5, 0.75, 1.0):
            y = int(top + frac * h)
            painter.drawLine(left, y, right, y)

        if not self.points:
            painter.setPen(QColor("#64748B"))
            painter.setFont(make_sans_font(10))
            painter.drawText(rect.toRect(), Qt.AlignmentFlag.AlignCenter, "Collecting telemetry trend samples...")
            return

        series_specs = (
            ("cpu", QColor("#38BDF8"), 48),
            ("ram", QColor("#34D399"), 38),
            ("gpu", QColor("#FBBF24"), 26),
        )
        n = len(self.points)
        x_coords = [left + (w * 0.5 if n == 1 else (i / (n - 1)) * w) for i in range(n)]

        for key, col, alpha_top in series_specs:
            pts = []
            for i, item in enumerate(self.points):
                val = max(0.0, min(100.0, float(item.get(key, 0.0))))
                y = bottom - (val / 100.0) * h
                pts.append(QPointF(x_coords[i], y))

            line = QPainterPath()
            line.moveTo(pts[0])
            for pt in pts[1:]:
                line.lineTo(pt)

            if len(pts) > 1:
                fill = QPainterPath(line)
                fill.lineTo(pts[-1].x(), float(bottom))
                fill.lineTo(pts[0].x(), float(bottom))
                fill.closeSubpath()
                grad = QLinearGradient(0, top, 0, bottom)
                ct = QColor(col)
                ct.setAlpha(alpha_top)
                cb = QColor(col)
                cb.setAlpha(4)
                grad.setColorAt(0.0, ct)
                grad.setColorAt(1.0, cb)
                painter.fillPath(fill, grad)

            painter.setPen(QPen(col, 2.2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
            painter.drawPath(line)

        # Draw X-axis time labels (at most 6 evenly spaced)
        painter.setPen(QColor("#64748B"))
        painter.setFont(make_mono_font(8))
        label_count = min(6, n)
        if label_count == 1:
            indices = [0]
        else:
            indices = sorted({round(i * (n - 1) / (label_count - 1)) for i in range(label_count)})
        for idx in indices:
            lbl = str(self.points[idx].get("label", ""))
            xc = int(x_coords[idx])
            tx = max(8, min(self.width() - 56, xc - 22))
            painter.drawText(QRect(tx, bottom + 6, 48, 18), Qt.AlignmentFlag.AlignCenter, lbl)


class MultiSeriesTrendWidget(QFrame):
    """Dark clay card wrapping the 3-series Resource Utilization Trend chart."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("PanelCard")
        apply_clay_shadow(self, blur=22, y_offset=6, alpha=85)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(12)

        hdr = QHBoxLayout()
        hdr.setSpacing(10)
        titles = QVBoxLayout()
        titles.setSpacing(2)
        t_lbl = QLabel("Resource Utilization Trend")
        t_lbl.setObjectName("SectionTitle")
        self.sub_lbl = QLabel("Aggregated CPU, RAM, and GPU load sampled at 5-minute intervals")
        self.sub_lbl.setObjectName("MutedLabel")
        titles.addWidget(t_lbl)
        titles.addWidget(self.sub_lbl)
        hdr.addLayout(titles)
        hdr.addStretch(1)

        for label, col in (("CPU", "#38BDF8"), ("RAM", "#34D399"), ("GPU", "#FBBF24")):
            dot = QLabel(f"● {label}")
            dot.setStyleSheet(f"color: {col}; font-size: 12px; font-weight: 700;")
            hdr.addWidget(dot)
        layout.addLayout(hdr)

        self.canvas = _TrendPlotCanvas()
        layout.addWidget(self.canvas, 1)

    def set_trend(self, points: list[dict[str, Any]], window_label: str = "live") -> None:
        if window_label == "live":
            self.sub_lbl.setText("Real-time 1 Hz CPU, RAM, and GPU utilization (60s live stream)")
        elif window_label == "24h":
            self.sub_lbl.setText("Aggregated CPU, RAM, and GPU load sampled over the last 24 hours")
        elif window_label == "7d":
            self.sub_lbl.setText("Aggregated CPU, RAM, and GPU load sampled over the last 7 days")
        else:
            self.sub_lbl.setText("Aggregated CPU, RAM, and GPU load sampled over the last 30 days")
        self.canvas.set_points(points)


class _DonutCanvas(QWidget):
    """Custom QPainter donut ring displaying open alert share by detector/rule."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.total_open: int = 0
        self.segments: list[tuple[str, float, QColor]] = []
        self.setMinimumSize(140, 136)
        self.setFixedHeight(144)

    def set_breakdown(self, total_open: int, rules: list[dict[str, Any]], palette_fn: Any) -> None:
        self.total_open = int(total_open)
        self.segments = []
        for idx, r in enumerate(rules[:5]):
            cnt = int(r.get("count", 0))
            if cnt > 0 and self.total_open > 0:
                col = QColor(palette_fn(r, idx))
                self.segments.append((str(r.get("rule_id", "")), cnt / self.total_open, col))
        self.update()

    def paintEvent(self, _event: Any) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)

        side = min(self.width(), self.height()) - 18
        side = max(72, side)
        x = (self.width() - side) / 2.0
        y = (self.height() - side) / 2.0
        ring_rect = QRectF(x, y, side, side)
        pen_w = max(13.0, side * 0.14)

        # Base ring track
        p.setPen(QPen(QColor("#142936"), pen_w, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawEllipse(ring_rect)

        if self.total_open <= 0 or not self.segments:
            p.setPen(QPen(QColor("#34D399"), pen_w, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
            p.drawArc(ring_rect, 90 * 16, -360 * 16)
        else:
            start_deg = 90.0
            for _rule, frac, col in self.segments:
                span_deg = max(6.0, frac * 360.0)
                p.setPen(QPen(col, pen_w, Qt.PenStyle.SolidLine, Qt.PenCapStyle.FlatCap))
                p.drawArc(ring_rect, int(round(start_deg * 16)), -int(round(span_deg * 16)))
                start_deg -= span_deg

        # Center total counter
        p.setPen(QColor("#F8FAFC"))
        p.setFont(make_display_font(18, QFont.Weight.Bold))
        p.drawText(QRectF(x, y + side * 0.25, side, side * 0.34).toRect(), Qt.AlignmentFlag.AlignCenter, str(self.total_open))
        p.setPen(QColor("#94A3B8"))
        p.setFont(make_sans_font(8, QFont.Weight.Bold))
        sub_txt = "OPEN" if self.total_open > 0 else "CLEAN"
        p.drawText(QRectF(x, y + side * 0.53, side, side * 0.24).toRect(), Qt.AlignmentFlag.AlignCenter, sub_txt)


class AlertDonutWidget(QFrame):
    """Alert Rule Breakdown card combining donut ring and ranked rule counts."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("PanelCard")
        apply_clay_shadow(self, blur=22, y_offset=6, alpha=85)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(8)

        t_lbl = QLabel("Alert Rule Breakdown")
        t_lbl.setObjectName("SectionTitle")
        self.sub_lbl = QLabel("0 open alerts grouped by detector")
        self.sub_lbl.setObjectName("MutedLabel")
        layout.addWidget(t_lbl)
        layout.addWidget(self.sub_lbl)

        self.donut = _DonutCanvas()
        layout.addWidget(self.donut, 1)

        self.rows_layout = QVBoxLayout()
        self.rows_layout.setSpacing(6)
        layout.addLayout(self.rows_layout)
        self._cached_rows_key: tuple[Any, ...] | None = None

    @staticmethod
    def _color_for_rule(rule: dict[str, Any], idx: int) -> str:
        sev = str(rule.get("severity", "")).upper()
        if sev == "CRITICAL":
            return "#F87171"
        if sev == "HIGH":
            return "#FB7185" if idx % 2 == 0 else "#A855F7"
        if sev == "MEDIUM":
            return "#FBBF24"
        return "#38BDF8"

    def set_breakdown(self, total_open: int, rules: list[dict[str, Any]]) -> None:
        self.sub_lbl.setText(f"{total_open} open alert(s) grouped by detector")
        self.donut.set_breakdown(total_open, rules, self._color_for_rule)

        rows_key = tuple(
            (str(r.get("rule_id")), str(r.get("severity")), int(r.get("count", 0)), int(r.get("percent", 0)))
            for r in rules[:4]
        )
        if rows_key == self._cached_rows_key:
            return
        self._cached_rows_key = rows_key

        while self.rows_layout.count():
            it = self.rows_layout.takeAt(0)
            if it.widget():
                it.widget().deleteLater()

        if not rules:
            ok_lbl = QLabel("All detector rules clean — 0 open alerts.")
            ok_lbl.setObjectName("MutedLabel")
            self.rows_layout.addWidget(ok_lbl)
            return

        for idx, r in enumerate(rules[:4]):
            row = QHBoxLayout()
            row.setContentsMargins(0, 1, 0, 1)
            row.setSpacing(8)
            sev_title = str(r.get("severity", "")).title()
            left = QLabel(f"{r.get('rule_id')} ({sev_title})")
            left.setMinimumHeight(18)
            left.setStyleSheet("color: #CBD5E1; font-size: 12px;")
            col = self._color_for_rule(r, idx)
            right = QLabel(f"{r.get('count')} ({r.get('percent')}%)")
            right.setMinimumHeight(18)
            right.setFont(make_mono_font(9, QFont.Weight.Bold))
            right.setStyleSheet(f"color: {col}; font-size: 12px;")
            row.addWidget(left)
            row.addStretch(1)
            row.addWidget(right)
            wrap = QWidget()
            wrap.setLayout(row)
            self.rows_layout.addWidget(wrap)


class _ThermalBar(QWidget):
    """Recessed progress bar track showing normalized thermal sensor level."""

    def __init__(self, temp_c: float, max_c: float, accent_hex: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.temp_c = float(temp_c)
        self.max_c = max(40.0, float(max_c))
        self.accent_col = QColor(accent_hex)
        self.setFixedHeight(8)

    def paintEvent(self, _event: Any) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(0, 0, float(self.width()), float(self.height()))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#091319"))
        p.drawRoundedRect(r, 4.0, 4.0)

        ratio = max(0.06, min(1.0, self.temp_c / self.max_c))
        fill_w = max(8.0, r.width() * ratio)
        fill_rect = QRectF(0, 0, fill_w, r.height())
        p.setBrush(self.accent_col)
        p.drawRoundedRect(fill_rect, 4.0, 4.0)


class ThermalEnvelopeWidget(QFrame):
    """Dark clay card listing live CPU, GPU, and NVMe temperature bars."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("PanelCard")
        apply_clay_shadow(self, blur=22, y_offset=6, alpha=85)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(10)

        t_lbl = QLabel("Thermal & Sensor Envelope")
        t_lbl.setObjectName("SectionTitle")
        sub = QLabel("Live hardware temperatures across CPU, GPU, and NVMe")
        sub.setObjectName("MutedLabel")
        layout.addWidget(t_lbl)
        layout.addWidget(sub)

        self.sensors_layout = QVBoxLayout()
        self.sensors_layout.setSpacing(12)
        layout.addLayout(self.sensors_layout)
        layout.addStretch(1)
        self._cached_keys: list[str] | None = None
        self._row_widgets: list[tuple[QLabel, _ThermalBar]] = []

    @staticmethod
    def _sensor_color(category: str, idx: int) -> str:
        cat = category.lower()
        if cat == "cpu":
            return "#38BDF8"
        if cat == "gpu":
            return "#FBBF24"
        return "#A855F7" if idx % 2 == 0 else "#34D399"

    def set_sensors(self, sensors: list[dict[str, Any]]) -> None:
        shown = list(sensors[:6])
        keys = [f"{s.get('category', 'disk')}:{s.get('label', '')}" for s in shown]
        if shown and keys == self._cached_keys and len(self._row_widgets) == len(shown):
            for (val_lbl, bar), s in zip(self._row_widgets, shown):
                temp_c = float(s.get("temp_c", 0.0))
                max_c = float(s.get("max_c", 90.0))
                val_lbl.setText(f"{temp_c:.1f}°C")
                bar.temp_c = temp_c
                bar.max_c = max(40.0, max_c)
                bar.update()
            return

        if not shown and self._cached_keys == []:
            return

        self._cached_keys = keys
        self._row_widgets.clear()
        while self.sensors_layout.count():
            it = self.sensors_layout.takeAt(0)
            if it.widget():
                it.widget().deleteLater()

        if not shown:
            empty = QLabel("No thermal hwmon/NVMe sensors reported on this host.")
            empty.setObjectName("MutedLabel")
            self.sensors_layout.addWidget(empty)
            return

        disk_idx = 0
        for s in shown:
            cat = str(s.get("category", "disk"))
            col = self._sensor_color(cat, disk_idx)
            if cat == "disk":
                disk_idx += 1

            temp_c = float(s.get("temp_c", 0.0))
            max_c = float(s.get("max_c", 90.0))

            row_wrap = QWidget()
            rv = QVBoxLayout(row_wrap)
            rv.setContentsMargins(0, 0, 0, 0)
            rv.setSpacing(5)

            top = QHBoxLayout()
            lbl = QLabel(str(s.get("label", "Sensor")))
            lbl.setStyleSheet("color: #CBD5E1; font-size: 12px; font-weight: 600;")
            val = QLabel(f"{temp_c:.1f}°C")
            val.setFont(make_mono_font(10, QFont.Weight.Bold))
            val.setStyleSheet(f"color: {col}; font-size: 12px;")
            top.addWidget(lbl)
            top.addStretch(1)
            top.addWidget(val)
            rv.addLayout(top)
            bar = _ThermalBar(temp_c, max_c, col)
            rv.addWidget(bar)
            self._row_widgets.append((val, bar))
            self.sensors_layout.addWidget(row_wrap)

from __future__ import annotations

import io
from datetime import datetime, timezone
from typing import Any

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _fmt(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    return str(value)


def _prepared_rows(records: list[dict[str, Any]], fields: list[tuple[str, str]]) -> list[list[str]]:
    header = [label for _, label in fields]
    rows = [header]
    for record in records:
        rows.append([_fmt(record.get(key)) for key, _ in fields])
    return rows


def _summary_rows(report: dict[str, Any]) -> list[list[str]]:
    summary = report.get("summary", {})
    availability = report.get("data_availability", {})
    rows = [
        ["Field", "Value"],
        ["Report ID", _fmt(report.get("report_id"))],
        ["Generated at (UTC)", _fmt(report.get("generated_at"))],
        ["Timezone", _fmt(report.get("timezone"))],
        ["Total records", str(summary.get("total_records", 0))],
        ["Network Alerts (Module 2)", str(summary.get("by_source", {}).get("Module 2 · Network Alerts", 0))],
        ["Suspicious Activity (Module 3)", str(summary.get("by_source", {}).get("Module 3 · Suspicious Activity", 0))],
        ["Threat Predictions (Module 4)", str(summary.get("by_source", {}).get("Module 4 · Threat Predictions", 0))],
        ["Alerts available", "Yes" if availability.get("network_alerts", {}).get("available") else "No"],
        ["Suspicious activity available", "Yes" if availability.get("suspicious_activity", {}).get("available") else "No"],
        ["Threat predictions available", "Yes" if availability.get("threat_predictions", {}).get("available") else "No"],
    ]
    for note in summary.get("notes", []) or []:
        rows.append(["Note", _fmt(note)])
    return rows


def _alert_rows(records: list[dict[str, Any]]) -> list[list[str]]:
    fields = [
        ("identifier", "Identifier"),
        ("category", "Rule / Category"),
        ("severity", "Severity"),
        ("status", "Status"),
        ("source_ip", "Source IP"),
        ("destination_ip", "Destination IP"),
        ("risk_score", "Risk Score"),
        ("prediction.attack_probability", "Attack Probability"),
        ("prediction.predicted_class", "Predicted Class"),
        ("detected_at", "Detected At (UTC)"),
        ("explanation", "Explanation"),
        ("capture_source", "Capture Source"),
    ]
    rows = [[header for _, header in fields]]
    for record in records:
        row = []
        for key, _ in fields:
            value = record
            for part in key.split("."):
                value = (value or {}).get(part) if isinstance(value, dict) else None
            row.append(_fmt(value))
        rows.append(row)
    return rows


def _suspicious_rows(records: list[dict[str, Any]]) -> list[list[str]]:
    fields = [
        ("identifier", "Identifier"),
        ("category", "Kind"),
        ("classification", "Classification"),
        ("severity", "Severity"),
        ("source_ip", "Source IP"),
        ("destination_ip", "Destination IP"),
        ("risk_score", "Risk Score"),
        ("detected_at", "Detected At (UTC)"),
        ("reason", "Reason"),
        ("tags", "Tags"),
    ]
    rows = [[header for _, header in fields]]
    for record in records:
        rows.append([_fmt(record.get(key)) for key, _ in fields])
    return rows


def _prediction_rows(records: list[dict[str, Any]]) -> list[list[str]]:
    fields = [
        ("identifier", "Identifier"),
        ("category", "Predicted Class / Category"),
        ("severity", "Risk Category"),
        ("source_ip", "Source IP"),
        ("destination_ip", "Destination IP"),
        ("risk_score", "Risk Score"),
        ("prediction.attack_probability", "Attack Probability"),
        ("prediction.predicted_class", "Predicted Class"),
        ("detected_at", "Detected At (UTC)"),
    ]
    rows = [[header for _, header in fields]]
    for record in records:
        row = []
        for key, _ in fields:
            value = record
            for part in key.split("."):
                value = (value or {}).get(part) if isinstance(value, dict) else None
            row.append(_fmt(value))
        rows.append(row)
    return rows


def _build_workbook(report: dict[str, Any]) -> bytes:
    workbook = Workbook()
    header_fill = PatternFill("solid", fgColor="1F3A5F")
    header_font = Font(bold=True, color="FFFFFF")

    def style_sheet(worksheet, rows: list[list[str]]) -> None:
        for row_idx, row in enumerate(rows, start=1):
            for col_idx, value in enumerate(row, start=1):
                cell = worksheet.cell(row=row_idx, column=col_idx, value=value)
                cell.alignment = Alignment(vertical="top", wrap_text=True)
                if row_idx == 1:
                    cell.fill = header_fill
                    cell.font = header_font
        worksheet.freeze_panes = "A2"
        if rows:
            worksheet.column_dimensions["A"].width = 28
            worksheet.column_dimensions["B"].width = 28

    # Summary
    summary_sheet = workbook.active
    summary_sheet.title = "Summary"
    style_sheet(summary_sheet, _summary_rows(report))

    def add_sheet(title: str, rows: list[list[str]], available: bool, reason: str | None = None) -> None:
        worksheet = workbook.create_sheet(title=title[:31])
        if available:
            style_sheet(worksheet, rows)
        else:
            style_sheet(worksheet, [["Field", "Value"], ["Available", "No"], ["Reason", _fmt(reason) or "No data available"]])

    add_sheet(
        "Network Alerts",
        _alert_rows(report.get("network_alerts", [])),
        bool(report.get("network_alerts")),
        None,
    )
    add_sheet(
        "Suspicious Activity",
        _suspicious_rows(report.get("suspicious_activity", [])),
        bool(report.get("suspicious_activity")),
        None,
    )
    add_sheet(
        "Anomaly Classifications",
        _suspicious_rows(report.get("suspicious_activity", [])),
        bool(report.get("suspicious_activity")),
        None,
    )
    add_sheet(
        "Threat Predictions",
        _prediction_rows(report.get("threat_predictions", [])),
        bool(report.get("threat_predictions")),
        (report.get("data_availability", {}).get("threat_predictions", {}) or {}).get("reason"),
    )

    buffer = io.BytesIO()
    workbook.save(buffer)
    return buffer.getvalue()


def _build_pdf(report: dict[str, Any]) -> bytes:
    buffer = io.BytesIO()
    generated = _fmt(report.get("generated_at"))

    # Landscape letter: 279.4mm x 215.9mm. Use generous margins so every
    # column stays inside the printable area (no left/right clipping).
    doc = SimpleDocTemplate(
        buffer,
        pagesize=landscape(letter),
        leftMargin=14 * mm,
        rightMargin=14 * mm,
        topMargin=16 * mm,
        bottomMargin=18 * mm,
        title="NetShield AI Threat Intelligence Report",
        author="NetShield AI",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontSize=16,
        leading=20,
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "ReportSubtitle",
        parent=styles["BodyText"],
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#333333"),
    )
    heading_style = ParagraphStyle(
        "ReportHeading",
        parent=styles["Heading2"],
        fontSize=13,
        leading=16,
        spaceBefore=14,
        spaceAfter=6,
        textColor=colors.HexColor("#1F3A5F"),
    )
    subheading_style = ParagraphStyle(
        "ReportSubheading",
        parent=styles["Heading3"],
        fontSize=10.5,
        leading=13,
        spaceBefore=8,
        spaceAfter=3,
    )
    body_style = ParagraphStyle(
        "ReportBody",
        parent=styles["BodyText"],
        fontSize=8.5,
        leading=11,
    )
    small_style = ParagraphStyle(
        "ReportSmall",
        parent=styles["BodyText"],
        fontSize=7.5,
        leading=10,
        textColor=colors.HexColor("#444444"),
    )

    # Usable printable width on landscape letter (in mm).
    page_width_mm = landscape(letter)[0] / mm
    usable_width_mm = page_width_mm - 14 * 2  # left + right margins
    header_color = colors.HexColor("#1F3A5F")
    alt_color = colors.HexColor("#F2F5F9")

    def _cell(text: Any, *, header: bool = False, small: bool = False) -> Paragraph:
        if isinstance(text, Paragraph):
            return text
        raw = _fmt(text)
        style = ParagraphStyle(
            f"cell-{id(text)}-{header}-{small}",
            parent=styles["BodyText"],
            fontSize=7 if small else 8.5,
            leading=9 if small else 11,
            textColor=colors.white if header else colors.HexColor("#1a1a1a"),
        )
        return Paragraph(raw if raw else "—", style)

    def _make_table(
        rows: list[list[Any]],
        col_widths_mm: list[float],
        *,
        font_small: bool = False,
        repeat: int = 1,
    ) -> Table:
        header_count = len(rows[0])
        # Ensure widths sum to the usable width and that every column fits.
        total_requested = sum(col_widths_mm[:header_count])
        if total_requested > usable_width_mm:
            scale = usable_width_mm / total_requested
            col_widths_mm = [w * scale for w in col_widths_mm[:header_count]]
        else:
            col_widths_mm = col_widths_mm[:header_count] + [usable_width_mm - sum(col_widths_mm[:header_count])]

        wrapped_rows = [
            [_cell(value, header=(row_idx == 0), small=font_small) for value in row]
            for row_idx, row in enumerate(rows)
        ]
        table = Table(wrapped_rows, colWidths=[w * mm for w in col_widths_mm], repeatRows=repeat)
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, repeat - 1), header_color),
                    ("TEXTCOLOR", (0, 0), (-1, repeat - 1), colors.white),
                    ("FONTNAME", (0, 0), (-1, repeat - 1), "Helvetica-Bold"),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#9AA7B4")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 4),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                    ("TOPPADDING", (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                    ("ROWBACKGROUNDS", (0, repeat), (-1, -1), [colors.white, alt_color]),
                    ("ALLOWED_COMPRESSION", (0, 0), (-1, -1), 1),
                ]
            )
        )
        return table

    def _on_page(canvas, doc_) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.HexColor("#555555"))
        canvas.drawString(14 * mm, 10 * mm, "NetShield AI — Threat Intelligence Report")
        canvas.drawRightString(
            landscape(letter)[0] - 14 * mm,
            10 * mm,
            f"Page {doc_.page}",
        )
        canvas.restoreState()

    story = []
    story.append(Paragraph("NetShield AI — Threat Intelligence Report", title_style))
    story.append(Paragraph(f"Report ID: {_fmt(report.get('report_id'))}", subtitle_style))
    story.append(Paragraph(f"Generated at (UTC): {generated} · Timezone: {_fmt(report.get('timezone'))}", subtitle_style))
    story.append(Spacer(1, 6))

    summary = report.get("summary", {})
    story.append(Paragraph("Summary", heading_style))
    summary_data: list[list[str]] = [["Metric", "Value"]]
    summary_data.append(["Total records", str(summary.get("total_records", 0))])
    for source, count in (summary.get("by_source") or {}).items():
        summary_data.append([source, str(count)])
    for note in summary.get("notes", []) or []:
        summary_data.append(["Note", note])
    story.append(_make_table(summary_data, [80 * mm, usable_width_mm - 80 * mm]))

    def add_table_section(title: str, rows: list[list[Any]], available: bool, reason: str | None) -> None:
        story.append(Paragraph(title, heading_style))
        if not available:
            story.append(Paragraph(f"Data unavailable: {_fmt(reason) or 'No records available.'}", small_style))
            return
        if not rows or len(rows) == 1:
            story.append(Paragraph("No records available.", small_style))
            return

        header_row = rows[0]
        col_count = len(header_row)

        # Distribute usable width across columns. Wide text-heavy columns
        # (Explanation, Reason, Tags, identifiers) get more space; short
        # columns (Severity, Status, Risk Score) get less.
        if col_count == 12:
            # Network Alerts: split into a compact summary + a detailed table
            # so every field remains readable without clipping.
            summary_fields_idx = [0, 1, 2, 3, 4, 5, 6, 11]  # id, rule, sev, status, src, dst, risk, capture
            detail_fields_idx = [0, 7, 8, 9, 10]  # id, prob, class, detected, explanation
            story.append(Paragraph("Summary", subheading_style))
            story.append(
                _make_table(
                    [[header_row[i] for i in summary_fields_idx]]
                    + [[row[i] for i in summary_fields_idx] for row in rows[1:]],
                    [22, 40, 18, 22, 30, 30, 22, 30],
                    font_small=False,
                )
            )
            story.append(Spacer(1, 6))
            story.append(Paragraph("Detailed records (prediction & explanation)", subheading_style))
            story.append(
                _make_table(
                    [[header_row[i] for i in detail_fields_idx]]
                    + [[row[i] for i in detail_fields_idx] for row in rows[1:]],
                    [30, 30, 30, 45, usable_width_mm - 135],
                    font_small=True,
                )
            )
            return

        # Other tables: evenly distribute usable width, with a slightly wider
        # last column for reason/tags/detected-at text.
        if col_count == 10:
            weights = [30, 30, 28, 24, 32, 32, 26, 40, 60, 40]
        elif col_count == 9:
            weights = [32, 40, 30, 32, 32, 28, 40, 40, 60]
        else:
            weights = [usable_width_mm / col_count] * col_count

        total_weight = sum(weights[:col_count])
        col_widths = [usable_width_mm * (w / total_weight) for w in weights[:col_count]]
        story.append(
            _make_table(rows, col_widths, font_small=True)
        )

    availability = report.get("data_availability", {})

    add_table_section(
        "Network Alerts (Module 2)",
        _alert_rows(report.get("network_alerts", [])),
        bool(report.get("network_alerts")),
        None,
    )
    add_table_section(
        "Suspicious Activity (Module 3)",
        _suspicious_rows(report.get("suspicious_activity", [])),
        bool(report.get("suspicious_activity")),
        None,
    )
    add_table_section(
        "Anomaly Classifications (Module 3)",
        _suspicious_rows(report.get("suspicious_activity", [])),
        bool(report.get("suspicious_activity")),
        None,
    )
    add_table_section(
        "Threat Predictions (Module 4)",
        _prediction_rows(report.get("threat_predictions", [])),
        bool(report.get("threat_predictions")),
        (availability.get("threat_predictions", {}) or {}).get("reason"),
    )

    story.append(Spacer(1, 10))
    story.append(Paragraph("Data availability notes", subheading_style))
    story.append(
        Paragraph(
            "Sources are fetched from existing backend services. Suspicious activity classifications are "
            "deterministic heuristics and do not confirm an attack. Threat prediction ROC-AUC/PR-AUC are model "
            "metrics and are not accuracy; the model is not validated and thresholds remain pending owner review.",
            small_style,
        )
    )

    doc.build(story, onFirstPage=_on_page, onLaterPages=_on_page)
    return buffer.getvalue()
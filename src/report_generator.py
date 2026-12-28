"""Downloadable PDF and printable HTML security report generator for PhishGuard."""

from __future__ import annotations

import html
import textwrap

from src.risk_engine import EmailScanResult, SYSTEM_LIMITATIONS
from src.url_analyzer import URLAnalysisResult


def _pdf_escape(text: str) -> str:
    ascii_text = text.encode("latin-1", errors="replace").decode("latin-1")
    return ascii_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


class _SimplePDFBuilder:
    PAGE_WIDTH = 612
    PAGE_HEIGHT = 792
    MARGIN_X = 48
    TOP_Y = 744
    BOTTOM_Y = 56

    def __init__(self) -> None:
        self._pages: list[list[str]] = []
        self._current: list[str] = []
        self._y: float = self.TOP_Y
        self._start_new_page(first=True)

    def _start_new_page(self, first: bool = False) -> None:
        if not first and self._current:
            self._pages.append(self._current)
        self._current = []
        self._y = self.TOP_Y
        page_num = len(self._pages) + 1
        self._current.append("0.45 0.50 0.58 rg")
        self._current.append(
            f"BT /F1 8 Tf {self.MARGIN_X} 28 Td "
            f"({_pdf_escape('PhishGuard - Intelligent Phishing Email Detection System | Privacy-Safe Report')}) Tj ET"
        )
        self._current.append(
            f"BT /F1 8 Tf {self.PAGE_WIDTH - 92} 28 Td (Page {page_num}) Tj ET"
        )

    def _ensure_space(self, needed: float) -> None:
        if self._y - needed < self.BOTTOM_Y:
            self._start_new_page()

    def add_banner(self, title: str, subtitle: str, badge_text: str, badge_rgb: tuple[float, float, float]) -> None:
        banner_h = 68
        bottom = self.PAGE_HEIGHT - 36 - banner_h
        self._current.append("0.04 0.08 0.16 rg")
        self._current.append(
            f"{self.MARGIN_X - 8} {bottom} {self.PAGE_WIDTH - 2 * (self.MARGIN_X - 8)} {banner_h} re f"
        )
        self._current.append("0.02 0.71 0.83 rg")
        self._current.append(
            f"{self.MARGIN_X - 8} {bottom + banner_h - 4} {self.PAGE_WIDTH - 2 * (self.MARGIN_X - 8)} 4 re f"
        )
        self._current.append("1 1 1 rg")
        self._current.append(
            f"BT /F2 17 Tf {self.MARGIN_X + 6} {bottom + 38} Td ({_pdf_escape(title)}) Tj ET"
        )
        self._current.append("0.68 0.84 0.90 rg")
        self._current.append(
            f"BT /F1 9.5 Tf {self.MARGIN_X + 6} {bottom + 18} Td ({_pdf_escape(subtitle)}) Tj ET"
        )
        r, g, b = badge_rgb
        badge_w = 112
        badge_x = self.PAGE_WIDTH - self.MARGIN_X - badge_w - 4
        self._current.append(f"{r:.2f} {g:.2f} {b:.2f} rg")
        self._current.append(f"{badge_x} {bottom + 20} {badge_w} 26 re f")
        self._current.append("1 1 1 rg")
        self._current.append(
            f"BT /F2 10 Tf {badge_x + 12} {bottom + 29} Td ({_pdf_escape(badge_text.upper())}) Tj ET"
        )
        self._y = bottom - 22

    def add_section(self, heading: str) -> None:
        self._ensure_space(34)
        self._y -= 6
        self._current.append("0.04 0.45 0.56 rg")
        self._current.append(
            f"BT /F2 12 Tf {self.MARGIN_X} {self._y:.1f} Td ({_pdf_escape(heading)}) Tj ET"
        )
        self._y -= 6
        self._current.append("0.82 0.87 0.92 RG 0.7 w")
        self._current.append(
            f"{self.MARGIN_X} {self._y:.1f} m {self.PAGE_WIDTH - self.MARGIN_X} {self._y:.1f} l S"
        )
        self._y -= 14

    def add_kv_line(self, label: str, value: str) -> None:
        wrapped = textwrap.wrap(f"{label}: {value}", width=88) or [f"{label}: {value}"]
        self._ensure_space(14 * len(wrapped) + 4)
        for idx, line in enumerate(wrapped):
            if idx == 0 and ":" in line:
                key_part, rest = line.split(":", 1)
                self._current.append("0.12 0.16 0.24 rg")
                self._current.append(
                    f"BT /F2 9.5 Tf {self.MARGIN_X} {self._y:.1f} Td ({_pdf_escape(key_part + ':')}) Tj ET"
                )
                offset = min(195, max(85, len(key_part) * 5.7 + 12))
                self._current.append("0.20 0.24 0.32 rg")
                self._current.append(
                    f"BT /F1 9.5 Tf {self.MARGIN_X + offset:.1f} {self._y:.1f} Td ({_pdf_escape(rest.strip())}) Tj ET"
                )
            else:
                self._current.append("0.20 0.24 0.32 rg")
                self._current.append(
                    f"BT /F1 9.5 Tf {self.MARGIN_X + 12} {self._y:.1f} Td ({_pdf_escape(line)}) Tj ET"
                )
            self._y -= 13.5

    def add_paragraph(self, text: str, indent: int = 0, font: str = "F1", size: float = 9.5) -> None:
        clean = text.replace("**", "")
        max_chars = max(55, int(92 - indent / 5))
        lines = textwrap.wrap(clean, width=max_chars) or [""]
        self._ensure_space(len(lines) * (size + 4) + 6)
        self._current.append("0.18 0.22 0.30 rg")
        for line in lines:
            self._current.append(
                f"BT /{font} {size:.1f} Tf {self.MARGIN_X + indent} {self._y:.1f} Td ({_pdf_escape(line)}) Tj ET"
            )
            self._y -= size + 4
        self._y -= 3

    def add_bullet(self, title: str, detail: str = "") -> None:
        text = f"- {title}" + (f": {detail}" if detail else "")
        self.add_paragraph(text, indent=8, font="F1", size=9.2)

    def build_bytes(self) -> bytes:
        if self._current:
            self._pages.append(self._current)
            self._current = []

        objects: list[bytes] = []

        def _add_obj(data: bytes) -> int:
            objects.append(data)
            return len(objects)

        _add_obj(b"<< /Type /Catalog /Pages 2 0 R >>")
        _add_obj(b"")
        _add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
        _add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")

        page_obj_ids: list[int] = []
        for commands in self._pages:
            stream_bytes = ("\n".join(commands) + "\n").encode("latin-1", errors="replace")
            content_obj = (
                f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
                + stream_bytes
                + b"endstream"
            )
            content_id = _add_obj(content_obj)
            page_dict = (
                f"<< /Type /Page /Parent 2 0 R "
                f"/MediaBox [0 0 {self.PAGE_WIDTH} {self.PAGE_HEIGHT}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
                f"/Contents {content_id} 0 R >>"
            ).encode("ascii")
            page_id = _add_obj(page_dict)
            page_obj_ids.append(page_id)

        kids = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
        objects[1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_obj_ids)} >>".encode("ascii")

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: list[int] = [0]
        for idx, obj in enumerate(objects, start=1):
            offsets.append(len(out))
            out.extend(f"{idx} 0 obj\n".encode("ascii"))
            out.extend(obj)
            out.extend(b"\nendobj\n")

        xref_pos = len(out)
        out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))

        out.extend(
            (
                f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
                f"startxref\n{xref_pos}\n%%EOF\n"
            ).encode("ascii")
        )
        return bytes(out)


def _risk_rgb(risk_level: str) -> tuple[float, float, float]:
    if risk_level == "High Risk":
        return (0.86, 0.21, 0.27)
    if risk_level == "Suspicious":
        return (0.85, 0.55, 0.06)
    return (0.09, 0.64, 0.42)


def generate_pdf_report(result: EmailScanResult) -> bytes:
    pdf = _SimplePDFBuilder()
    pdf.add_banner(
        title="PhishGuard Security Analysis Report",
        subtitle=f"Report ID: {result.report_id}  |  Timestamp (UTC): {result.scanned_at_utc}",
        badge_text=result.overall_classification,
        badge_rgb=_risk_rgb(result.overall_classification),
    )

    pdf.add_section("1. Executive Summary")
    pdf.add_kv_line("Report ID", result.report_id)
    pdf.add_kv_line("Scan Timestamp (UTC)", result.scanned_at_utc)
    pdf.add_kv_line("Scan Type", result.scan_type)
    pdf.add_kv_line("Overall Classification", f"{result.overall_classification} (Combined Triage Score: {result.overall_risk_score}/100)")
    pdf.add_kv_line(
        "Machine Learning Prediction",
        (
            f"{result.ml_prediction.predicted_label} "
            f"(Phishing Probability: {result.ml_prediction.phishing_probability * 100:.1f}%, "
            f"Model Confidence: {result.ml_prediction.model_confidence * 100:.1f}%, "
            f"Model: {result.ml_prediction.model_name})"
            if result.ml_prediction.available
            else f"{result.ml_prediction.predicted_label} ({result.ml_prediction.note})"
        ),
    )
    pdf.add_kv_line(
        "Heuristic Risk Score",
        f"{result.heuristic_risk_score}/100 ({result.heuristic_risk_level}) - Independent of ML probability",
    )
    pdf.add_kv_line("Privacy Notice", "Raw email body and credentials are excluded from this report by default.")
    pdf.add_paragraph(result.explanation)

    pdf.add_section("2. Sender & Authentication Header Summary")
    sa = result.heuristic_result.sender_analysis
    hr = result.header_result
    pdf.add_kv_line("Sender Domain", str(sa.get("sender_domain", "Not provided")))
    pdf.add_kv_line("Reply-To Mismatch", "Yes (Mismatch Detected)" if hr.reply_to_mismatch else "No")
    pdf.add_kv_line("SPF Status", hr.spf_status)
    pdf.add_kv_line("DKIM Status", hr.dkim_status)
    pdf.add_kv_line("DMARC Status", hr.dmarc_status)
    pdf.add_paragraph(hr.summary_note)

    pdf.add_section("3. Detected Warning Signs & Heuristic Indicators")
    if not result.heuristic_result.findings:
        pdf.add_paragraph("No explicit rule-based phishing indicators were triggered during analysis.")
    else:
        for finding in result.heuristic_result.findings:
            pdf.add_bullet(
                f"{finding.rule_name} [+{finding.weight} pts | {finding.category}]",
                f"Evidence: {finding.evidence}. Why it matters: {finding.why_it_matters}",
            )

    pdf.add_section("4. Offline URL Analysis (Non-Clickable Defanged Display)")
    if not result.url_results:
        pdf.add_paragraph("No URLs were extracted from the analysed email.")
    else:
        for u in result.url_results:
            if not u.is_valid:
                pdf.add_bullet(u.defanged_url or "Malformed URL", u.error_message)
            else:
                ind_summary = (
                    ", ".join(i.rule_name for i in u.indicators)
                    if u.indicators
                    else "No structural anomalies detected"
                )
                pdf.add_bullet(
                    f"{u.defanged_url} [{u.risk_level} - {u.risk_score}/100]",
                    f"Domain: {u.extracted_domain} | Protocol: {u.protocol} | Indicators: {ind_summary}",
                )

    pdf.add_section("5. Recommended Security Actions")
    for action in result.recommended_actions:
        pdf.add_bullet(action)

    pdf.add_section("6. System Limitations & Disclaimer")
    for lim in result.system_limitations:
        pdf.add_bullet(lim)

    return pdf.build_bytes()


def generate_url_pdf_report(url_result: URLAnalysisResult, report_id: str, scanned_at_utc: str) -> bytes:
    pdf = _SimplePDFBuilder()
    pdf.add_banner(
        title="PhishGuard URL Structural Analysis Report",
        subtitle=f"Report ID: {report_id}  |  Timestamp (UTC): {scanned_at_utc}",
        badge_text=url_result.risk_level,
        badge_rgb=_risk_rgb(url_result.risk_level),
    )

    pdf.add_section("1. URL Inspection Summary (Offline Only)")
    pdf.add_kv_line("Defanged URL", url_result.defanged_url)
    pdf.add_kv_line("Risk Classification", f"{url_result.risk_level} ({url_result.risk_score}/100)")
    pdf.add_kv_line("Protocol", url_result.protocol or "Unknown")
    pdf.add_kv_line("Extracted Hostname", url_result.extracted_domain or "Unavailable")
    pdf.add_kv_line("Registered Domain", url_result.registered_domain or "Unavailable")
    pdf.add_kv_line("URL Length", f"{url_result.url_length} characters")
    pdf.add_kv_line("Subdomain Count", str(url_result.subdomain_count))
    pdf.add_kv_line("IP Address Host", "Yes" if url_result.uses_ip_address else "No")

    pdf.add_section("2. Detected Indicators")
    if not url_result.indicators:
        pdf.add_paragraph("No structural phishing indicators were detected offline.")
    else:
        for ind in url_result.indicators:
            pdf.add_bullet(
                f"{ind.rule_name} [+{ind.weight} pts]",
                f"Evidence: {ind.evidence}. {ind.why_it_matters}",
            )

    pdf.add_section("3. Recommended Actions")
    for action in url_result.recommended_actions:
        pdf.add_bullet(action)

    pdf.add_section("4. System Limitations")
    for lim in SYSTEM_LIMITATIONS:
        pdf.add_bullet(lim)

    return pdf.build_bytes()


def generate_html_report(result: EmailScanResult) -> str:
    esc = html.escape
    badge_color = (
        "#EF4444"
        if result.overall_classification == "High Risk"
        else "#F59E0B"
        if result.overall_classification == "Suspicious"
        else "#10B981"
    )

    findings_html = (
        "".join(
            f"<li><strong>{esc(f.rule_name)}</strong> (+{f.weight} pts, {esc(f.category)})<br/>"
            f"<span>Evidence: {esc(f.evidence)}</span><br/>"
            f"<small>{esc(f.why_it_matters)}</small></li>"
            for f in result.heuristic_result.findings
        )
        or "<li>No rule-based phishing indicators triggered.</li>"
    )

    urls_html = (
        "".join(
            f"<li><code>{esc(u.defanged_url)}</code> — "
            f"<strong>{esc(u.risk_level)} ({u.risk_score}/100)</strong> "
            f"(Host: {esc(u.extracted_domain)}, Protocol: {esc(u.protocol)})</li>"
            for u in result.url_results
            if u.is_valid
        )
        or "<li>No URLs detected in this email.</li>"
    )

    actions_html = "".join(f"<li>{esc(a)}</li>" for a in result.recommended_actions)
    limits_html = "".join(f"<li>{esc(l)}</li>" for l in result.system_limitations)

    ml_summary = (
        f"{esc(result.ml_prediction.predicted_label)} "
        f"(Phishing Probability: {result.ml_prediction.phishing_probability * 100:.1f}%, "
        f"Confidence: {result.ml_prediction.model_confidence * 100:.1f}%)"
        if result.ml_prediction.available
        else esc(result.ml_prediction.predicted_label)
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>PhishGuard Report - {esc(result.report_id)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #1e293b; max-width: 860px; margin: 24px auto; padding: 0 20px; line-height: 1.5; }}
  .header {{ background: #0a0f1e; color: #f8fafc; padding: 20px 24px; border-radius: 10px; border-top: 4px solid #06b6d4; display: flex; justify-content: space-between; align-items: center; }}
  .badge {{ background: {badge_color}; color: #fff; padding: 8px 16px; border-radius: 999px; font-weight: 700; font-size: 14px; }}
  h2 {{ color: #0e7490; border-bottom: 1px solid #cbd5e1; padding-bottom: 6px; margin-top: 24px; }}
  .grid {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 12px; margin-top: 12px; }}
  .card {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px 16px; }}
  code {{ background: #f1f5f9; padding: 2px 6px; border-radius: 4px; word-break: break-all; }}
  li {{ margin-bottom: 8px; }}
  @media print {{ body {{ margin: 0; }} .header {{ -webkit-print-color-adjust: exact; print-color-adjust: exact; }} }}
</style>
</head>
<body>
  <div class="header">
    <div>
      <h1 style="margin:0;font-size:22px;">PhishGuard Security Analysis Report</h1>
      <div style="color:#94a3b8;font-size:13px;">Report ID: {esc(result.report_id)} | UTC: {esc(result.scanned_at_utc)}</div>
    </div>
    <div class="badge">{esc(result.overall_classification)}</div>
  </div>
  <p style="font-size:13px;color:#475569;"><em>Privacy Notice: Sensitive email body contents and credentials are excluded from this report by default.</em></p>
  <div class="grid">
    <div class="card"><strong>Machine Learning Prediction</strong><br/>{ml_summary}</div>
    <div class="card"><strong>Heuristic Risk Score</strong><br/>{result.heuristic_risk_score}/100 ({esc(result.heuristic_risk_level)})</div>
    <div class="card"><strong>SPF / DKIM / DMARC</strong><br/>{esc(result.header_result.spf_status)} / {esc(result.header_result.dkim_status)} / {esc(result.header_result.dmarc_status)}</div>
    <div class="card"><strong>Sender Domain</strong><br/>{esc(str(result.heuristic_result.sender_analysis.get('sender_domain', 'Not provided')))}</div>
  </div>
  <h2>Classification Explanation</h2>
  <p>{esc(result.explanation.replace('**', ''))}</p>
  <h2>Detected Warning Signs</h2>
  <ul>{findings_html}</ul>
  <h2>Extracted URLs (Non-Clickable)</h2>
  <ul>{urls_html}</ul>
  <h2>Recommended Security Actions</h2>
  <ul>{actions_html}</ul>
  <h2>System Limitations</h2>
  <ul>{limits_html}</ul>
</body>
</html>"""

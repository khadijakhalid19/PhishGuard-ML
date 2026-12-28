"""Standalone offline URL Analyzer page for PhishGuard."""

from __future__ import annotations

import html
import uuid
from datetime import datetime, timezone

import streamlit as st

from src.database import ScanHistoryDB
from src.report_generator import generate_url_pdf_report
from src.ui_theme import (
    COLORS,
    build_risk_gauge,
    render_html,
    render_kpi_card,
    render_page_header,
    risk_badge_html,
)
from src.url_analyzer import analyze_url

SAMPLE_URLS: dict[str, str] = {
    "Select a fictional test URL...": "",
    "High-Risk Brand Impersonation + HTTP": "http://paypal.com.account-verify-portal.xyz/signin/confirm?session=9981234567890",
    "High-Risk Raw IP + Non-Standard Port": "http://198.51.100.42:8080/banking/login/verify",
    "High-Risk Punycode Lookalike": "https://xn--pypal-4ve.example-auth.top/reset-password",
    "Suspicious URL Shortener": "https://bit.ly/3xExampleParcelTrack",
    "Low-Risk Standard HTTPS Domain": "https://docs.python.org/3/library/email.html",
}


def _load_sample_url_callback() -> None:
    chosen = st.session_state.get("url_sample_choice", "")
    url_val = SAMPLE_URLS.get(chosen, "")
    if url_val:
        st.session_state["url_input_text"] = url_val


def _clear_url_callback() -> None:
    """Clear URL input and last result safely via on_click callback."""
    st.session_state["url_input_text"] = ""
    st.session_state["last_url_result"] = None


def render_url_analyzer_page(db: ScanHistoryDB, history_enabled: bool) -> None:
    render_page_header(
        "Offline URL Threat Analyzer",
        "Inspect suspicious links using static structural heuristics. PhishGuard never visits, downloads, or resolves submitted URLs.",
    )

    st.info(
        "🔒 **Offline Safety Guarantee:** All submitted URLs are analyzed purely as text strings. "
        "PhishGuard never opens websites, follows redirects, or renders suspicious URLs as clickable hyperlinks."
    )

    if "url_input_text" not in st.session_state:
        st.session_state["url_input_text"] = ""
    if "url_sample_choice" not in st.session_state:
        st.session_state["url_sample_choice"] = next(iter(SAMPLE_URLS.keys()))

    sp_col1, sp_col2 = st.columns([2.4, 1])
    with sp_col1:
        st.selectbox(
            "Load a fictional sample URL",
            options=list(SAMPLE_URLS.keys()),
            key="url_sample_choice",
        )
    with sp_col2:
        st.markdown("<div style='height:28px'></div>", unsafe_allow_html=True)
        st.button(
            "Load Sample URL",
            type="secondary",
            on_click=_load_sample_url_callback,
            use_container_width=True,
        )

    url_input = st.text_input(
        "Paste Suspicious URL (Non-Clickable Offline Inspection)",
        key="url_input_text",
        placeholder="e.g. http://secure-login.paypal-verify.xyz/account/confirm",
    )

    b1, b2, _ = st.columns([1.2, 0.8, 2.5])
    with b1:
        analyze_clicked = st.button("🔎 Analyze URL", type="primary", use_container_width=True)
    with b2:
        st.button(
            "Clear URL",
            type="secondary",
            on_click=_clear_url_callback,
            use_container_width=True,
        )

    if analyze_clicked:
        res = analyze_url(url_input)
        report_id = f"PG-URL-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
        scanned_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        st.session_state["last_url_result"] = (res, report_id, scanned_at)

        if res.is_valid and history_enabled:
            db.save_scan(
                scan_id=report_id,
                scanned_at_utc=scanned_at,
                scan_type="URL Scan",
                risk_score=res.risk_score,
                heuristic_score=res.risk_score,
                ml_probability=None,
                classification=res.risk_level,
                indicators=[i.rule_name for i in res.indicators],
                target_summary=f"Host: {res.extracted_domain}",
            )

    saved = st.session_state.get("last_url_result")
    if saved is None:
        return

    res, report_id, scanned_at = saved
    st.markdown("---")

    if not res.is_valid:
        st.error(f"Invalid URL Input: {res.error_message}")
        return

    verdict_cls = (
        "pg-verdict-high"
        if res.risk_level == "High Risk"
        else "pg-verdict-suspicious"
        if res.risk_level == "Suspicious"
        else "pg-verdict-low"
    )
    render_html(
        f"""
        <div class="pg-verdict {verdict_cls}">
            <div style="flex:1; min-width:260px;">
                <div style="font-size:0.76rem; text-transform:uppercase; letter-spacing:0.08em; color:#CBD5E1;">
                    Offline URL Structural Risk &nbsp;•&nbsp; {html.escape(report_id)}
                </div>
                <div style="font-size:1.45rem; font-weight:800; color:#F8FAFC; margin:4px 0 8px 0;">
                    {html.escape(res.risk_level)} ({res.risk_score}/100)
                </div>
                <div class="pg-defanged-url">{html.escape(res.defanged_url)}</div>
            </div>
            <div>{risk_badge_html(res.risk_level)}</div>
        </div>
        """
    )

    left_col, right_col = st.columns([1.65, 1])

    with left_col:
        r1c1, r1c2, r1c3 = st.columns(3)
        with r1c1:
            render_kpi_card(
                "Registered Domain",
                res.registered_domain or res.extracted_domain,
                f"Host: {res.extracted_domain}",
                COLORS["accent_cyan"],
                compact_value=True,
            )
        with r1c2:
            proto_color = COLORS["low_risk"] if res.protocol == "HTTPS" else COLORS["suspicious"]
            render_kpi_card(
                "Protocol",
                res.protocol or "Unknown",
                "Encrypted transport" if res.protocol == "HTTPS" else "Unencrypted / Non-HTTPS",
                proto_color,
            )
        with r1c3:
            render_kpi_card(
                "URL Length",
                f"{res.url_length} chars",
                "Flagged long (>= 85)" if res.url_length >= 85 else "Normal length range",
                COLORS["suspicious"] if res.url_length >= 85 else COLORS["accent_teal"],
            )

        st.markdown("<div style='height:12px'></div>", unsafe_allow_html=True)

        r2c1, r2c2, r2c3 = st.columns(3)
        with r2c1:
            render_kpi_card(
                "Subdomain Count",
                str(res.subdomain_count),
                "Excessive (>= 3)" if res.subdomain_count >= 3 else "Standard depth",
                COLORS["high_risk"] if res.subdomain_count >= 3 else COLORS["accent_teal"],
            )
        with r2c2:
            render_kpi_card(
                "IP Address Host",
                "Yes" if res.uses_ip_address else "No",
                "Raw IP obscures identity" if res.uses_ip_address else "Domain-based host",
                COLORS["high_risk"] if res.uses_ip_address else COLORS["low_risk"],
            )
        with r2c3:
            render_kpi_card(
                "Impersonation Cues",
                str(len(res.impersonation_indicators)),
                "Brand mismatch flagged" if res.impersonation_indicators else "No brand mismatch",
                COLORS["high_risk"] if res.impersonation_indicators else COLORS["low_risk"],
            )

    with right_col:
        fig_gauge = build_risk_gauge(res.risk_score, "URL Risk Score", res.risk_level)
        st.plotly_chart(fig_gauge, use_container_width=True, config={"displayModeBar": False})

    if res.suspicious_characters or res.impersonation_indicators:
        det_c1, det_c2 = st.columns(2)
        with det_c1:
            chars_text = ", ".join(res.suspicious_characters) if res.suspicious_characters else "None detected"
            render_html(
                f"""
                <div class="pg-card">
                    <div class="pg-card-title">🔤 Suspicious Characters / Encoding</div>
                    <div style="color:#CBD5E1; font-size:0.88rem;">{html.escape(chars_text)}</div>
                </div>
                """
            )
        with det_c2:
            imp_text = "; ".join(res.impersonation_indicators) if res.impersonation_indicators else "None detected"
            render_html(
                f"""
                <div class="pg-card">
                    <div class="pg-card-title">🎭 Potential Impersonation Indicators</div>
                    <div style="color:#CBD5E1; font-size:0.88rem;">{html.escape(imp_text)}</div>
                </div>
                """
            )

    st.markdown('<div class="pg-card-title">🚩 Detected Structural Indicators</div>', unsafe_allow_html=True)
    if not res.indicators:
        st.success(
            "No structural phishing anomalies were detected offline. Remember: a clean lexical structure "
            "does not guarantee a website is safe."
        )
    else:
        for ind in res.indicators:
            sev_cls = "high" if ind.weight >= 20 else "medium" if ind.weight >= 14 else ""
            render_html(
                f"""
                <div class="pg-indicator-item {sev_cls}">
                    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">
                        <strong style="color:#F8FAFC;">{html.escape(ind.rule_name)}</strong>
                        <span class="pg-badge pg-badge-neutral">Weight: +{ind.weight} pts</span>
                    </div>
                    <div style="color:#CBD5E1; font-size:0.86rem; margin-top:6px;">
                        <strong>Evidence:</strong> {html.escape(ind.evidence)}
                    </div>
                    <div style="color:#94A3B8; font-size:0.84rem; margin-top:4px;">
                        <strong>Why it matters:</strong> {html.escape(ind.why_it_matters)}
                    </div>
                </div>
                """
            )

    act_col, dl_col = st.columns([2, 1])
    with act_col:
        st.markdown('<div class="pg-card-title">✅ Recommended Actions</div>', unsafe_allow_html=True)
        for idx, act in enumerate(res.recommended_actions, start=1):
            st.markdown(f"**{idx}.** {act}")
    with dl_col:
        st.markdown('<div class="pg-card-title">📄 Export Report</div>', unsafe_allow_html=True)
        pdf_bytes = generate_url_pdf_report(res, report_id, scanned_at)
        st.download_button(
            label="⬇️ Download URL PDF Report",
            data=pdf_bytes,
            file_name=f"{report_id}_URL_Report.pdf",
            mime="application/pdf",
            use_container_width=True,
        )

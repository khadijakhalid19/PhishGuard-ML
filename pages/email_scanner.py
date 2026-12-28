"""Email Scanner page for PhishGuard."""

from __future__ import annotations

import html
import re

import plotly.graph_objects as go
import streamlit as st

from src.database import ScanHistoryDB
from src.email_analyzer import SAMPLE_EMAILS, parse_uploaded_email
from src.predictor import PhishingPredictor
from src.report_generator import generate_html_report, generate_pdf_report
from src.risk_engine import EmailScanResult, evaluate_email
from src.ui_theme import (
    COLORS,
    apply_dark_plotly_layout,
    build_risk_gauge,
    render_html,
    render_page_header,
    risk_badge_html,
    risk_color,
)


def _init_scanner_state() -> None:
    defaults = {
        "scanner_sender": "",
        "scanner_reply_to": "",
        "scanner_subject": "",
        "scanner_body": "",
        "scanner_headers": "",
        "scanner_attachments": [],
        "scanner_source_type": "Email Scan",
        "scanner_last_result": None,
        "scanner_upload_warnings": [],
        "scanner_uploader_key": 0,
        "scanner_last_uploaded_sig": None,
        "scanner_sample_choice": next(iter(SAMPLE_EMAILS.keys())),
    }
    for key, val in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = val


def _load_sample_callback() -> None:
    sample_name = st.session_state.get("scanner_sample_choice")
    if sample_name not in SAMPLE_EMAILS:
        return
    sample = SAMPLE_EMAILS[sample_name]
    st.session_state["scanner_sender"] = sample["sender"]
    st.session_state["scanner_reply_to"] = sample["reply_to"]
    st.session_state["scanner_subject"] = sample["subject"]
    st.session_state["scanner_body"] = sample["body"]
    st.session_state["scanner_headers"] = sample["raw_headers"]
    st.session_state["scanner_attachments"] = []
    st.session_state["scanner_source_type"] = "Email Scan"
    st.session_state["scanner_upload_warnings"] = []
    st.session_state["scanner_last_uploaded_sig"] = None
    st.session_state["scanner_uploader_key"] = st.session_state.get("scanner_uploader_key", 0) + 1


def _clear_scanner_form_callback() -> None:
    """Reset all scanner inputs and uploaded file state cleanly before widget instantiation."""
    st.session_state["scanner_sender"] = ""
    st.session_state["scanner_reply_to"] = ""
    st.session_state["scanner_subject"] = ""
    st.session_state["scanner_body"] = ""
    st.session_state["scanner_headers"] = ""
    st.session_state["scanner_attachments"] = []
    st.session_state["scanner_source_type"] = "Email Scan"
    st.session_state["scanner_last_result"] = None
    st.session_state["scanner_upload_warnings"] = []
    st.session_state["scanner_last_uploaded_sig"] = None
    st.session_state["scanner_uploader_key"] = st.session_state.get("scanner_uploader_key", 0) + 1


def _render_scan_results(result: EmailScanResult) -> None:
    verdict_cls = (
        "pg-verdict-high"
        if result.overall_classification == "High Risk"
        else "pg-verdict-suspicious"
        if result.overall_classification == "Suspicious"
        else "pg-verdict-low"
    )
    badge_html = risk_badge_html(result.overall_classification)

    render_html(
        f"""
        <div class="pg-verdict {verdict_cls}">
            <div>
                <div style="font-size:0.76rem; text-transform:uppercase; letter-spacing:0.08em; color:#CBD5E1;">
                    Overall Risk Assessment &nbsp;•&nbsp; Report ID: {html.escape(result.report_id)}
                </div>
                <div style="font-size:1.55rem; font-weight:800; color:#F8FAFC; margin-top:4px;">
                    {html.escape(result.overall_classification)}
                    <span style="font-size:1rem; font-weight:500; color:#CBD5E1;">
                        (Combined Triage Score: {result.overall_risk_score}/100)
                    </span>
                </div>
                <div style="font-size:0.82rem; color:#CBD5E1; margin-top:4px;">
                    Decision-support analysis only — neither ML probability nor heuristic score guarantees an email is safe.
                </div>
            </div>
            <div>{badge_html}</div>
        </div>
        """
    )

    col_ml, col_heur, col_gauge = st.columns([1.15, 1.15, 1.1])

    ml = result.ml_prediction
    with col_ml:
        if ml.available:
            ml_badge = risk_badge_html(ml.predicted_label)
            prob_pct = f"{ml.phishing_probability * 100:.1f}%"
            conf_pct = f"{ml.model_confidence * 100:.1f}%"
            prob_color = (
                COLORS["high_risk"]
                if ml.phishing_probability >= 0.60
                else COLORS["suspicious"]
                if ml.phishing_probability >= 0.30
                else COLORS["low_risk"]
            )
            render_html(
                f"""
                <div class="pg-card" style="border-top: 3px solid {COLORS['accent_cyan']}; min-height:228px;">
                    <div style="display:flex; justify-content:space-between; align-items:center; gap:8px;">
                        <span class="pg-kpi-label" style="margin:0;">🤖 Machine Learning Engine</span>
                        {ml_badge}
                    </div>
                    <div style="font-size:2rem; font-weight:800; color:{prob_color}; margin-top:12px;">
                        {prob_pct}
                    </div>
                    <div style="font-size:0.84rem; color:#E2E8F0; font-weight:600;">
                        Estimated Phishing Probability
                    </div>
                    <div style="font-size:0.8rem; color:#94A3B8; margin-top:8px;">
                        Prediction: <strong>{html.escape(ml.predicted_label)}</strong> &nbsp;|&nbsp;
                        Model Confidence: <strong>{conf_pct}</strong><br/>
                        Classifier: {html.escape(ml.model_name)} ({ml.cleaned_token_count} normalized tokens)
                    </div>
                </div>
                """
            )
        else:
            render_html(
                f"""
                <div class="pg-card" style="border-top: 3px solid {COLORS['neutral']}; min-height:228px;">
                    <div class="pg-kpi-label">🤖 Machine Learning Engine</div>
                    <div style="font-size:1.25rem; font-weight:700; color:#CBD5E1; margin-top:14px;">
                        {html.escape(ml.predicted_label)}
                    </div>
                    <div style="font-size:0.84rem; color:#94A3B8; margin-top:8px;">
                        {html.escape(ml.note)}
                    </div>
                </div>
                """
            )

    with col_heur:
        h_color = risk_color(result.heuristic_risk_level)
        h_badge = risk_badge_html(result.heuristic_risk_level)
        render_html(
            f"""
            <div class="pg-card" style="border-top: 3px solid {h_color}; min-height:228px;">
                <div style="display:flex; justify-content:space-between; align-items:center; gap:8px;">
                    <span class="pg-kpi-label" style="margin:0;">🛡️ Rule-Based Heuristic Engine</span>
                    {h_badge}
                </div>
                <div style="font-size:2rem; font-weight:800; color:{h_color}; margin-top:12px;">
                    {result.heuristic_risk_score}<span style="font-size:1.1rem; color:#94A3B8;">/100</span>
                </div>
                <div style="font-size:0.84rem; color:#E2E8F0; font-weight:600;">
                    Explainable Heuristic Risk Score
                </div>
                <div style="font-size:0.8rem; color:#94A3B8; margin-top:8px;">
                    Warning Signs Triggered: <strong>{len(result.heuristic_result.findings)}</strong><br/>
                    Scale: 0–29 Low Risk &nbsp;•&nbsp; 30–59 Suspicious &nbsp;•&nbsp; 60–100 High Risk
                </div>
            </div>
            """
        )

    with col_gauge:
        fig_gauge = build_risk_gauge(
            result.heuristic_risk_score,
            "Heuristic Risk Score",
            result.heuristic_risk_level,
        )
        st.plotly_chart(fig_gauge, use_container_width=True, config={"displayModeBar": False})

    safe_explanation = re.sub(
        r"\*\*(.+?)\*\*",
        r"<strong style='color:#F8FAFC;'>\1</strong>",
        html.escape(result.explanation),
    )
    render_html(
        f"""
        <div class="pg-card">
            <div class="pg-card-title">🧠 Why PhishGuard Classified This Email</div>
            <div style="color:#CBD5E1; font-size:0.93rem; line-height:1.65;">
                {safe_explanation}
            </div>
        </div>
        """
    )

    tab_warn, tab_urls, tab_headers, tab_ml_terms, tab_actions = st.tabs(
        [
            f"🚩 Warning Signs ({len(result.heuristic_result.findings)})",
            f"🔗 Extracted URLs ({len([u for u in result.url_results if u.is_valid])})",
            "📨 Sender & Headers",
            "📊 ML Text Signals",
            "✅ Recommended Actions",
        ]
    )

    with tab_warn:
        st.caption(result.heuristic_result.disclaimer)
        if not result.heuristic_result.findings:
            st.success("No rule-based phishing warning signs were triggered on this email.")
        else:
            for finding in result.heuristic_result.findings:
                sev_cls = "high" if finding.weight >= 20 else "medium" if finding.weight >= 14 else ""
                render_html(
                    f"""
                    <div class="pg-indicator-item {sev_cls}">
                        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">
                            <div>
                                <strong style="color:#F8FAFC; font-size:0.96rem;">{html.escape(finding.rule_name)}</strong>
                                <span class="pg-badge pg-badge-cyan" style="margin-left:8px;">{html.escape(finding.category)}</span>
                            </div>
                            <span class="pg-badge pg-badge-neutral">Weight: +{finding.weight} pts</span>
                        </div>
                        <div style="color:#CBD5E1; font-size:0.86rem; margin-top:6px;">
                            <strong>Evidence:</strong> {html.escape(finding.evidence)}
                        </div>
                        <div style="color:#94A3B8; font-size:0.84rem; margin-top:4px;">
                            <strong>Why it matters:</strong> {html.escape(finding.why_it_matters)}
                        </div>
                    </div>
                    """
                )

    with tab_urls:
        st.caption(
            "All URLs are analyzed offline using structural heuristics only and displayed as non-clickable defanged text."
        )
        valid_urls = [u for u in result.url_results if u.is_valid]
        if not valid_urls:
            st.info("No URLs were detected in the email subject or body.")
        else:
            for u in valid_urls:
                u_badge = risk_badge_html(u.risk_level)
                render_html(
                    f"""
                    <div class="pg-card">
                        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px; flex-wrap:wrap; gap:8px;">
                            <span style="font-weight:700; color:#F8FAFC;">Host: {html.escape(u.extracted_domain)}</span>
                            <div>{u_badge} <span style="color:#94A3B8; font-size:0.84rem; margin-left:6px;">URL Score: {u.risk_score}/100</span></div>
                        </div>
                        <div class="pg-defanged-url">{html.escape(u.defanged_url)}</div>
                        <div style="color:#94A3B8; font-size:0.82rem; margin-top:8px;">
                            Protocol: <strong>{html.escape(u.protocol)}</strong> &nbsp;|&nbsp;
                            Registered Domain: <strong>{html.escape(u.registered_domain)}</strong> &nbsp;|&nbsp;
                            Subdomains: <strong>{u.subdomain_count}</strong> &nbsp;|&nbsp;
                            Length: <strong>{u.url_length} chars</strong> &nbsp;|&nbsp;
                            IP Host: <strong>{'Yes' if u.uses_ip_address else 'No'}</strong>
                        </div>
                    </div>
                    """
                )
                if u.indicators:
                    with st.expander(f"View {len(u.indicators)} indicator(s) for {u.extracted_domain}"):
                        for ind in u.indicators:
                            st.markdown(
                                f"- **{ind.rule_name}** (`+{ind.weight}`): {ind.evidence} — *{ind.why_it_matters}*"
                            )

    with tab_headers:
        sa = result.heuristic_result.sender_analysis
        hr = result.header_result

        s_col1, s_col2 = st.columns(2)
        with s_col1:
            render_html(
                f"""
                <div class="pg-card">
                    <div class="pg-card-title">👤 Sender & Routing Inspection</div>
                    <div style="font-size:0.87rem; color:#CBD5E1; line-height:1.75;">
                        <strong>Display Name:</strong> {html.escape(str(sa.get('display_name', 'Not provided')))}<br/>
                        <strong>From Address:</strong> {html.escape(str(sa.get('sender_email', 'Not provided')))}<br/>
                        <strong>From Domain:</strong> {html.escape(str(sa.get('sender_domain', 'Not provided')))}<br/>
                        <strong>Reply-To Address:</strong> {html.escape(hr.reply_to_email or 'Not provided')}<br/>
                        <strong>Reply-To Mismatch:</strong> {'⚠️ Yes (Different Domain)' if hr.reply_to_mismatch else 'No'}<br/>
                        <strong>Return-Path:</strong> {html.escape(hr.return_path_email or 'Not provided')}<br/>
                        <strong>Message-ID:</strong> <code>{html.escape(hr.message_id or 'Not provided')}</code>
                    </div>
                </div>
                """
            )

        with s_col2:
            render_html(
                f"""
                <div class="pg-card">
                    <div class="pg-card-title">🔐 Email Authentication (SPF / DKIM / DMARC)</div>
                    <div style="margin-bottom:10px;">
                        <div style="margin-bottom:8px;"><strong>SPF:</strong> {risk_badge_html(hr.spf_status)}</div>
                        <div style="font-size:0.81rem; color:#94A3B8; margin-bottom:10px;">{html.escape(hr.auth_explanations.get('SPF', ''))}</div>
                        <div style="margin-bottom:8px;"><strong>DKIM:</strong> {risk_badge_html(hr.dkim_status)}</div>
                        <div style="font-size:0.81rem; color:#94A3B8; margin-bottom:10px;">{html.escape(hr.auth_explanations.get('DKIM', ''))}</div>
                        <div style="margin-bottom:8px;"><strong>DMARC:</strong> {risk_badge_html(hr.dmarc_status)}</div>
                        <div style="font-size:0.81rem; color:#94A3B8;">{html.escape(hr.auth_explanations.get('DMARC', ''))}</div>
                    </div>
                </div>
                """
            )

        st.info(hr.summary_note)
        if result.heuristic_result.attachment_names:
            st.warning(
                "Attachments / File References Detected (metadata only — never executed): "
                + ", ".join(f"`{fn}`" for fn in result.heuristic_result.attachment_names)
            )

    with tab_ml_terms:
        if not ml.available:
            st.info(ml.note)
        else:
            st.caption(
                "Top TF-IDF terms inside THIS email that pushed the machine learning classifier "
                "toward Phishing (positive weights) or Legitimate (negative weights)."
            )
            t_col1, t_col2 = st.columns(2)
            with t_col1:
                st.markdown("**Terms Increasing Phishing Probability**")
                if ml.top_phishing_contributors:
                    terms = [t["term"] for t in reversed(ml.top_phishing_contributors)]
                    vals = [t["contribution"] for t in reversed(ml.top_phishing_contributors)]
                    fig_p = go.Figure(
                        go.Bar(x=vals, y=terms, orientation="h", marker_color=COLORS["high_risk"])
                    )
                    apply_dark_plotly_layout(fig_p, height=250)
                    fig_p.update_layout(xaxis_title="Positive Contribution", margin=dict(l=10, r=16, t=12, b=32))
                    st.plotly_chart(fig_p, use_container_width=True, config={"displayModeBar": False})
                else:
                    st.caption("No strong phishing-weighted tokens present.")
            with t_col2:
                st.markdown("**Terms Supporting Legitimate Classification**")
                if ml.top_legitimate_contributors:
                    terms = [t["term"] for t in reversed(ml.top_legitimate_contributors)]
                    vals = [abs(t["contribution"]) for t in reversed(ml.top_legitimate_contributors)]
                    fig_l = go.Figure(
                        go.Bar(x=vals, y=terms, orientation="h", marker_color=COLORS["low_risk"])
                    )
                    apply_dark_plotly_layout(fig_l, height=250)
                    fig_l.update_layout(xaxis_title="Legitimate Contribution Magnitude", margin=dict(l=10, r=16, t=12, b=32))
                    st.plotly_chart(fig_l, use_container_width=True, config={"displayModeBar": False})
                else:
                    st.caption("No strong legitimate-weighted tokens present.")

    with tab_actions:
        st.markdown('<div class="pg-card-title">Recommended Security Response</div>', unsafe_allow_html=True)
        for idx, action in enumerate(result.recommended_actions, start=1):
            st.markdown(f"**{idx}.** {action}")

        st.markdown("---")
        st.markdown("**System Limitations**")
        for lim in result.system_limitations:
            st.caption(f"• {lim}")

    st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)
    st.markdown('<div class="pg-card-title">📄 Export Privacy-Safe Security Report</div>', unsafe_allow_html=True)
    st.caption("Generated reports exclude raw email body content and credentials by default.")
    pdf_bytes = generate_pdf_report(result)
    html_report = generate_html_report(result)

    dl1, dl2, _ = st.columns([1.2, 1.2, 2])
    with dl1:
        st.download_button(
            label="⬇️ Download PDF Report",
            data=pdf_bytes,
            file_name=f"{result.report_id}_PhishGuard_Report.pdf",
            mime="application/pdf",
            use_container_width=True,
        )
    with dl2:
        st.download_button(
            label="🖨️ Download Printable HTML",
            data=html_report.encode("utf-8"),
            file_name=f"{result.report_id}_PhishGuard_Report.html",
            mime="text/html",
            use_container_width=True,
        )


def render_email_scanner_page(
    predictor: PhishingPredictor | None,
    db: ScanHistoryDB,
    history_enabled: bool,
) -> None:
    _init_scanner_state()

    render_page_header(
        "Email Threat Scanner",
        "Combine TF-IDF machine learning classification with explainable cybersecurity rules, offline URL inspection, and header verification.",
    )

    ctrl_col1, ctrl_col2 = st.columns([1.3, 1.1])

    with ctrl_col1:
        st.markdown('<div class="pg-card-title">🧪 Load Sample Email (Fictional Examples)</div>', unsafe_allow_html=True)
        sample_names = list(SAMPLE_EMAILS.keys())
        s_select, s_btn = st.columns([2.2, 1])
        with s_select:
            st.selectbox(
                "Choose a fictional demonstration email",
                options=sample_names,
                key="scanner_sample_choice",
                label_visibility="collapsed",
            )
        with s_btn:
            st.button(
                "Load Sample Email",
                type="secondary",
                on_click=_load_sample_callback,
                use_container_width=True,
            )

    with ctrl_col2:
        st.markdown('<div class="pg-card-title">📂 Upload .eml or .txt File (Safe Offline Parse)</div>', unsafe_allow_html=True)
        uploaded_file = st.file_uploader(
            "Upload an email file (.eml or .txt, max 5 MB)",
            type=["eml", "txt"],
            key=f"email_uploader_{st.session_state['scanner_uploader_key']}",
            label_visibility="collapsed",
            help="Attachments are never executed, remote images are never loaded, and embedded links are never opened.",
        )
        if uploaded_file is not None:
            file_sig = f"{uploaded_file.name}:{uploaded_file.size}"
            if st.session_state.get("scanner_last_uploaded_sig") != file_sig:
                try:
                    parsed = parse_uploaded_email(uploaded_file.name, uploaded_file.getvalue())
                    st.session_state["scanner_sender"] = parsed.sender
                    st.session_state["scanner_reply_to"] = parsed.reply_to
                    st.session_state["scanner_subject"] = parsed.subject
                    st.session_state["scanner_body"] = parsed.body
                    st.session_state["scanner_headers"] = parsed.raw_headers
                    st.session_state["scanner_attachments"] = parsed.attachment_names
                    st.session_state["scanner_source_type"] = "File Upload (.eml/.txt)"
                    st.session_state["scanner_upload_warnings"] = parsed.parse_warnings
                    st.session_state["scanner_last_uploaded_sig"] = file_sig
                    st.success(f"Safely parsed `{parsed.source_filename}` without executing attachments or loading remote content.")
                except ValueError as err:
                    st.error(str(err))

    if st.session_state.get("scanner_upload_warnings"):
        for warn in st.session_state["scanner_upload_warnings"]:
            st.warning(warn)

    st.markdown("<div style='height:4px'></div>", unsafe_allow_html=True)

    row1_col1, row1_col2 = st.columns(2)
    with row1_col1:
        sender = st.text_input(
            "Sender Email Address",
            key="scanner_sender",
            placeholder="e.g. Security Team <alerts@example.com>",
        )
    with row1_col2:
        reply_to = st.text_input(
            "Reply-To Address (Optional)",
            key="scanner_reply_to",
            placeholder="e.g. replies@other-domain.example",
        )

    subject = st.text_input(
        "Email Subject",
        key="scanner_subject",
        placeholder="Enter the email subject line...",
    )

    body = st.text_area(
        "Email Body",
        key="scanner_body",
        height=175,
        placeholder="Paste the email message body here (HTML tags are safely stripped and links are never visited)...",
    )

    with st.expander("📨 Raw Email Headers (Optional — enables SPF, DKIM, DMARC & Return-Path checks)", expanded=bool(st.session_state.get("scanner_headers"))):
        raw_headers = st.text_area(
            "Paste raw RFC 5322 headers",
            key="scanner_headers",
            height=130,
            placeholder="From: ...\nReply-To: ...\nReturn-Path: ...\nMessage-ID: ...\nAuthentication-Results: spf=pass; dkim=pass; dmarc=pass",
        )

    btn_col1, btn_col2, _ = st.columns([1.2, 0.9, 2.4])
    with btn_col1:
        analyze_clicked = st.button("🛡️ Analyze Email", type="primary", use_container_width=True)
    with btn_col2:
        st.button(
            "Clear Fields",
            type="secondary",
            on_click=_clear_scanner_form_callback,
            use_container_width=True,
        )

    if analyze_clicked:
        try:
            scan_result = evaluate_email(
                sender=sender,
                reply_to=reply_to,
                subject=subject,
                body=body,
                raw_headers=raw_headers,
                attachment_names=st.session_state.get("scanner_attachments", []),
                predictor=predictor,
                scan_type=st.session_state.get("scanner_source_type", "Email Scan"),
            )
            st.session_state["scanner_last_result"] = scan_result

            if history_enabled:
                sender_dom = scan_result.heuristic_result.sender_analysis.get("sender_domain", "Not provided")
                summary_label = (
                    f"Domain: {sender_dom}"
                    if sender_dom and sender_dom != "Not provided"
                    else "Email Content Scan (Redacted)"
                )
                db.save_scan(
                    scan_id=scan_result.report_id,
                    scanned_at_utc=scan_result.scanned_at_utc,
                    scan_type=scan_result.scan_type,
                    risk_score=scan_result.overall_risk_score,
                    heuristic_score=scan_result.heuristic_risk_score,
                    ml_probability=(
                        scan_result.ml_prediction.phishing_probability
                        if scan_result.ml_prediction.available
                        else None
                    ),
                    classification=scan_result.overall_classification,
                    indicators=scan_result.detected_indicator_names,
                    target_summary=summary_label,
                )
        except ValueError as err:
            st.error(str(err))

    if st.session_state.get("scanner_last_result") is not None:
        st.markdown("---")
        _render_scan_results(st.session_state["scanner_last_result"])

"""Overview Dashboard page for PhishGuard."""

from __future__ import annotations

import html
from typing import Callable

import plotly.graph_objects as go
import streamlit as st

from src.database import ScanHistoryDB
from src.ui_theme import (
    COLORS,
    apply_dark_plotly_layout,
    render_html,
    render_kpi_card,
    render_page_header,
    risk_badge_html,
)


def render_overview_page(
    db: ScanHistoryDB,
    navigate_to: Callable[[str], None],
    history_enabled: bool,
) -> None:
    render_page_header(
        "Security Operations Overview",
        "Real-time telemetry computed exclusively from your local PhishGuard email and URL scans.",
    )

    stats = db.get_dashboard_stats()

    cta_col1, cta_col2, cta_col3 = st.columns([2.4, 1.1, 1.1])
    with cta_col1:
        status_label = (
            "Local Scan History: Active (privacy-safe metadata only)"
            if history_enabled
            else "Local Scan History: Paused (scans are not saved to SQLite)"
        )
        st.caption(f"🛡️ {status_label}")
    with cta_col2:
        if st.button("🔍 Analyze New Email", type="primary", use_container_width=True):
            navigate_to("Email Scanner")
            st.rerun()
    with cta_col3:
        if st.button("🔗 Inspect URL Offline", type="secondary", use_container_width=True):
            navigate_to("URL Analyzer")
            st.rerun()

    st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)

    k1, k2, k3, k4, k5 = st.columns(5)
    with k1:
        render_kpi_card(
            "Total Emails Analysed",
            str(stats["total_emails_analyzed"]),
            f"+ {stats['total_urls_analyzed']} standalone URL scan(s)",
            COLORS["accent_cyan"],
        )
    with k2:
        render_kpi_card(
            "High-Risk Detected",
            str(stats["high_risk_count"]),
            "Risk score 60–100",
            COLORS["high_risk"],
        )
    with k3:
        render_kpi_card(
            "Suspicious Detected",
            str(stats["suspicious_count"]),
            "Risk score 30–59",
            COLORS["suspicious"],
        )
    with k4:
        render_kpi_card(
            "Low-Risk Emails",
            str(stats["low_risk_count"]),
            "Risk score 0–29",
            COLORS["low_risk"],
        )
    with k5:
        rate_str = (
            f"{stats['phishing_detection_rate']:.1f}%"
            if stats["total_emails_analyzed"] > 0
            else "—"
        )
        render_kpi_card(
            "Phishing Detection Rate",
            rate_str,
            "High-risk share of analysed emails",
            COLORS["accent_teal"],
        )

    st.markdown("<div style='height:16px'></div>", unsafe_allow_html=True)

    if stats["total_scans"] == 0:
        render_html(
            """
            <div class="pg-card" style="text-align:center; padding: 38px 24px;">
                <div style="font-size: 2.2rem; margin-bottom: 10px;">🛡️</div>
                <div style="font-size: 1.2rem; font-weight: 700; color: #F8FAFC; margin-bottom: 8px;">
                    No Scans Recorded Yet
                </div>
                <p style="color: #94A3B8; max-width: 560px; margin: 0 auto 18px auto; font-size: 0.94rem;">
                    PhishGuard never displays fabricated metrics. Run your first email scan or load one of the
                    built-in fictional sample emails to populate live threat distributions, top warning signs,
                    and recent scan activity.
                </p>
            </div>
            """
        )
        _, c_mid, _ = st.columns([1.4, 1.2, 1.4])
        with c_mid:
            if st.button("🚀 Launch Email Scanner", type="primary", use_container_width=True):
                navigate_to("Email Scanner")
                st.rerun()
        return

    chart_col1, chart_col2 = st.columns([1, 1.35])

    with chart_col1:
        st.markdown('<div class="pg-card-title">📊 Email Classification Distribution</div>', unsafe_allow_html=True)
        dist = stats["distribution"]
        if stats["total_emails_analyzed"] == 0:
            st.info("No email scans yet (only standalone URL scans recorded). Analyze an email to populate this chart.")
        else:
            labels = ["Low Risk", "Suspicious", "High Risk"]
            values = [dist["Low Risk"], dist["Suspicious"], dist["High Risk"]]
            colors = [COLORS["low_risk"], COLORS["suspicious"], COLORS["high_risk"]]
            fig_pie = go.Figure(
                go.Pie(
                    labels=labels,
                    values=values,
                    hole=0.56,
                    marker=dict(colors=colors, line=dict(color="#0A0F1E", width=2)),
                    textinfo="label+percent",
                    textposition="inside",
                    insidetextorientation="auto",
                    textfont=dict(color="#F8FAFC", size=12),
                )
            )
            apply_dark_plotly_layout(fig_pie, height=320)
            fig_pie.update_layout(margin=dict(l=16, r=16, t=24, b=36), showlegend=True)
            st.plotly_chart(fig_pie, use_container_width=True, config={"displayModeBar": False})

    with chart_col2:
        st.markdown('<div class="pg-card-title">🚩 Threat Indicators Breakdown</div>', unsafe_allow_html=True)
        top_indicators = stats["top_indicators"]
        if not top_indicators:
            st.info("No warning signs have been triggered across your recorded scans so far.")
        else:
            ind_names = [item[0] for item in reversed(top_indicators[:8])]
            ind_counts = [item[1] for item in reversed(top_indicators[:8])]
            fig_bar = go.Figure(
                go.Bar(
                    x=ind_counts,
                    y=ind_names,
                    orientation="h",
                    marker=dict(
                        color=COLORS["accent_cyan"],
                        line=dict(color="#22D3EE", width=1),
                    ),
                    text=ind_counts,
                    textposition="outside",
                    textfont=dict(color="#E2E8F0"),
                )
            )
            apply_dark_plotly_layout(fig_bar, height=320)
            fig_bar.update_layout(
                xaxis_title="Detections",
                yaxis_title="",
                margin=dict(l=10, r=36, t=18, b=32),
            )
            st.plotly_chart(fig_bar, use_container_width=True, config={"displayModeBar": False})

    st.markdown("<div style='height:10px'></div>", unsafe_allow_html=True)

    rec_col, warn_col = st.columns([1.45, 1])

    with rec_col:
        st.markdown('<div class="pg-card-title">🕒 Recent Scan Activity</div>', unsafe_allow_html=True)
        for scan in stats["recent_scans"]:
            badge = risk_badge_html(scan["classification"])
            ind_text = (
                ", ".join(scan["indicators"][:3])
                + (f" (+{len(scan['indicators']) - 3} more)" if len(scan["indicators"]) > 3 else "")
                if scan["indicators"]
                else "No warning signs triggered"
            )
            sev_cls = (
                "high"
                if scan["classification"] == "High Risk"
                else "medium"
                if scan["classification"] == "Suspicious"
                else ""
            )
            render_html(
                f"""
                <div class="pg-indicator-item {sev_cls}">
                    <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap;">
                        <div>
                            <strong style="color:#F8FAFC;">{html.escape(scan['scan_id'])}</strong>
                            <span style="color:#64748B; font-size:0.82rem; margin-left:8px;">{html.escape(scan['scan_type'])}</span>
                        </div>
                        <div>{badge} <span style="color:#94A3B8; font-size:0.82rem; margin-left:6px;">Score: {scan['risk_score']}/100</span></div>
                    </div>
                    <div style="color:#94A3B8; font-size:0.82rem; margin-top:6px;">
                        {html.escape(ind_text)}
                    </div>
                    <div style="color:#64748B; font-size:0.75rem; margin-top:4px;">
                        UTC: {html.escape(scan['scanned_at_utc'])} &nbsp;|&nbsp; Summary: {html.escape(scan['target_summary'])}
                    </div>
                </div>
                """
            )

    with warn_col:
        st.markdown('<div class="pg-card-title">⚠️ Most Frequent Warning Signs</div>', unsafe_allow_html=True)
        top_indicators = stats["top_indicators"]
        if not top_indicators:
            render_html('<div class="pg-card"><span style="color:#94A3B8;">No indicators detected yet.</span></div>')
        else:
            max_count = max(c for _, c in top_indicators) or 1
            rows_html = []
            for name, count in top_indicators[:6]:
                pct = int((count / max_count) * 100)
                rows_html.append(
                    f'<div style="margin-bottom:12px;">'
                    f'<div style="display:flex; justify-content:space-between; font-size:0.84rem; margin-bottom:4px; gap:8px;">'
                    f'<span style="color:#E2E8F0; font-weight:500;">{html.escape(name)}</span>'
                    f'<span style="color:#22D3EE; font-weight:700; white-space:nowrap;">{count}x</span>'
                    f'</div>'
                    f'<div style="background:#090E1C; border-radius:6px; height:7px; overflow:hidden; border:1px solid #1E2D4A;">'
                    f'<div style="width:{pct}%; height:100%; background:linear-gradient(90deg,#06B6D4,#14B8A6);"></div>'
                    f'</div>'
                    f'</div>'
                )
            render_html(f'<div class="pg-card">{"".join(rows_html)}</div>')

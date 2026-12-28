"""Shared UI styling, SVG brand assets, badges, and Plotly chart helpers for PhishGuard."""

from __future__ import annotations

import html
from typing import Any

import plotly.graph_objects as go
import streamlit as st

COLORS = {
    "bg_primary": "#0A0F1E",
    "bg_card": "#111A2E",
    "bg_card_alt": "#162238",
    "border": "#1E2D4A",
    "text_primary": "#F1F5F9",
    "text_secondary": "#94A3B8",
    "accent_cyan": "#06B6D4",
    "accent_teal": "#14B8A6",
    "low_risk": "#10B981",
    "suspicious": "#F59E0B",
    "high_risk": "#EF4444",
    "neutral": "#64748B",
}

SHIELD_LOGO_SVG = '<svg width="38" height="38" viewBox="0 0 40 40" fill="none" xmlns="http://www.w3.org/2000/svg"><defs><linearGradient id="pgShieldGrad" x1="4" y1="3" x2="36" y2="37" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#06B6D4"/><stop offset="100%" stop-color="#14B8A6"/></linearGradient></defs><path d="M20 3L6 8.5V19.2C6 28.4 11.9 35.9 20 38C28.1 35.9 34 28.4 34 19.2V8.5L20 3Z" fill="rgba(6, 182, 212, 0.14)" stroke="url(#pgShieldGrad)" stroke-width="2.2" stroke-linejoin="round"/><path d="M14.5 20.2L18.2 23.9L26 15.8" stroke="#22D3EE" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/></svg>'


def render_html(markup: str) -> None:
    """Render raw HTML in Streamlit safely without triggering CommonMark 4-space code blocks."""
    cleaned = "\n".join(line.strip() for line in markup.splitlines() if line.strip())
    st.markdown(cleaned, unsafe_allow_html=True)


def inject_custom_css() -> None:
    st.markdown(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap');

        html, body, [class*="css"] {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
        }

        .stApp {
            background: radial-gradient(circle at 12% 10%, rgba(6, 182, 212, 0.08), transparent 36%),
                        radial-gradient(circle at 88% 8%, rgba(20, 184, 166, 0.06), transparent 34%),
                        #0A0F1E;
            color: #F1F5F9;
        }

        #MainMenu {visibility: hidden;}
        footer {visibility: hidden;}
        header[data-testid="stHeader"] {
            background: rgba(10, 15, 30, 0.72);
            backdrop-filter: blur(8px);
        }

        section[data-testid="stSidebar"] {
            background: linear-gradient(180deg, #0D1527 0%, #090F1D 100%);
            border-right: 1px solid #1E2D4A;
        }
        section[data-testid="stSidebar"] .stButton > button {
            width: 100%;
            text-align: left;
            justify-content: flex-start;
            background: transparent;
            color: #CBD5E1;
            border: 1px solid transparent;
            border-radius: 10px;
            padding: 0.58rem 0.85rem;
            font-weight: 500;
            transition: all 0.18s ease;
        }
        section[data-testid="stSidebar"] .stButton > button:hover {
            background: rgba(6, 182, 212, 0.12);
            border-color: rgba(6, 182, 212, 0.35);
            color: #F8FAFC;
        }
        section[data-testid="stSidebar"] .stButton > button[kind="primary"] {
            background: linear-gradient(90deg, rgba(6, 182, 212, 0.22), rgba(20, 184, 166, 0.16));
            border: 1px solid rgba(6, 182, 212, 0.55);
            color: #ECFEFF;
            font-weight: 600;
            box-shadow: 0 0 14px rgba(6, 182, 212, 0.14);
        }

        .pg-brand {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 6px 4px 14px 4px;
            border-bottom: 1px solid #1E2D4A;
            margin-bottom: 14px;
        }
        .pg-brand-title {
            font-size: 1.32rem;
            font-weight: 800;
            letter-spacing: -0.02em;
            color: #F8FAFC;
            line-height: 1.1;
        }
        .pg-brand-sub {
            font-size: 0.72rem;
            color: #22D3EE;
            letter-spacing: 0.04em;
            text-transform: uppercase;
            font-weight: 600;
            margin-top: 2px;
        }

        .pg-page-header {
            background: linear-gradient(135deg, rgba(17, 26, 46, 0.96) 0%, rgba(15, 23, 42, 0.88) 100%);
            border: 1px solid #1E2D4A;
            border-left: 4px solid #06B6D4;
            border-radius: 14px;
            padding: 18px 22px;
            margin-bottom: 20px;
        }
        .pg-page-title {
            font-size: 1.55rem;
            font-weight: 800;
            color: #F8FAFC;
            margin: 0;
            letter-spacing: -0.02em;
        }
        .pg-page-desc {
            font-size: 0.92rem;
            color: #94A3B8;
            margin-top: 4px;
            margin-bottom: 0;
        }

        .pg-kpi-card {
            background: linear-gradient(180deg, #111A2E 0%, #0F172A 100%);
            border: 1px solid #1E2D4A;
            border-radius: 14px;
            padding: 16px 18px;
            transition: transform 0.16s ease, border-color 0.16s ease;
            height: 100%;
        }
        .pg-kpi-card:hover {
            border-color: rgba(6, 182, 212, 0.45);
            transform: translateY(-2px);
        }
        .pg-kpi-label {
            font-size: 0.78rem;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: #94A3B8;
            font-weight: 600;
            margin-bottom: 8px;
        }
        .pg-kpi-value {
            font-size: 1.75rem;
            font-weight: 800;
            color: #F8FAFC;
            line-height: 1.15;
            overflow-wrap: anywhere;
            word-break: break-word;
        }
        .pg-kpi-sub {
            font-size: 0.8rem;
            color: #64748B;
            margin-top: 6px;
        }

        .pg-card {
            background: #111A2E;
            border: 1px solid #1E2D4A;
            border-radius: 14px;
            padding: 18px 20px;
            margin-bottom: 14px;
        }
        .pg-card-title {
            font-size: 1.02rem;
            font-weight: 700;
            color: #F1F5F9;
            margin-bottom: 10px;
        }

        .pg-verdict {
            border-radius: 14px;
            padding: 18px 22px;
            margin-bottom: 16px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            flex-wrap: wrap;
            gap: 12px;
        }
        .pg-verdict-high {
            background: linear-gradient(135deg, rgba(239, 68, 68, 0.18), rgba(127, 29, 29, 0.18));
            border: 1px solid rgba(239, 68, 68, 0.5);
        }
        .pg-verdict-suspicious {
            background: linear-gradient(135deg, rgba(245, 158, 11, 0.18), rgba(120, 53, 15, 0.18));
            border: 1px solid rgba(245, 158, 11, 0.5);
        }
        .pg-verdict-low {
            background: linear-gradient(135deg, rgba(16, 185, 129, 0.18), rgba(6, 78, 59, 0.18));
            border: 1px solid rgba(16, 185, 129, 0.5);
        }

        .pg-badge {
            display: inline-block;
            padding: 4px 12px;
            border-radius: 999px;
            font-size: 0.78rem;
            font-weight: 700;
            letter-spacing: 0.03em;
            white-space: nowrap;
            flex-shrink: 0;
        }
        .pg-badge-high { background: rgba(239, 68, 68, 0.2); color: #FCA5A5; border: 1px solid rgba(239, 68, 68, 0.5); }
        .pg-badge-suspicious { background: rgba(245, 158, 11, 0.2); color: #FCD34D; border: 1px solid rgba(245, 158, 11, 0.5); }
        .pg-badge-low { background: rgba(16, 185, 129, 0.2); color: #6EE7B7; border: 1px solid rgba(16, 185, 129, 0.5); }
        .pg-badge-neutral { background: rgba(100, 116, 139, 0.22); color: #CBD5E1; border: 1px solid rgba(148, 163, 184, 0.35); }
        .pg-badge-cyan { background: rgba(6, 182, 212, 0.18); color: #67E8F9; border: 1px solid rgba(6, 182, 212, 0.45); }

        .pg-defanged-url {
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.84rem;
            background: #090E1C;
            border: 1px solid #233554;
            border-radius: 8px;
            padding: 8px 12px;
            color: #67E8F9;
            word-break: break-all;
            user-select: all;
        }

        .pg-indicator-item {
            background: rgba(15, 23, 42, 0.85);
            border: 1px solid #1E2D4A;
            border-left: 3px solid #06B6D4;
            border-radius: 10px;
            padding: 12px 14px;
            margin-bottom: 10px;
        }
        .pg-indicator-item.high { border-left-color: #EF4444; }
        .pg-indicator-item.medium { border-left-color: #F59E0B; }

        .stMainBlockContainer .stButton > button[kind="primary"] {
            background: linear-gradient(90deg, #0891B2, #0D9488);
            border: none;
            color: #FFFFFF;
            font-weight: 600;
            border-radius: 10px;
            padding: 0.55rem 1.2rem;
            transition: opacity 0.16s ease;
        }
        .stMainBlockContainer .stButton > button[kind="primary"]:hover {
            opacity: 0.92;
        }
        .stMainBlockContainer .stButton > button[kind="secondary"] {
            background: #162238;
            border: 1px solid #263A5E;
            color: #E2E8F0;
            border-radius: 10px;
        }

        .stTextInput input, .stTextArea textarea, .stSelectbox > div > div {
            background-color: #0D1527 !important;
            border-color: #223252 !important;
            color: #F1F5F9 !important;
            border-radius: 10px !important;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_page_header(title: str, subtitle: str) -> None:
    render_html(
        f"""
        <div class="pg-page-header">
            <h1 class="pg-page-title">{html.escape(title)}</h1>
            <p class="pg-page-desc">{html.escape(subtitle)}</p>
        </div>
        """
    )


def render_kpi_card(
    label: str,
    value: str,
    subtext: str = "",
    accent_color: str = COLORS["accent_cyan"],
    compact_value: bool = False,
) -> None:
    val_size = "1.02rem" if compact_value else "1.75rem"
    render_html(
        f"""
        <div class="pg-kpi-card" style="border-top: 3px solid {accent_color};">
            <div class="pg-kpi-label">{html.escape(label)}</div>
            <div class="pg-kpi-value" style="color: {accent_color}; font-size: {val_size};">{html.escape(value)}</div>
            <div class="pg-kpi-sub">{html.escape(subtext)}</div>
        </div>
        """
    )


def risk_color(level: str) -> str:
    if level == "High Risk":
        return COLORS["high_risk"]
    if level == "Suspicious":
        return COLORS["suspicious"]
    if level == "Low Risk":
        return COLORS["low_risk"]
    return COLORS["neutral"]


def risk_badge_html(level: str) -> str:
    cls = "pg-badge-neutral"
    lowered = level.lower()
    if level == "High Risk" or lowered in {"fail", "phishing"}:
        cls = "pg-badge-high"
    elif level == "Suspicious" or lowered in {"softfail", "neutral", "none"}:
        cls = "pg-badge-suspicious"
    elif level == "Low Risk" or lowered in {"pass", "legitimate"}:
        cls = "pg-badge-low"
    return f'<span class="pg-badge {cls}">{html.escape(level)}</span>'


def build_risk_gauge(score: int, title: str, risk_level: str) -> go.Figure:
    color = risk_color(risk_level)
    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=score,
            number={"suffix": "/100", "font": {"size": 28, "color": "#F8FAFC"}},
            title={"text": title, "font": {"size": 14, "color": "#94A3B8"}},
            gauge={
                "axis": {"range": [0, 100], "dtick": 20, "tickwidth": 1, "tickcolor": "#475569", "tickfont": {"color": "#94A3B8", "size": 11}},
                "bar": {"color": color, "thickness": 0.34},
                "bgcolor": "#0D1527",
                "borderwidth": 1,
                "bordercolor": "#1E2D4A",
                "steps": [
                    {"range": [0, 29.5], "color": "rgba(16, 185, 129, 0.16)"},
                    {"range": [29.5, 59.5], "color": "rgba(245, 158, 11, 0.16)"},
                    {"range": [59.5, 100], "color": "rgba(239, 68, 68, 0.16)"},
                ],
                "threshold": {
                    "line": {"color": color, "width": 3},
                    "thickness": 0.8,
                    "value": score,
                },
            },
        )
    )
    fig.update_layout(
        height=238,
        margin=dict(l=42, r=46, t=46, b=14),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"family": "Inter, sans-serif", "color": "#E2E8F0"},
    )
    return fig


def apply_dark_plotly_layout(fig: go.Figure, height: int = 340, **kwargs: Any) -> go.Figure:
    fig.update_layout(
        height=height,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(13, 21, 39, 0.65)",
        font={"family": "Inter, sans-serif", "color": "#E2E8F0", "size": 12},
        margin=dict(l=20, r=20, t=40, b=24),
        legend=dict(
            bgcolor="rgba(17, 26, 46, 0.8)",
            bordercolor="#1E2D4A",
            borderwidth=1,
        ),
        **kwargs,
    )
    fig.update_xaxes(gridcolor="#1E2D4A", zerolinecolor="#1E2D4A")
    fig.update_yaxes(gridcolor="#1E2D4A", zerolinecolor="#1E2D4A")
    return fig

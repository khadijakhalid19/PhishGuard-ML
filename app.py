"""PhishGuard – Intelligent Phishing Email Detection System.

Main Streamlit application entrypoint providing custom cybersecurity dashboard
navigation, verified ML model loading, local SQLite scan history management,
and routing across all 7 application pages.
"""

from __future__ import annotations

import html

import streamlit as st

from pages.about import render_about_page
from pages.email_scanner import render_email_scanner_page
from pages.model_performance import render_model_performance_page
from pages.overview import render_overview_page
from pages.scan_history import render_scan_history_page
from pages.security_awareness import render_security_awareness_page
from pages.url_analyzer import render_url_analyzer_page
from src.database import ScanHistoryDB
from src.predictor import ModelIntegrityError, PhishingPredictor, load_model_metrics
from src.ui_theme import SHIELD_LOGO_SVG, inject_custom_css, render_html

st.set_page_config(
    page_title="PhishGuard — Intelligent Email Threat Detection",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

NAV_ITEMS: list[tuple[str, str]] = [
    ("Overview Dashboard", "📊"),
    ("Email Scanner", "📧"),
    ("URL Analyzer", "🔗"),
    ("Scan History", "🗂️"),
    ("Model Performance", "🤖"),
    ("Security Awareness", "🎓"),
    ("About PhishGuard", "ℹ️"),
]


@st.cache_resource(show_spinner=False)
def _load_predictor_cached() -> tuple[PhishingPredictor | None, str]:
    try:
        predictor = PhishingPredictor()
        return predictor, ""
    except ModelIntegrityError as exc:
        return None, str(exc)
    except Exception as exc:
        return None, f"Unexpected error loading ML model: {exc}"


@st.cache_resource(show_spinner=False)
def _get_database() -> ScanHistoryDB:
    return ScanHistoryDB()


def _navigate_to(page_name: str) -> None:
    st.session_state["active_page"] = page_name


def main() -> None:
    inject_custom_css()

    if "active_page" not in st.session_state:
        st.session_state["active_page"] = "Overview Dashboard"
    if "history_enabled" not in st.session_state:
        st.session_state["history_enabled"] = True

    predictor, model_error = _load_predictor_cached()
    metrics = load_model_metrics()
    db = _get_database()

    with st.sidebar:
        render_html(
            f"""
            <div class="pg-brand">
                {SHIELD_LOGO_SVG}
                <div>
                    <div class="pg-brand-title">PhishGuard</div>
                    <div class="pg-brand-sub">Intelligent Email Threat Detection</div>
                </div>
            </div>
            """
        )

        active = st.session_state["active_page"]
        for page_name, icon in NAV_ITEMS:
            is_active = active == page_name
            if st.button(
                f"{icon}  {page_name}",
                key=f"nav_{page_name}",
                type="primary" if is_active else "secondary",
                use_container_width=True,
            ):
                _navigate_to(page_name)
                st.rerun()

        st.markdown("<hr style='border-color:#1E2D4A; margin:16px 0 12px 0;'/>", unsafe_allow_html=True)

        if predictor is not None:
            render_html(
                f"""
                <div style="background:#0F172A; border:1px solid #1E2D4A; border-radius:10px; padding:10px 12px; font-size:0.78rem;">
                    <div style="color:#10B981; font-weight:700;">● ML Engine Verified</div>
                    <div style="color:#94A3B8; margin-top:3px;">Model: {html.escape(predictor.model_name)}</div>
                    <div style="color:#64748B; margin-top:2px;">SHA-256 Integrity Checked</div>
                </div>
                """
            )
        else:
            st.warning(f"ML model offline: {model_error}")

        st.markdown("<div style='height:10px'></div>", unsafe_allow_html=True)
        history_enabled = st.toggle(
            "Local Scan History",
            value=st.session_state["history_enabled"],
            help="When enabled, stores non-sensitive scan summaries locally in SQLite (never email bodies).",
        )
        st.session_state["history_enabled"] = history_enabled

        render_html(
            """
            <div style="color:#64748B; font-size:0.72rem; margin-top:14px; line-height:1.45;">
                100% Offline & Privacy-Safe<br/>
                Defensive Educational Security Tool
            </div>
            """
        )

    current_page = st.session_state["active_page"]
    if current_page == "Overview Dashboard":
        render_overview_page(db=db, navigate_to=_navigate_to, history_enabled=history_enabled)
    elif current_page == "Email Scanner":
        render_email_scanner_page(predictor=predictor, db=db, history_enabled=history_enabled)
    elif current_page == "URL Analyzer":
        render_url_analyzer_page(db=db, history_enabled=history_enabled)
    elif current_page == "Scan History":
        render_scan_history_page(db=db)
    elif current_page == "Model Performance":
        render_model_performance_page(metrics=metrics)
    elif current_page == "Security Awareness":
        render_security_awareness_page()
    elif current_page == "About PhishGuard":
        render_about_page()


if __name__ == "__main__":
    main()

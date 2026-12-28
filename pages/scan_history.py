"""Optional local SQLite Scan History page for PhishGuard."""

from __future__ import annotations

import html

import streamlit as st

from src.database import ScanHistoryDB, export_scans_to_csv
from src.ui_theme import render_html, render_page_header, risk_badge_html


def render_scan_history_page(db: ScanHistoryDB) -> None:
    render_page_header(
        "Local Scan History",
        "Search, filter, export, or delete non-sensitive local scan summaries stored in SQLite.",
    )

    render_html(
        """
        <div class="pg-card" style="border-left: 4px solid #14B8A6;">
            <div class="pg-card-title">🔐 Privacy Notice</div>
            <div style="color:#CBD5E1; font-size:0.88rem; line-height:1.55;">
                PhishGuard stores scan history <strong>locally only</strong> in SQLite and saves only
                non-sensitive metadata (Scan ID, timestamp, scan type, scores, classification, and rule names).
                <strong>Full email bodies, passwords, raw headers, and personal information are never stored by default.</strong>
                You can disable local history at any time below or from the sidebar.
            </div>
        </div>
        """
    )

    toggle_col, status_col = st.columns([1.2, 2.5])
    with toggle_col:
        prev_enabled = st.session_state.get("history_enabled", True)
        enabled = st.toggle(
            "Save future scans to local SQLite history",
            value=prev_enabled,
            key="history_page_toggle",
        )
        if enabled != prev_enabled:
            st.session_state["history_enabled"] = enabled
            st.rerun()
    with status_col:
        if enabled:
            st.caption("✅ Local metadata logging is enabled.")
        else:
            st.caption("⏸️ Local history is disabled. New scans will run strictly in memory.")

    st.markdown("<div style='height:6px'></div>", unsafe_allow_html=True)

    f1, f2, f3 = st.columns([2, 1, 1])
    with f1:
        search_query = st.text_input(
            "Search scans",
            placeholder="Search by Scan ID, domain summary, or detected indicator...",
        )
    with f2:
        risk_filter = st.selectbox(
            "Filter by Risk Level",
            options=["All", "High Risk", "Suspicious", "Low Risk"],
        )
    with f3:
        scan_type_filter = st.selectbox(
            "Filter by Scan Type",
            options=["All", "Email Scan", "File Upload (.eml/.txt)", "URL Scan"],
        )

    scans = db.get_scans(
        search_query=search_query,
        risk_filter=risk_filter,
        scan_type_filter=scan_type_filter,
    )

    act1, act2, act3 = st.columns([1.5, 1.2, 1.2])
    with act1:
        st.markdown(f"**Showing {len(scans)} scan record(s)**")
    with act2:
        csv_data = export_scans_to_csv(scans)
        st.download_button(
            label="📥 Export Non-Sensitive CSV",
            data=csv_data.encode("utf-8"),
            file_name="phishguard_scan_history.csv",
            mime="text/csv",
            disabled=len(scans) == 0,
            use_container_width=True,
        )
    with act3:
        if st.button(
            "🗑️ Clear All History",
            type="secondary",
            disabled=len(scans) == 0 and db.get_dashboard_stats()["total_scans"] == 0,
            use_container_width=True,
        ):
            st.session_state["confirm_clear_history"] = True

    if st.session_state.get("confirm_clear_history"):
        st.warning("Are you sure you want to permanently delete ALL local scan history records?")
        c_yes, c_no, _ = st.columns([1, 1, 2.5])
        with c_yes:
            if st.button("Yes, Delete All", type="primary", use_container_width=True):
                removed = db.clear_all_scans()
                st.session_state["confirm_clear_history"] = False
                st.success(f"Cleared {removed} scan record(s) from local history.")
                st.rerun()
        with c_no:
            if st.button("Cancel", type="secondary", use_container_width=True):
                st.session_state["confirm_clear_history"] = False
                st.rerun()

    st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)

    if not scans:
        st.info("No scan history records match your current filter.")
        return

    for scan in scans:
        if scan.get("ml_probability") is not None:
            ml_str = f"{scan['ml_probability'] * 100:.1f}%"
        elif scan.get("scan_type") == "URL Scan":
            ml_str = "N/A (URL only)"
        else:
            ml_str = "N/A"

        indicators = scan.get("indicators", [])
        ind_display = ", ".join(indicators) if indicators else "No warning signs triggered"

        card_col, del_col = st.columns([5.2, 0.8])
        with card_col:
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
                    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">
                        <div>
                            <strong style="color:#F8FAFC;">{html.escape(scan['scan_id'])}</strong>
                            <span class="pg-badge pg-badge-cyan" style="margin-left:8px;">{html.escape(scan['scan_type'])}</span>
                        </div>
                        <div>
                            {risk_badge_html(scan['classification'])}
                            <span style="color:#CBD5E1; font-size:0.84rem; margin-left:8px;">
                                Risk: <strong>{scan['risk_score']}/100</strong> &nbsp;|&nbsp;
                                Heuristic: {scan['heuristic_score']}/100 &nbsp;|&nbsp;
                                ML Prob: {html.escape(ml_str)}
                            </span>
                        </div>
                    </div>
                    <div style="color:#94A3B8; font-size:0.82rem; margin-top:6px;">
                        <strong>Indicators ({scan['indicator_count']}):</strong> {html.escape(ind_display)}
                    </div>
                    <div style="color:#64748B; font-size:0.76rem; margin-top:4px;">
                        UTC: {html.escape(scan['scanned_at_utc'])} &nbsp;|&nbsp; Summary: {html.escape(scan['target_summary'])}
                    </div>
                </div>
                """
            )
        with del_col:
            st.markdown("<div style='height:18px'></div>", unsafe_allow_html=True)
            if st.button("Delete", key=f"del_{scan['scan_id']}", type="secondary", use_container_width=True):
                db.delete_scan(scan["scan_id"])
                st.rerun()

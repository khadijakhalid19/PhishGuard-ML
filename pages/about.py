"""About PhishGuard page: architecture, scoring methodology, privacy, and author."""

from __future__ import annotations

import streamlit as st

from src.email_analyzer import DEFAULT_RULE_WEIGHTS
from src.ui_theme import SHIELD_LOGO_SVG, render_html, render_page_header


def render_about_page() -> None:
    render_page_header(
        "About PhishGuard",
        "Architecture, transparent risk scoring methodology, security principles, and project authorship.",
    )

    c1, c2 = st.columns([1.6, 1])

    with c1:
        render_html(
            f"""
            <div class="pg-card">
                <div style="display:flex; align-items:center; gap:12px; margin-bottom:10px;">
                    {SHIELD_LOGO_SVG}
                    <div>
                        <div style="font-size:1.25rem; font-weight:800; color:#F8FAFC;">PhishGuard</div>
                        <div style="font-size:0.82rem; color:#22D3EE; font-weight:600;">Intelligent Phishing Email Detection System</div>
                    </div>
                </div>
                <p style="color:#CBD5E1; font-size:0.9rem; line-height:1.65;">
                    PhishGuard is an open-source, defensive cybersecurity analytics application that combines
                    <strong>supervised machine learning (TF-IDF + Logistic Regression / Multinomial Naive Bayes)</strong>
                    with an <strong>explainable rule-based cybersecurity engine</strong>, <strong>offline structural URL analysis</strong>,
                    and <strong>RFC 5322 email header authentication inspection (SPF, DKIM, DMARC)</strong>.
                </p>
                <p style="color:#94A3B8; font-size:0.88rem; line-height:1.6; margin-bottom:0;">
                    Rather than acting as a black box, PhishGuard explains <em>why</em> an email or URL appears suspicious,
                    keeps ML probabilities clearly separate from heuristic scores, and prioritizes privacy and safety by design.
                </p>
            </div>
            """
        )

    with c2:
        render_html(
            """
            <div class="pg-card" style="border-top: 3px solid #06B6D4;">
                <div class="pg-card-title">👩‍💻 Author</div>
                <div style="font-size:1.1rem; font-weight:800; color:#F8FAFC; margin-bottom:4px;">
                    Khadija Khalid Lakdawala
                </div>
                <div style="color:#22D3EE; font-size:0.88rem; font-weight:600;">
                    BSc Cyber Security Student
                </div>
                <div style="color:#94A3B8; font-size:0.86rem; margin-top:4px; line-height:1.5;">
                    University of Doha for Science and Technology, Qatar
                </div>
                <hr style="border-color:#1E2D4A; margin:12px 0;" />
                <div style="color:#94A3B8; font-size:0.82rem;">
                    Built as a defensive cybersecurity, machine learning, and full-stack software engineering portfolio project.
                    Licensed under the MIT License.
                </div>
            </div>
            """
        )

    st.markdown('<div class="pg-card-title">📐 Transparent Risk Scoring Methodology</div>', unsafe_allow_html=True)
    m_col1, m_col2 = st.columns([1.15, 1])

    with m_col1:
        render_html(
            """
            <div class="pg-card">
                <div style="font-weight:700; color:#F1F5F9; margin-bottom:8px;">Risk Classification Bands</div>
                <ul style="color:#CBD5E1; font-size:0.88rem; line-height:1.75; padding-left:20px;">
                    <li><span class="pg-badge pg-badge-low">0 – 29: Low Risk</span> — Few or no structural/linguistic phishing indicators detected.</li>
                    <li><span class="pg-badge pg-badge-suspicious">30 – 59: Suspicious</span> — Notable anomalies detected; verify out-of-band before interacting.</li>
                    <li><span class="pg-badge pg-badge-high">60 – 100: High Risk</span> — Multiple high-severity phishing indicators or strong ML + heuristic signals detected.</li>
                </ul>
                <div style="font-weight:700; color:#F1F5F9; margin-top:12px; margin-bottom:6px;">Dual-Engine Transparency</div>
                <p style="color:#94A3B8; font-size:0.85rem; line-height:1.6; margin-bottom:0;">
                    The <strong>ML Phishing Probability (%)</strong> measures statistical text similarity to historical phishing vs. legitimate emails.
                    The <strong>Heuristic Risk Score (0–100)</strong> sums configurable rule weights across social engineering cues, sender/header anomalies,
                    risky attachments, and offline URL features (capped at 100). Both are always displayed independently alongside the unified triage assessment.
                </p>
            </div>
            """
        )

    with m_col2:
        weights_table = [
            {"Rule Category / Signal": k.replace("_", " ").title(), "Default Weight": f"+{v} pts"}
            for k, v in DEFAULT_RULE_WEIGHTS.items()
        ]
        weights_table.extend(
            [
                {"Rule Category / Signal": "Reply-To Domain Mismatch", "Default Weight": "+20 pts"},
                {"Rule Category / Signal": "SPF / DKIM Failure", "Default Weight": "+20 pts"},
                {"Rule Category / Signal": "DMARC Failure", "Default Weight": "+25 pts"},
            ]
        )
        st.caption("Configurable Heuristic Rule Weights (capped at 100):")
        st.dataframe(weights_table, use_container_width=True, hide_index=True, height=290)

    s1, s2 = st.columns(2)
    with s1:
        render_html(
            """
            <div class="pg-card" style="border-left: 4px solid #10B981;">
                <div class="pg-card-title">🔒 Security & Privacy Controls</div>
                <ul style="color:#CBD5E1; font-size:0.86rem; line-height:1.65; padding-left:20px; margin-bottom:0;">
                    <li>100% local offline execution — private emails are never sent to external APIs.</li>
                    <li>Suspicious URLs are analyzed statically and displayed as non-clickable defanged text.</li>
                    <li>Uploaded <code>.eml</code> / <code>.txt</code> files are size/type validated and parsed without executing attachments or loading remote content.</li>
                    <li>Serialized ML models are verified via SHA-256 checksum prior to loading.</li>
                    <li>SQLite history uses parameterized queries and omits email bodies and credentials by default.</li>
                </ul>
            </div>
            """
        )

    with s2:
        render_html(
            """
            <div class="pg-card" style="border-left: 4px solid #F59E0B;">
                <div class="pg-card-title">⚠️ Educational Disclaimer & Limitations</div>
                <ul style="color:#CBD5E1; font-size:0.86rem; line-height:1.65; padding-left:20px; margin-bottom:0;">
                    <li>PhishGuard is an <strong>educational defensive detection and analysis tool</strong>, not a replacement for enterprise Secure Email Gateways (SEGs) or SOC threat hunting.</li>
                    <li>No score—whether low or high—is a guarantee that an email is safe or malicious.</li>
                    <li>Dataset attribution: trained on <code>zefang-liu/phishing-email-dataset</code> (Hugging Face, LGPL-3.0).</li>
                    <li>Never use this tool to craft, test, or distribute offensive phishing campaigns.</li>
                </ul>
            </div>
            """
        )

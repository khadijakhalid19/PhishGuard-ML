"""Security Awareness & Phishing Defense Education page for PhishGuard."""

from __future__ import annotations

import streamlit as st

from src.ui_theme import render_html, render_page_header


def render_security_awareness_page() -> None:
    render_page_header(
        "Cybersecurity Awareness & Phishing Defense",
        "Learn how phishing attacks work, recognize common red flags, and practice spotting suspicious vs. legitimate emails safely.",
    )

    render_html(
        """
        <div class="pg-card" style="border-left: 4px solid #06B6D4;">
            <div class="pg-card-title">🎣 What Is Phishing?</div>
            <p style="color:#CBD5E1; font-size:0.93rem; line-height:1.65; margin-bottom:0;">
                <strong>Phishing</strong> is a social engineering attack in which threat actors impersonate trusted
                organizations, colleagues, or services to deceive recipients into revealing passwords, one-time
                passcodes (OTPs), financial details, or opening malicious attachments and links. Instead of
                breaking cryptography directly, phishing targets human trust, urgency, and routine habits.
            </p>
        </div>
        """
    )

    st.markdown('<div class="pg-card-title">🧭 Common Phishing Techniques & Attack Types</div>', unsafe_allow_html=True)
    col1, col2, col3 = st.columns(3)

    with col1:
        render_html(
            """
            <div class="pg-card" style="min-height:185px;">
                <div style="color:#22D3EE; font-weight:700; margin-bottom:6px;">🎯 Spear Phishing</div>
                <p style="color:#CBD5E1; font-size:0.86rem; line-height:1.55;">
                    Highly targeted phishing tailored to a specific individual, university, or department using
                    publicly gathered details (role, projects, recent events) to appear authentic.
                </p>
            </div>
            """
        )
        render_html(
            """
            <div class="pg-card" style="min-height:185px;">
                <div style="color:#22D3EE; font-weight:700; margin-bottom:6px;">📱 Smishing (SMS Phishing)</div>
                <p style="color:#CBD5E1; font-size:0.86rem; line-height:1.55;">
                    Phishing delivered over SMS or messaging apps—commonly fake parcel delivery alerts,
                    bank card blocks, or shortened links designed for small mobile screens.
                </p>
            </div>
            """
        )

    with col2:
        render_html(
            """
            <div class="pg-card" style="min-height:185px;">
                <div style="color:#22D3EE; font-weight:700; margin-bottom:6px;">🐋 Whaling</div>
                <p style="color:#CBD5E1; font-size:0.86rem; line-height:1.55;">
                    Spear phishing aimed specifically at high-profile executives (CEOs, CFOs, deans, or board
                    members) who hold broad financial approval authority or privileged system access.
                </p>
            </div>
            """
        )
        render_html(
            """
            <div class="pg-card" style="min-height:185px;">
                <div style="color:#22D3EE; font-weight:700; margin-bottom:6px;">📞 Vishing (Voice Phishing)</div>
                <p style="color:#CBD5E1; font-size:0.86rem; line-height:1.55;">
                    Phone-based social engineering where callers pose as IT helpdesk, bank fraud teams, or
                    government officials to extract OTP codes or remote desktop access.
                </p>
            </div>
            """
        )

    with col3:
        render_html(
            """
            <div class="pg-card" style="min-height:185px;">
                <div style="color:#22D3EE; font-weight:700; margin-bottom:6px;">💼 Business Email Compromise (BEC)</div>
                <p style="color:#CBD5E1; font-size:0.86rem; line-height:1.55;">
                    Attackers spoof or hijack corporate email accounts to request urgent wire transfers,
                    altered vendor bank accounts, payroll redirects, or confidential gift card purchases—often
                    with no malware or links at all.
                </p>
            </div>
            """
        )
        render_html(
            """
            <div class="pg-card" style="min-height:185px;">
                <div style="color:#22D3EE; font-weight:700; margin-bottom:6px;">🔗 Clone & Credential Phishing</div>
                <p style="color:#CBD5E1; font-size:0.86rem; line-height:1.55;">
                    Near-identical replicas of legitimate login portals (Microsoft 365, Google, banking sites)
                    hosted on lookalike domains to capture usernames, passwords, and session tokens.
                </p>
            </div>
            """
        )

    st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)

    w_col, r_col = st.columns(2)

    with w_col:
        render_html(
            """
            <div class="pg-card">
                <div class="pg-card-title">🚩 Common Phishing Warning Signs</div>
                <ul style="color:#CBD5E1; font-size:0.88rem; line-height:1.7; padding-left:20px;">
                    <li><strong>Manufactured Urgency:</strong> Threats like "Account suspended in 24 hours" or "Final warning".</li>
                    <li><strong>Sender & Reply-To Mismatches:</strong> Display name says a known brand, while the actual domain is unrelated or a free webmail address.</li>
                    <li><strong>Suspicious Links:</strong> Misspelled domains (<code>paypa1</code>), raw IP addresses, excessive subdomains, or unexpected URL shorteners.</li>
                    <li><strong>Credential or OTP Requests:</strong> Unsolicited asks to confirm passwords, 6-digit MFA codes, or card CVVs.</li>
                    <li><strong>Risky Attachments:</strong> Unexpected <code>.xlsm</code>, <code>.zip</code>, <code>.iso</code>, <code>.html</code>, or script files claiming to be invoices.</li>
                    <li><strong>Authentication Failures:</strong> Failing SPF, DKIM, or DMARC alignment in email headers.</li>
                </ul>
            </div>
            """
        )

    with r_col:
        render_html(
            """
            <div class="pg-card">
                <div class="pg-card-title">🛡️ How to Respond, Report & Stay Safe</div>
                <ul style="color:#CBD5E1; font-size:0.88rem; line-height:1.7; padding-left:20px;">
                    <li><strong>Pause Before Acting:</strong> Never click links, download attachments, or reply to suspicious emails.</li>
                    <li><strong>Verify Out-of-Band:</strong> Contact the sender or organization using an independently verified phone number or official website typed manually.</li>
                    <li><strong>Report Promptly:</strong> Forward or report the message using your organization's <em>Report Phishing</em> button or IT Security Helpdesk (include full headers if requested).</li>
                    <li><strong>If You Clicked or Entered Data:</strong> Disconnect/change your password immediately from a clean device, revoke active sessions, alert IT security, and monitor bank/account statements.</li>
                    <li><strong>Safe Email Habits:</strong> Enable phishing-resistant MFA (passkeys/authenticator apps), use a password manager (which refuses to autofill on lookalike domains), and keep browsers/OS patched.</li>
                </ul>
            </div>
            """
        )

    st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)

    st.markdown('<div class="pg-card-title">🧪 Fictional Examples: Spot the Difference</div>', unsafe_allow_html=True)
    st.caption("All addresses, domains (.example / .invalid), and scenarios below are strictly fictional and non-functional.")

    ex_phish, ex_legit = st.tabs(["🚨 Fictional Suspicious Email (Annotated)", "✅ Fictional Legitimate Email (Annotated)"])

    with ex_phish:
        render_html(
            """
            <div class="pg-card" style="border: 1px solid rgba(239, 68, 68, 0.45);">
                <div style="font-family: 'JetBrains Mono', monospace; font-size:0.83rem; color:#CBD5E1; background:#090E1C; padding:14px; border-radius:8px; line-height:1.65;">
                    <strong>From:</strong> IT Helpdesk Security &lt;alerts@university-portal-reset.invalid&gt;<br/>
                    <strong>Reply-To:</strong> helpdesk.recovery99@external-mail.invalid<br/>
                    <strong>Subject:</strong> FINAL WARNING: Mailbox Deactivation in 2 Hours<br/><br/>
                    Dear User,<br/><br/>
                    Your student mailbox has exceeded security validation. Confirm your password and 6-digit OTP code immediately at:<br/>
                    <code>hxxp://portal[.]university[.]verify-login[.]invalid/auth/reset</code><br/><br/>
                    Failure to verify will permanently delete your emails today.
                </div>
                <div style="margin-top:12px; font-size:0.86rem; color:#FCA5A5;">
                    <strong>Key Red Flags to Spot:</strong>
                    <ol style="margin-top:6px; padding-left:20px; color:#E2E8F0;">
                        <li><strong>Artificial deadline ("2 Hours")</strong> designed to trigger panic.</li>
                        <li><strong>Sender & Reply-To mismatch</strong> pointing to an unrelated external domain.</li>
                        <li><strong>Direct request for password and OTP code</strong> — legitimate IT teams never ask for these.</li>
                        <li><strong>Unencrypted HTTP + deceptive subdomain</strong> mimicking the institution's name on an unrelated domain.</li>
                    </ol>
                </div>
            </div>
            """
        )

    with ex_legit:
        render_html(
            """
            <div class="pg-card" style="border: 1px solid rgba(16, 185, 129, 0.45);">
                <div style="font-family: 'JetBrains Mono', monospace; font-size:0.83rem; color:#CBD5E1; background:#090E1C; padding:14px; border-radius:8px; line-height:1.65;">
                    <strong>From:</strong> Registrar Office &lt;registrar@university.example.edu&gt;<br/>
                    <strong>Reply-To:</strong> registrar@university.example.edu<br/>
                    <strong>Subject:</strong> Spring Semester Course Registration Window Opens Monday<br/><br/>
                    Hello Students,<br/><br/>
                    Course registration for the upcoming semester opens Monday at 8:00 AM. Please sign in directly through the official student portal from your bookmarks to review your schedule and advisor notes.<br/><br/>
                    If you need assistance, visit Building 4 Student Services during office hours.<br/><br/>
                    Kind regards,<br/>
                    Office of the Registrar
                </div>
                <div style="margin-top:12px; font-size:0.86rem; color:#6EE7B7;">
                    <strong>Positive Legitimacy Signals:</strong>
                    <ol style="margin-top:6px; padding-left:20px; color:#E2E8F0;">
                        <li><strong>Consistent institutional domain</strong> across From and Reply-To.</li>
                        <li><strong>No coercive threats or credential requests</strong> (no passwords, OTPs, or payment links).</li>
                        <li><strong>Encourages direct navigation</strong> via bookmarks instead of pushing an urgent external login link.</li>
                        <li><em>Reminder:</em> Even normal-looking emails should be verified if they unexpectedly request sensitive actions.</li>
                    </ol>
                </div>
            </div>
            """
        )

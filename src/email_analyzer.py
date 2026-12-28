"""Safe email file parser and explainable rule-based cybersecurity engine.

Parses uploaded ``.eml`` and ``.txt`` files defensively (never executing
attachments, never fetching remote content, and enforcing strict file-size and
file-type checks) and evaluates configurable phishing heuristics.
"""

from __future__ import annotations

import html
import re
from dataclasses import asdict, dataclass, field
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import Any

from src.header_analyzer import HeaderAnalysisResult, extract_email_parts
from src.url_analyzer import (
    BRAND_DOMAINS,
    SUSPICIOUS_TLDS,
    URLAnalysisResult,
)

MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB limit
ALLOWED_UPLOAD_EXTENSIONS = {".eml", ".txt"}

FREE_WEBMAIL_DOMAINS = frozenset(
    {
        "gmail.com",
        "yahoo.com",
        "hotmail.com",
        "outlook.com",
        "live.com",
        "aol.com",
        "icloud.com",
        "protonmail.com",
        "proton.me",
        "mail.com",
        "yandex.com",
        "gmx.com",
    }
)

DANGEROUS_ATTACHMENT_EXTENSIONS = frozenset(
    {
        ".exe",
        ".scr",
        ".bat",
        ".cmd",
        ".ps1",
        ".vbs",
        ".vbe",
        ".js",
        ".jse",
        ".hta",
        ".msi",
        ".com",
        ".pif",
        ".jar",
        ".iso",
        ".img",
        ".lnk",
        ".docm",
        ".xlsm",
        ".pptm",
        ".html",
        ".htm",
        ".svg",
        ".zip",
        ".rar",
        ".7z",
    }
)

DEFAULT_RULE_WEIGHTS: dict[str, int] = {
    "urgent_threatening_language": 15,
    "credential_request": 22,
    "otp_mfa_request": 22,
    "banking_payment_request": 20,
    "account_verification_lure": 16,
    "unexpected_financial_request": 18,
    "unusual_sender_domain": 14,
    "sender_brand_impersonation": 22,
    "suspicious_attachment_extension": 20,
    "suspicious_urls_present": 22,
}

_URGENCY_PATTERNS = [
    re.compile(r"\b(urgent|immediately|action required|final notice|final warning|within 24 hours|within 48 hours)\b", re.I),
    re.compile(r"\b(account (?:will be |has been )?(?:suspended|locked|terminated|closed|disabled|restricted))\b", re.I),
    re.compile(r"\b(unauthorized (?:access|login|sign-in|transaction)|security alert|failure to comply)\b", re.I),
]

_CREDENTIAL_PATTERNS = [
    re.compile(r"\b(enter|confirm|verify|update|reset|provide|send)\s+(?:your\s+)?(?:password|passcode|login credentials|account credentials|pin)\b", re.I),
    re.compile(r"\b(password\s+(?:expired|expires|expiring|reset required)|sign in to (?:verify|restore|keep))\b", re.I),
]

_OTP_PATTERNS = [
    re.compile(r"\b(one[- ]time\s+(?:password|passcode|code)|otp|verification code|security code|2fa code|mfa code)\b", re.I),
    re.compile(r"\b(reply with|share|send|enter)\s+(?:the\s+)?(?:6-digit|six-digit|verification|security)\s+code\b", re.I),
]

_BANKING_PATTERNS = [
    re.compile(r"\b(credit card|debit card|card number|cvv|cvc|bank account|routing number|iban|swift code|billing details)\b", re.I),
    re.compile(r"\b(update your (?:billing|payment) (?:information|details|method)|payment declined)\b", re.I),
]

_VERIFICATION_PATTERNS = [
    re.compile(r"\b(verify your (?:account|identity|email|mailbox)|confirm your (?:account|identity|details)|validate your account)\b", re.I),
    re.compile(r"\b(click (?:here|below|the link) to (?:verify|confirm|reactivate|restore|unlock))\b", re.I),
]

_FINANCIAL_BEC_PATTERNS = [
    re.compile(r"\b(wire transfer|urgent payment|overdue invoice|attached invoice|gift card|apple gift cards|steam cards|crypto wallet|bitcoin)\b", re.I),
    re.compile(r"\b(process (?:this|the) (?:payment|transfer)|confidential (?:request|transfer)|are you at your desk)\b", re.I),
]

_HTML_TAG_STRIP_RE = re.compile(r"<[^>]+>")
_SCRIPT_STYLE_STRIP_RE = re.compile(r"<(script|style)[^>]*>.*?</\1>", re.I | re.S)


@dataclass
class RuleFinding:
    rule_id: str
    rule_name: str
    category: str
    description: str
    weight: int
    evidence: str
    why_it_matters: str


@dataclass
class ParsedEmailInput:
    sender: str = ""
    reply_to: str = ""
    subject: str = ""
    body: str = ""
    raw_headers: str = ""
    attachment_names: list[str] = field(default_factory=list)
    source_filename: str = ""
    parse_warnings: list[str] = field(default_factory=list)


@dataclass
class HeuristicAnalysisResult:
    heuristic_risk_score: int
    findings: list[RuleFinding] = field(default_factory=list)
    sender_analysis: dict[str, Any] = field(default_factory=dict)
    attachment_names: list[str] = field(default_factory=list)
    weights_used: dict[str, int] = field(default_factory=dict)
    disclaimer: str = (
        "No single indicator proves an email is phishing or safe. Heuristic scores "
        "reflect cumulative structural and linguistic warning signs."
    )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _strip_html_safely(raw_html: str) -> str:
    no_scripts = _SCRIPT_STYLE_STRIP_RE.sub(" ", raw_html)
    no_tags = _HTML_TAG_STRIP_RE.sub(" ", no_scripts)
    unescaped = html.unescape(no_tags)
    return re.sub(r"\s+", " ", unescaped).strip()


def parse_uploaded_email(filename: str, raw_bytes: bytes) -> ParsedEmailInput:
    if not filename or not isinstance(filename, str):
        raise ValueError("Uploaded file must have a valid filename.")

    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_UPLOAD_EXTENSIONS:
        raise ValueError(
            f"Unsupported file type '{ext or 'none'}'. Only .eml and .txt files are allowed."
        )

    if not raw_bytes:
        raise ValueError("The uploaded file is empty.")

    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise ValueError(
            f"File exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB safety limit."
        )

    warnings: list[str] = []

    if ext == ".txt":
        text = raw_bytes.decode("utf-8", errors="replace")
        if re.match(r"^(From|To|Subject|Date|Received|Return-Path):", text, re.IGNORECASE):
            return _parse_rfc822_bytes(text.encode("utf-8"), filename, warnings)
        return ParsedEmailInput(
            body=text.strip(),
            source_filename=Path(filename).name,
            parse_warnings=warnings,
        )

    return _parse_rfc822_bytes(raw_bytes, filename, warnings)


def _parse_rfc822_bytes(
    raw_bytes: bytes, filename: str, warnings: list[str]
) -> ParsedEmailInput:
    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    except Exception as exc:
        raise ValueError(f"Could not parse email file safely: {exc}") from exc

    header_lines = [f"{key}: {val}" for key, val in msg.items()]
    raw_headers = "\n".join(header_lines)

    sender = str(msg.get("From", "") or "").strip()
    reply_to = str(msg.get("Reply-To", "") or "").strip()
    subject = str(msg.get("Subject", "") or "").strip()

    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            content_disposition = str(part.get_content_disposition() or "").lower()
            part_filename = part.get_filename()
            if part_filename:
                attachments.append(Path(str(part_filename)).name)
                continue
            if content_disposition == "attachment":
                continue

            ctype = part.get_content_type()
            try:
                payload = part.get_content()
            except Exception:
                raw_part = part.get_payload(decode=True)
                payload = (
                    raw_part.decode("utf-8", errors="replace")
                    if isinstance(raw_part, bytes)
                    else str(raw_part or "")
                )

            if not isinstance(payload, str):
                continue
            if ctype == "text/plain":
                plain_parts.append(payload)
            elif ctype == "text/html":
                html_parts.append(payload)
    else:
        ctype = msg.get_content_type()
        try:
            payload = msg.get_content()
        except Exception:
            raw_part = msg.get_payload(decode=True)
            payload = (
                raw_part.decode("utf-8", errors="replace")
                if isinstance(raw_part, bytes)
                else str(raw_part or "")
            )
        if isinstance(payload, str):
            if ctype == "text/html":
                html_parts.append(payload)
            else:
                plain_parts.append(payload)

    if plain_parts:
        body = "\n\n".join(p.strip() for p in plain_parts if p.strip())
    elif html_parts:
        body = "\n\n".join(_strip_html_safely(h) for h in html_parts if h.strip())
        warnings.append(
            "Email contained HTML-only content; HTML tags were safely stripped without rendering or loading remote images."
        )
    else:
        body = ""
        warnings.append("No readable text body was found in the uploaded email.")

    return ParsedEmailInput(
        sender=sender,
        reply_to=reply_to,
        subject=subject,
        body=body,
        raw_headers=raw_headers,
        attachment_names=attachments,
        source_filename=Path(filename).name,
        parse_warnings=warnings,
    )


def _match_patterns(text: str, patterns: list[re.Pattern[str]]) -> list[str]:
    matches: list[str] = []
    for pat in patterns:
        for m in pat.finditer(text):
            snippet = m.group(0).strip()
            if snippet and snippet.lower() not in {x.lower() for x in matches}:
                matches.append(snippet)
    return matches


def _extract_tld(domain: str) -> str:
    parts = [p for p in domain.lower().strip(".").split(".") if p]
    return parts[-1] if len(parts) >= 2 else ""


def _base_domain(domain: str) -> str:
    parts = [p for p in domain.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if ".".join(parts[-2:]) in {"co.uk", "com.au", "com.qa", "edu.qa", "gov.qa"} and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def run_heuristic_analysis(
    sender: str,
    reply_to: str,
    subject: str,
    body: str,
    url_results: list[URLAnalysisResult],
    header_result: HeaderAnalysisResult,
    attachment_names: list[str] | None = None,
    weights: dict[str, int] | None = None,
) -> HeuristicAnalysisResult:
    w = {**DEFAULT_RULE_WEIGHTS, **(weights or {})}
    attachments = list(attachment_names or [])
    findings: list[RuleFinding] = []
    combined_text = f"{subject or ''}\n{body or ''}".strip()

    urgency_hits = _match_patterns(combined_text, _URGENCY_PATTERNS)
    if urgency_hits:
        findings.append(
            RuleFinding(
                rule_id="urgent_threatening_language",
                rule_name="Urgent or Threatening Language",
                category="Social Engineering",
                description="Email uses high-pressure deadlines or account-suspension threats.",
                weight=w["urgent_threatening_language"],
                evidence=", ".join(f"'{h}'" for h in urgency_hits[:4]),
                why_it_matters=(
                    "Attackers manufacture panic and tight deadlines so recipients act "
                    "impulsively without verifying the request."
                ),
            )
        )

    cred_hits = _match_patterns(combined_text, _CREDENTIAL_PATTERNS)
    if cred_hits:
        findings.append(
            RuleFinding(
                rule_id="credential_request",
                rule_name="Password / Credential Request",
                category="Credential Harvesting",
                description="Email asks the recipient to enter, confirm, or reset a password or login credentials.",
                weight=w["credential_request"],
                evidence=", ".join(f"'{h}'" for h in cred_hits[:4]),
                why_it_matters=(
                    "Legitimate IT teams and banks do not ask users to disclose passwords via email "
                    "or unsolicited verification links."
                ),
            )
        )

    otp_hits = _match_patterns(combined_text, _OTP_PATTERNS)
    if otp_hits:
        findings.append(
            RuleFinding(
                rule_id="otp_mfa_request",
                rule_name="OTP / MFA Code Request",
                category="Credential Harvesting",
                description="Email references or requests a one-time passcode or multi-factor verification code.",
                weight=w["otp_mfa_request"],
                evidence=", ".join(f"'{h}'" for h in otp_hits[:4]),
                why_it_matters=(
                    "Attackers harvest OTPs in real time to bypass multi-factor authentication "
                    "and take over victim accounts."
                ),
            )
        )

    bank_hits = _match_patterns(combined_text, _BANKING_PATTERNS)
    if bank_hits:
        findings.append(
            RuleFinding(
                rule_id="banking_payment_request",
                rule_name="Banking or Payment Card Information Request",
                category="Financial Fraud",
                description="Email asks to update payment cards, billing details, or bank account numbers.",
                weight=w["banking_payment_request"],
                evidence=", ".join(f"'{h}'" for h in bank_hits[:4]),
                why_it_matters=(
                    "Fake billing failure notices are a classic lure used to steal credit card "
                    "numbers and banking credentials."
                ),
            )
        )

    verify_hits = _match_patterns(combined_text, _VERIFICATION_PATTERNS)
    if verify_hits:
        findings.append(
            RuleFinding(
                rule_id="account_verification_lure",
                rule_name="Account Verification Lure",
                category="Social Engineering",
                description="Email prompts the recipient to click a link to verify or restore their account.",
                weight=w["account_verification_lure"],
                evidence=", ".join(f"'{h}'" for h in verify_hits[:4]),
                why_it_matters=(
                    "Unsolicited 'verify your account' prompts frequently direct victims to "
                    "credential-harvesting login clones."
                ),
            )
        )

    fin_hits = _match_patterns(combined_text, _FINANCIAL_BEC_PATTERNS)
    if fin_hits:
        findings.append(
            RuleFinding(
                rule_id="unexpected_financial_request",
                rule_name="Unexpected Financial / BEC Request",
                category="Financial Fraud",
                description="Email references wire transfers, gift cards, overdue invoices, or urgent payments.",
                weight=w["unexpected_financial_request"],
                evidence=", ".join(f"'{h}'" for h in fin_hits[:4]),
                why_it_matters=(
                    "Business Email Compromise (BEC) attacks exploit authority and urgency to "
                    "trick employees into wiring money or purchasing gift cards."
                ),
            )
        )

    display_name, sender_email, sender_domain = extract_email_parts(sender or header_result.from_raw)
    sender_base = _base_domain(sender_domain) if sender_domain else ""
    sender_tld = _extract_tld(sender_domain) if sender_domain else ""
    is_free_webmail = sender_base in FREE_WEBMAIL_DOMAINS if sender_base else False
    sender_notes: list[str] = []

    if not sender_email:
        sender_notes.append("No valid sender email address was provided.")
    else:
        sender_notes.append(f"Sender domain: '{sender_domain}'.")
        if sender_tld in SUSPICIOUS_TLDS:
            sender_notes.append(f"Uses high-abuse top-level domain '.{sender_tld}'.")
            findings.append(
                RuleFinding(
                    rule_id="unusual_sender_domain",
                    rule_name="Unusual or High-Abuse Sender Domain",
                    category="Sender Anomalies",
                    description=f"Sender uses the '.{sender_tld}' TLD or an unusually structured domain.",
                    weight=w["unusual_sender_domain"],
                    evidence=f"Sender: {sender_email} (TLD: .{sender_tld})",
                    why_it_matters=(
                        "Disposable and low-cost domains are commonly registered in bulk for "
                        "short-lived phishing campaigns."
                    ),
                )
            )
        elif sender_domain.count("-") >= 3 or len(sender_domain) > 45:
            sender_notes.append("Sender domain is unusually long or heavily hyphenated.")
            findings.append(
                RuleFinding(
                    rule_id="unusual_sender_domain",
                    rule_name="Unusual Sender Domain Structure",
                    category="Sender Anomalies",
                    description="Sender domain contains excessive hyphens or unusual length.",
                    weight=w["unusual_sender_domain"],
                    evidence=f"Sender domain: {sender_domain}",
                    why_it_matters=(
                        "Lookalike phishing domains frequently chain multiple hyphenated words "
                        "(e.g., secure-support-billing-alerts.com) to appear official."
                    ),
                )
            )

        search_scope = f"{display_name} {subject} {sender_email}".lower()
        impersonated_brands: list[str] = []
        for brand, official_domains in BRAND_DOMAINS.items():
            if sender_base in official_domains:
                continue
            if re.search(rf"\b{re.escape(brand)}\b", search_scope) or brand in sender_domain:
                impersonated_brands.append(brand)

        if impersonated_brands:
            brand_list = ", ".join(sorted(set(impersonated_brands))[:3])
            reason = (
                f"Claims or references '{brand_list}' while sent from free webmail '{sender_domain}'"
                if is_free_webmail
                else f"Claims or references '{brand_list}' while sent from unrelated domain '{sender_domain}'"
            )
            sender_notes.append(reason + ".")
            findings.append(
                RuleFinding(
                    rule_id="sender_brand_impersonation",
                    rule_name="Brand Impersonation Indicator",
                    category="Impersonation",
                    description="Email references a major brand while originating from an unrelated sender domain.",
                    weight=w["sender_brand_impersonation"],
                    evidence=reason,
                    why_it_matters=(
                        "Official security and billing alerts from major organizations originate "
                        "from their verified corporate domains, not unrelated or free webmail domains."
                    ),
                )
            )

    for h_issue in header_result.issues:
        findings.append(
            RuleFinding(
                rule_id=h_issue.rule_id,
                rule_name=h_issue.rule_name,
                category="Header & Authentication",
                description=h_issue.description,
                weight=h_issue.weight,
                evidence=h_issue.evidence,
                why_it_matters=h_issue.why_it_matters,
            )
        )

    valid_urls = [u for u in url_results if u.is_valid]
    if valid_urls:
        max_url_score = max(u.risk_score for u in valid_urls)
        seen_url_rules: set[str] = set()
        url_weight_budget = 0
        for u in sorted(valid_urls, key=lambda x: x.risk_score, reverse=True):
            for ind in u.indicators:
                if ind.rule_id in seen_url_rules:
                    continue
                seen_url_rules.add(ind.rule_id)
                effective_weight = min(ind.weight, max(0, 35 - url_weight_budget))
                url_weight_budget += effective_weight
                findings.append(
                    RuleFinding(
                        rule_id=f"url_{ind.rule_id}",
                        rule_name=f"URL: {ind.rule_name}",
                        category="Suspicious Links",
                        description=ind.description,
                        weight=effective_weight if effective_weight > 0 else ind.weight,
                        evidence=f"{u.defanged_url} ({ind.evidence})",
                        why_it_matters=ind.why_it_matters,
                    )
                )
        if max_url_score == 0:
            sender_notes.append(f"{len(valid_urls)} URL(s) inspected with no structural anomalies.")

    mentioned_files = re.findall(
        r"\b[\w-]+\.(?:exe|scr|bat|cmd|ps1|vbs|js|hta|iso|docm|xlsm|zip|rar)\b",
        combined_text,
        flags=re.IGNORECASE,
    )
    all_attachments = list(dict.fromkeys(attachments + mentioned_files))
    risky_attachments = [
        fn for fn in all_attachments if Path(fn).suffix.lower() in DANGEROUS_ATTACHMENT_EXTENSIONS
    ]
    if risky_attachments:
        findings.append(
            RuleFinding(
                rule_id="suspicious_attachment_extension",
                rule_name="High-Risk Attachment File Type",
                category="Malware / Attachments",
                description="Email includes or references an attachment extension commonly used to deliver malware.",
                weight=w["suspicious_attachment_extension"],
                evidence=", ".join(risky_attachments[:5]),
                why_it_matters=(
                    "Executable scripts, macro-enabled Office files, disk images (.iso), and "
                    "archives (.zip/.rar) are frequently used to deliver trojans and ransomware."
                ),
            )
        )

    total_score = 0
    url_score_acc = 0
    for f in findings:
        if f.category == "Suspicious Links":
            remaining = max(0, 35 - url_score_acc)
            add = min(f.weight, remaining)
            url_score_acc += add
            total_score += add
        else:
            total_score += f.weight

    heuristic_score = max(0, min(100, int(total_score)))

    sender_analysis = {
        "display_name": display_name or "Not provided",
        "sender_email": sender_email or "Not provided",
        "sender_domain": sender_domain or "Not provided",
        "reply_to_email": header_result.reply_to_email or "Not provided",
        "reply_to_mismatch": header_result.reply_to_mismatch,
        "is_free_webmail": is_free_webmail,
        "notes": sender_notes,
    }

    return HeuristicAnalysisResult(
        heuristic_risk_score=heuristic_score,
        findings=findings,
        sender_analysis=sender_analysis,
        attachment_names=all_attachments,
        weights_used=w,
    )


SAMPLE_EMAILS: dict[str, dict[str, str]] = {
    "High-Risk Phishing: Account Suspension & Credential Lure": {
        "sender": "PayPal Security Center <alerts@paypal-verify-security.xyz>",
        "reply_to": "support-desk@mail-recovery-center.top",
        "subject": "URGENT: Your PayPal Account Has Been Suspended - Verify Within 24 Hours",
        "body": (
            "Dear Customer,\n\n"
            "We detected unauthorized access to your PayPal account. Your account will be permanently "
            "closed within 24 hours unless you verify your identity immediately.\n\n"
            "Please click the link below to confirm your password, billing details, and enter the "
            "6-digit OTP verification code sent to your phone:\n"
            "http://paypal.com.account-verify-portal.xyz/signin/confirm?session=892341234987234\n\n"
            "Failure to comply will result in immediate account termination.\n\n"
            "PayPal Security Team"
        ),
        "raw_headers": (
            "From: PayPal Security Center <alerts@paypal-verify-security.xyz>\n"
            "Reply-To: support-desk@mail-recovery-center.top\n"
            "Return-Path: <bounce@bulk-mailer-99.top>\n"
            "Message-ID: <998123@bulk-mailer-99.top>\n"
            "Authentication-Results: mx.example.org; spf=fail smtp.mailfrom=bulk-mailer-99.top; "
            "dkim=fail header.d=paypal-verify-security.xyz; dmarc=fail header.from=paypal-verify-security.xyz"
        ),
    },
    "High-Risk BEC: Fake Executive Wire Transfer": {
        "sender": "Chief Financial Officer <cfo.office.urgent@gmail.com>",
        "reply_to": "wire-approvals@external-accounting-desk.click",
        "subject": "Confidential Urgent Payment Request - Action Required Today",
        "body": (
            "Hi,\n\n"
            "Are you at your desk? I am in a board meeting and need you to process an urgent payment "
            "for an overdue invoice before 3 PM today. Please keep this confidential.\n\n"
            "Review the attached invoice file Invoice_2026_Urgent.xlsm and send the wire transfer "
            "confirmation immediately. You can also view the wire instructions at:\n"
            "http://198.51.100.42:8080/portal/wire-transfer/login\n\n"
            "Thanks,\n"
            "Executive Office"
        ),
        "raw_headers": (
            "From: Chief Financial Officer <cfo.office.urgent@gmail.com>\n"
            "Reply-To: wire-approvals@external-accounting-desk.click\n"
            "Return-Path: <cfo.office.urgent@gmail.com>\n"
            "Message-ID: <202612281400@mail.gmail.com>\n"
            "Authentication-Results: mx.example.org; spf=softfail; dkim=none; dmarc=fail"
        ),
    },
    "Suspicious: Ambiguous Delivery Notification": {
        "sender": "Parcel Dispatch <notifications@track-parcel-alerts.info>",
        "reply_to": "",
        "subject": "Action Required: Confirm your delivery schedule",
        "body": (
            "Hello,\n\n"
            "A scheduled package could not be delivered today due to an incomplete address. "
            "Please review your delivery window using our tracking link:\n"
            "https://bit.ly/3xExampleTrack\n\n"
            "If no confirmation is received within 48 hours, the parcel will return to our depot.\n\n"
            "Customer Dispatch Team"
        ),
        "raw_headers": "",
    },
    "Legitimate: University Lab Meeting Reminder": {
        "sender": "Dr. Amina Al-Mansoor <amina.almansoor@university.example.edu>",
        "reply_to": "amina.almansoor@university.example.edu",
        "subject": "Cybersecurity Lab Session - Thursday Agenda and Reading Notes",
        "body": (
            "Hello everyone,\n\n"
            "This is a quick reminder that our Network Security lab meets this Thursday at 10:00 AM "
            "in Building 12, Lab 204. We will cover email authentication standards (SPF, DKIM, and DMARC) "
            "and review packet captures from last week's exercise.\n\n"
            "Please bring your lab notebook and review Chapter 5 on the course portal before class. "
            "Let me know during office hours if you have any questions about the assignment.\n\n"
            "Best regards,\n"
            "Dr. Amina Al-Mansoor\n"
            "Department of Cybersecurity"
        ),
        "raw_headers": (
            "From: Dr. Amina Al-Mansoor <amina.almansoor@university.example.edu>\n"
            "Reply-To: amina.almansoor@university.example.edu\n"
            "Return-Path: <amina.almansoor@university.example.edu>\n"
            "Message-ID: <202612280915.lab@university.example.edu>\n"
            "Authentication-Results: mx.university.example.edu; spf=pass; dkim=pass; dmarc=pass"
        ),
    },
}

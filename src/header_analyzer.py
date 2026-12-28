"""Email header extraction and authentication analysis for PhishGuard.

Parses raw RFC 5322 email headers offline and evaluates From, Reply-To,
Return-Path, Message-ID, and Authentication-Results (SPF, DKIM, DMARC).
Missing headers are explicitly reported as Missing / Unverified and are NEVER
treated as passed authentication.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from email import policy
from email.parser import HeaderParser
from email.utils import parseaddr
from typing import Any

_AUTH_MECHANISM_PATTERNS = {
    "spf": re.compile(r"\bspf\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)", re.IGNORECASE),
    "dkim": re.compile(r"\bdkim\s*=\s*(pass|fail|neutral|none|policy|temperror|permerror)", re.IGNORECASE),
    "dmarc": re.compile(r"\bdmarc\s*=\s*(pass|fail|bestguesspass|none|temperror|permerror)", re.IGNORECASE),
}

_RECEIVED_SPF_RE = re.compile(
    r"^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", re.IGNORECASE
)

_AUTH_EXPLANATIONS = {
    "SPF": {
        "pass": "SPF passed: the sending mail server was authorized by the sender domain's DNS SPF record.",
        "fail": "SPF failed (hard fail): the sending server is NOT authorized by the claimed sender domain — a strong spoofing warning sign.",
        "softfail": "SPF softfail: the sending server is not explicitly authorized by the domain's SPF record and should be treated with caution.",
        "neutral": "SPF neutral: the domain neither permits nor forbids the sending server.",
        "none": "SPF none: the sender domain has no published SPF record, so sender server authorization could not be verified.",
        "temperror": "SPF temporary error: a temporary DNS error prevented verification.",
        "permerror": "SPF permanent error: the domain's SPF DNS record is misconfigured.",
        "missing": "SPF result is missing or unavailable in the provided headers. PhishGuard does NOT assume SPF passed.",
    },
    "DKIM": {
        "pass": "DKIM passed: the email's cryptographic signature matched the sender domain's public key, confirming the signed content was not altered.",
        "fail": "DKIM failed: the cryptographic signature did not verify, indicating possible tampering or spoofing.",
        "none": "DKIM none: the email did not carry a verified DKIM cryptographic signature.",
        "neutral": "DKIM neutral: signature status could not be conclusively verified.",
        "policy": "DKIM policy rejection: signature did not satisfy receiving policy.",
        "temperror": "DKIM temporary error: a temporary lookup failure prevented signature verification.",
        "permerror": "DKIM permanent error: DKIM signature or public key record was malformed.",
        "missing": "DKIM result is missing or unavailable in the provided headers. PhishGuard does NOT assume DKIM passed.",
    },
    "DMARC": {
        "pass": "DMARC passed: SPF and/or DKIM passed and aligned with the visible 'From' domain.",
        "fail": "DMARC failed: authentication did not align with the visible 'From' domain — a strong indicator of domain spoofing.",
        "none": "DMARC none: no DMARC policy was found or enforced for the sender domain.",
        "bestguesspass": "DMARC best-guess pass: domain lacked a formal DMARC policy, though alignment appeared consistent.",
        "temperror": "DMARC temporary error: temporary DNS failure prevented policy evaluation.",
        "permerror": "DMARC permanent error: domain's DMARC DNS record is misconfigured.",
        "missing": "DMARC result is missing or unavailable in the provided headers. PhishGuard does NOT assume DMARC passed.",
    },
}


@dataclass
class HeaderIssue:
    rule_id: str
    rule_name: str
    description: str
    weight: int
    evidence: str
    why_it_matters: str


@dataclass
class HeaderAnalysisResult:
    headers_provided: bool
    from_raw: str = ""
    from_display_name: str = ""
    from_email: str = ""
    from_domain: str = ""
    reply_to_raw: str = ""
    reply_to_email: str = ""
    reply_to_domain: str = ""
    return_path_raw: str = ""
    return_path_email: str = ""
    return_path_domain: str = ""
    message_id: str = ""
    message_id_domain: str = ""
    authentication_results_raw: str = ""
    spf_status: str = "Missing / Unverified"
    dkim_status: str = "Missing / Unverified"
    dmarc_status: str = "Missing / Unverified"
    auth_explanations: dict[str, str] = field(default_factory=dict)
    reply_to_mismatch: bool = False
    return_path_mismatch: bool = False
    issues: list[HeaderIssue] = field(default_factory=list)
    summary_note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def extract_email_parts(address_header: str | None) -> tuple[str, str, str]:
    if not address_header or not isinstance(address_header, str):
        return "", "", ""
    display_name, email_addr = parseaddr(address_header.strip())
    email_addr = email_addr.strip().lower()
    domain = email_addr.split("@", 1)[1] if "@" in email_addr else ""
    return display_name.strip(), email_addr, domain.strip("<> ")


def _extract_message_id_domain(msg_id: str) -> str:
    if not msg_id:
        return ""
    match = re.search(r"@([A-Za-z0-9.-]+)", msg_id)
    return match.group(1).lower() if match else ""


def _base_domain(domain: str) -> str:
    parts = [p for p in domain.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if ".".join(parts[-2:]) in {"co.uk", "com.au", "com.qa", "edu.qa", "gov.qa", "co.in"} and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _format_auth_status(raw_status: str | None) -> str:
    if not raw_status:
        return "Missing / Unverified"
    return raw_status.lower()


def _get_auth_explanation(mechanism: str, status: str) -> str:
    table = _AUTH_EXPLANATIONS[mechanism]
    key = status.lower() if status != "Missing / Unverified" else "missing"
    return table.get(key, table["missing"])


def analyze_headers(
    raw_headers: str | None = None,
    sender_input: str | None = None,
    reply_to_input: str | None = None,
) -> HeaderAnalysisResult:
    raw_headers_clean = (raw_headers or "").strip()
    headers_provided = bool(raw_headers_clean)

    parsed_headers = None
    if headers_provided:
        parser = HeaderParser(policy=policy.default)
        try:
            parsed_headers = parser.parsestr(raw_headers_clean)
        except Exception:
            parsed_headers = None

    def _get_header(name: str) -> str:
        if parsed_headers is None:
            return ""
        values = parsed_headers.get_all(name)
        if not values:
            return ""
        return "\n".join(str(v).strip() for v in values if v)

    from_raw = _get_header("From") or (sender_input or "").strip()
    reply_to_raw = _get_header("Reply-To") or (reply_to_input or "").strip()
    return_path_raw = _get_header("Return-Path")
    message_id = _get_header("Message-ID")
    auth_results_raw = _get_header("Authentication-Results")
    received_spf = _get_header("Received-SPF")

    from_name, from_email, from_domain = extract_email_parts(from_raw)
    _, reply_to_email, reply_to_domain = extract_email_parts(reply_to_raw)
    _, return_path_email, return_path_domain = extract_email_parts(return_path_raw)
    message_id_domain = _extract_message_id_domain(message_id)

    spf_match = _AUTH_MECHANISM_PATTERNS["spf"].search(auth_results_raw)
    if not spf_match and received_spf:
        spf_match = _RECEIVED_SPF_RE.search(received_spf)
    dkim_match = _AUTH_MECHANISM_PATTERNS["dkim"].search(auth_results_raw)
    dmarc_match = _AUTH_MECHANISM_PATTERNS["dmarc"].search(auth_results_raw)

    spf_status = _format_auth_status(spf_match.group(1) if spf_match else None)
    dkim_status = _format_auth_status(dkim_match.group(1) if dkim_match else None)
    dmarc_status = _format_auth_status(dmarc_match.group(1) if dmarc_match else None)

    auth_explanations = {
        "SPF": _get_auth_explanation("SPF", spf_status),
        "DKIM": _get_auth_explanation("DKIM", dkim_status),
        "DMARC": _get_auth_explanation("DMARC", dmarc_status),
    }

    issues: list[HeaderIssue] = []

    reply_to_mismatch = False
    if from_domain and reply_to_domain:
        if _base_domain(from_domain) != _base_domain(reply_to_domain):
            reply_to_mismatch = True
            issues.append(
                HeaderIssue(
                    rule_id="reply_to_mismatch",
                    rule_name="Sender and Reply-To Domain Mismatch",
                    description="The Reply-To domain differs from the visible From sender domain.",
                    weight=20,
                    evidence=f"From: {from_email or from_raw} vs Reply-To: {reply_to_email or reply_to_raw}",
                    why_it_matters=(
                        "Phishers and Business Email Compromise (BEC) attackers often spoof a trusted "
                        "From address while setting Reply-To to an attacker-controlled inbox to hijack replies."
                    ),
                )
            )
    elif from_email and reply_to_email and from_email != reply_to_email and not reply_to_domain:
        reply_to_mismatch = True

    return_path_mismatch = False
    if from_domain and return_path_domain:
        if _base_domain(from_domain) != _base_domain(return_path_domain):
            return_path_mismatch = True
            issues.append(
                HeaderIssue(
                    rule_id="return_path_mismatch",
                    rule_name="Return-Path and From Domain Mismatch",
                    description="The envelope Return-Path domain does not match the visible From domain.",
                    weight=12,
                    evidence=f"From domain: {from_domain} vs Return-Path domain: {return_path_domain}",
                    why_it_matters=(
                        "While third-party marketing mailers can cause benign Return-Path differences, "
                        "mismatched Return-Path headers are also common when attackers spoof another organization."
                    ),
                )
            )

    if spf_status in {"fail", "softfail"}:
        issues.append(
            HeaderIssue(
                rule_id="spf_failure",
                rule_name=f"SPF Authentication {spf_status.upper()}",
                description=f"Sender Policy Framework check returned '{spf_status}'.",
                weight=20 if spf_status == "fail" else 12,
                evidence=f"SPF={spf_status} in email authentication headers",
                why_it_matters=auth_explanations["SPF"],
            )
        )

    if dkim_status == "fail":
        issues.append(
            HeaderIssue(
                rule_id="dkim_failure",
                rule_name="DKIM Signature Verification Failed",
                description="DomainKeys Identified Mail cryptographic verification failed.",
                weight=20,
                evidence="DKIM=fail in Authentication-Results header",
                why_it_matters=auth_explanations["DKIM"],
            )
        )

    if dmarc_status == "fail":
        issues.append(
            HeaderIssue(
                rule_id="dmarc_failure",
                rule_name="DMARC Alignment Failed",
                description="DMARC policy verification failed for the visible From domain.",
                weight=25,
                evidence="DMARC=fail in Authentication-Results header",
                why_it_matters=auth_explanations["DMARC"],
            )
        )

    if not headers_provided:
        summary_note = (
            "Raw email headers were not provided. SPF, DKIM, and DMARC authentication "
            "results are unavailable and unverified — PhishGuard never assumes missing headers are valid."
        )
    elif (
        spf_status == "Missing / Unverified"
        and dkim_status == "Missing / Unverified"
        and dmarc_status == "Missing / Unverified"
    ):
        summary_note = (
            "Email headers were parsed, but no Authentication-Results (SPF/DKIM/DMARC) "
            "records were found. Authentication status remains unverified."
        )
    elif issues:
        summary_note = (
            f"Header inspection identified {len(issues)} authentication or routing anomaly(ies) "
            "that warrant closer review."
        )
    else:
        summary_note = (
            "Parsed email headers show no authentication failures or sender/reply-to mismatches. "
            "Note that compromised legitimate accounts can still pass SPF/DKIM/DMARC."
        )

    return HeaderAnalysisResult(
        headers_provided=headers_provided,
        from_raw=from_raw,
        from_display_name=from_name,
        from_email=from_email,
        from_domain=from_domain,
        reply_to_raw=reply_to_raw,
        reply_to_email=reply_to_email,
        reply_to_domain=reply_to_domain,
        return_path_raw=return_path_raw,
        return_path_email=return_path_email,
        return_path_domain=return_path_domain,
        message_id=message_id,
        message_id_domain=message_id_domain,
        authentication_results_raw=auth_results_raw,
        spf_status=spf_status,
        dkim_status=dkim_status,
        dmarc_status=dmarc_status,
        auth_explanations=auth_explanations,
        reply_to_mismatch=reply_to_mismatch,
        return_path_mismatch=return_path_mismatch,
        issues=issues,
        summary_note=summary_note,
    )

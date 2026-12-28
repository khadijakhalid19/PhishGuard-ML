"""Offline structural URL analyzer for PhishGuard.

Performs purely static, offline lexical and structural analysis of URLs without
ever visiting websites, resolving live DNS, downloading files, or executing
remote content.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urlparse

URL_SHORTENERS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "adf.ly",
        "bit.do",
        "mcaf.ee",
        "su.pr",
        "rebrand.ly",
        "cutt.ly",
        "rb.gy",
        "shorturl.at",
        "tiny.cc",
        "s.id",
        "v.gd",
    }
)

SUSPICIOUS_TLDS = frozenset(
    {
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "xyz",
        "top",
        "click",
        "link",
        "work",
        "zip",
        "mov",
        "country",
        "stream",
        "download",
        "racing",
        "win",
        "bid",
        "loan",
        "buzz",
        "icu",
        "rest",
        "cam",
    }
)

MULTI_PART_SUFFIXES = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "edu.au",
        "com.qa",
        "edu.qa",
        "gov.qa",
        "org.qa",
        "co.in",
        "co.jp",
        "co.nz",
        "com.br",
        "com.sg",
        "com.my",
        "com.sa",
        "com.ae",
        "co.za",
    }
)

BRAND_DOMAINS: dict[str, set[str]] = {
    "paypal": {"paypal.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "office365.com", "microsoftonline.com"},
    "office365": {"office.com", "office365.com", "microsoft.com", "microsoftonline.com"},
    "apple": {"apple.com", "icloud.com"},
    "icloud": {"icloud.com", "apple.com"},
    "google": {"google.com", "gmail.com", "googleapis.com", "accounts.google.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.ae", "aws.amazon.com"},
    "netflix": {"netflix.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "ups": {"ups.com"},
    "bankofamerica": {"bankofamerica.com"},
    "chase": {"chase.com"},
    "hsbc": {"hsbc.com", "hsbc.co.uk", "hsbc.com.qa"},
    "qnb": {"qnb.com", "qnb.com.qa"},
    "dropbox": {"dropbox.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "linkedin": {"linkedin.com"},
    "instagram": {"instagram.com"},
    "facebook": {"facebook.com", "meta.com"},
    "whatsapp": {"whatsapp.com"},
    "stripe": {"stripe.com"},
}

_LOOKALIKE_MAP = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t"})

SUSPICIOUS_URL_KEYWORDS = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "update",
    "secure",
    "account",
    "banking",
    "confirm",
    "password",
    "reset",
    "wallet",
    "webscr",
    "billing",
    "suspend",
    "unlock",
    "otp",
    "auth",
)

URL_RULE_WEIGHTS: dict[str, int] = {
    "ip_address_host": 30,
    "punycode_or_homograph": 25,
    "brand_impersonation": 25,
    "at_symbol_obfuscation": 25,
    "url_shortener": 18,
    "unencrypted_http": 12,
    "excessive_subdomains": 15,
    "excessively_long_url": 12,
    "suspicious_tld": 12,
    "suspicious_characters_or_encoding": 12,
    "misleading_keywords_in_domain": 15,
    "non_standard_port": 15,
    "excessive_hyphens_in_domain": 10,
}

URL_EXTRACT_RE = re.compile(
    r"(?:(?:https?|ftp)://|www\.)[^\s<>\"'\)\]\},;]+", flags=re.IGNORECASE
)


@dataclass
class URLIndicator:
    rule_id: str
    rule_name: str
    description: str
    weight: int
    evidence: str
    why_it_matters: str


@dataclass
class URLAnalysisResult:
    raw_url: str
    defanged_url: str
    is_valid: bool
    error_message: str = ""
    protocol: str = ""
    extracted_domain: str = ""
    registered_domain: str = ""
    tld: str = ""
    url_length: int = 0
    subdomain_count: int = 0
    suspicious_characters: list[str] = field(default_factory=list)
    uses_ip_address: bool = False
    is_punycode_or_lookalike: bool = False
    is_shortener: bool = False
    uses_unencrypted_http: bool = False
    impersonation_indicators: list[str] = field(default_factory=list)
    risk_score: int = 0
    risk_level: str = "Low Risk"
    indicators: list[URLIndicator] = field(default_factory=list)
    recommended_actions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def defang_url(url: str) -> str:
    if not url:
        return ""
    defanged = re.sub(r"^https://", "hxxps://", url, flags=re.IGNORECASE)
    defanged = re.sub(r"^http://", "hxxp://", defanged, flags=re.IGNORECASE)
    defanged = defanged.replace(".", "[.]")
    return defanged


def classify_risk_score(score: int) -> str:
    clamped = max(0, min(100, int(score)))
    if clamped >= 60:
        return "High Risk"
    if clamped >= 30:
        return "Suspicious"
    return "Low Risk"


def _extract_registered_domain(host: str) -> tuple[str, str, int]:
    labels = [lbl for lbl in host.strip(".").lower().split(".") if lbl]
    if len(labels) < 2:
        return host.lower(), "", 0

    last_two = ".".join(labels[-2:])
    if last_two in MULTI_PART_SUFFIXES and len(labels) >= 3:
        registered = ".".join(labels[-3:])
        tld = last_two
        sub_count = max(0, len(labels) - 3)
    else:
        registered = last_two
        tld = labels[-1]
        sub_count = max(0, len(labels) - 2)

    return registered, tld, sub_count


def _is_ip_host(host: str) -> bool:
    if not host:
        return False
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        pass
    if re.fullmatch(r"(?:0x[0-9a-f]+|\d{7,10})", cleaned, re.IGNORECASE):
        return True
    return False


def _detect_brand_impersonation(host: str, registered_domain: str, full_url: str) -> list[str]:
    findings: list[str] = []
    host_lower = host.lower()
    normalized_host = host_lower.translate(_LOOKALIKE_MAP)
    url_lower = full_url.lower()

    for brand, legit_domains in BRAND_DOMAINS.items():
        if registered_domain in legit_domains:
            continue

        if brand in host_lower:
            findings.append(
                f"References '{brand}' in hostname '{host_lower}' while registered domain is '{registered_domain}'"
            )
        elif brand in normalized_host and brand not in host_lower:
            findings.append(
                f"Possible typosquatting/lookalike of '{brand}' detected in hostname '{host_lower}'"
            )
        elif f"/{brand}" in url_lower or f"={brand}" in url_lower:
            findings.append(
                f"References '{brand}' in URL path/query while hosted on unrelated domain '{registered_domain}'"
            )

    return findings


def _recommended_actions_for_url(risk_level: str, indicators: list[URLIndicator]) -> list[str]:
    if risk_level == "High Risk":
        actions = [
            "Do NOT click, visit, or enter credentials on this URL.",
            "If this link claims to be from a known service, navigate directly to the official website by typing its verified address manually.",
            "Report the suspicious email or link to your IT security team or service desk.",
            "If you already interacted with this link, immediately change your password from a trusted device and enable multi-factor authentication (MFA).",
        ]
    elif risk_level == "Suspicious":
        actions = [
            "Treat this URL with caution and avoid submitting passwords, OTPs, or personal data.",
            "Verify the destination through an independent, trusted channel before opening it.",
            "Inspect the registered domain carefully to confirm it matches the expected organization.",
        ]
    else:
        actions = [
            "No major structural phishing anomalies were detected offline, but this does not guarantee the destination is safe.",
            "Always confirm the sender's identity and verify the exact domain before signing in or downloading files.",
        ]

    if any(i.rule_id == "url_shortener" for i in indicators):
        actions.append(
            "Because a URL shortener hides the true destination, avoid following it unless received from a verified trusted source."
        )
    return actions


def analyze_url(
    raw_url: str, weights: dict[str, int] | None = None
) -> URLAnalysisResult:
    w = {**URL_RULE_WEIGHTS, **(weights or {})}
    cleaned_input = (raw_url or "").strip()

    if not cleaned_input:
        return URLAnalysisResult(
            raw_url="",
            defanged_url="",
            is_valid=False,
            error_message="No URL was provided. Enter a URL such as https://example.com/login.",
        )

    if len(cleaned_input) > 4096:
        return URLAnalysisResult(
            raw_url=cleaned_input[:120] + "...",
            defanged_url=defang_url(cleaned_input[:120] + "..."),
            is_valid=False,
            error_message="Input exceeds maximum supported URL length (4096 characters).",
        )

    if any(ch.isspace() for ch in cleaned_input):
        return URLAnalysisResult(
            raw_url=cleaned_input,
            defanged_url=defang_url(cleaned_input),
            is_valid=False,
            error_message="Invalid URL format: URLs cannot contain spaces.",
        )

    candidate = cleaned_input
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", candidate):
        if "." in candidate and not candidate.startswith("."):
            candidate = f"http://{candidate}"
        else:
            return URLAnalysisResult(
                raw_url=cleaned_input,
                defanged_url=defang_url(cleaned_input),
                is_valid=False,
                error_message="Invalid URL: missing valid scheme or hostname.",
            )

    try:
        parsed = urlparse(candidate)
    except ValueError as exc:
        return URLAnalysisResult(
            raw_url=cleaned_input,
            defanged_url=defang_url(cleaned_input),
            is_valid=False,
            error_message=f"Malformed URL syntax: {exc}",
        )

    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https", "ftp"}:
        return URLAnalysisResult(
            raw_url=cleaned_input,
            defanged_url=defang_url(cleaned_input),
            is_valid=False,
            error_message=f"Unsupported or unsafe URL scheme '{scheme}'. Only http, https, and ftp URLs are analyzed.",
        )

    host = (parsed.hostname or "").lower()
    if not host or ("." not in host and not _is_ip_host(host)):
        return URLAnalysisResult(
            raw_url=cleaned_input,
            defanged_url=defang_url(cleaned_input),
            is_valid=False,
            error_message="Invalid URL: could not extract a valid hostname or domain.",
        )

    uses_ip = _is_ip_host(host)
    if uses_ip:
        registered_domain, tld, subdomain_count = host, "", 0
    else:
        registered_domain, tld, subdomain_count = _extract_registered_domain(host)

    url_length = len(cleaned_input)
    indicators: list[URLIndicator] = []
    suspicious_chars: list[str] = []

    if uses_ip:
        indicators.append(
            URLIndicator(
                rule_id="ip_address_host",
                rule_name="IP Address Used as Host",
                description="URL navigates directly to a raw IP address instead of a domain name.",
                weight=w["ip_address_host"],
                evidence=f"Host: {host}",
                why_it_matters=(
                    "Legitimate organizations almost always use registered domain names. "
                    "Phishing kits frequently host pages on raw IP addresses to evade domain-based filters."
                ),
            )
        )

    has_punycode = "xn--" in host
    has_non_ascii = any(ord(ch) > 127 for ch in host)
    is_punycode_or_lookalike = has_punycode or has_non_ascii
    if is_punycode_or_lookalike:
        suspicious_chars.append("IDN/Punycode or non-ASCII characters")
        indicators.append(
            URLIndicator(
                rule_id="punycode_or_homograph",
                rule_name="Punycode / Potential Homograph Domain",
                description="Hostname contains Punycode ('xn--') or non-ASCII Unicode characters.",
                weight=w["punycode_or_homograph"],
                evidence=f"Host: {host}",
                why_it_matters=(
                    "Attackers use visually similar international characters (homographs) "
                    "to impersonate trusted brands in a way that looks authentic at a glance."
                ),
            )
        )

    if "@" in parsed.netloc:
        suspicious_chars.append("@ in authority section")
        indicators.append(
            URLIndicator(
                rule_id="at_symbol_obfuscation",
                rule_name="URL '@' Authority Obfuscation",
                description="URL authority contains an '@' symbol before the real destination host.",
                weight=w["at_symbol_obfuscation"],
                evidence=f"Authority: {parsed.netloc}",
                why_it_matters=(
                    "Browsers treat text before '@' as user info and navigate to the host AFTER '@', "
                    "allowing attackers to display a trusted brand name before redirecting elsewhere."
                ),
            )
        )

    impersonations = [] if uses_ip else _detect_brand_impersonation(host, registered_domain, cleaned_input)
    if impersonations:
        if any("typosquatting" in item.lower() for item in impersonations):
            is_punycode_or_lookalike = True
        indicators.append(
            URLIndicator(
                rule_id="brand_impersonation",
                rule_name="Potential Brand Impersonation",
                description="URL references a well-known brand on an unrelated domain.",
                weight=w["brand_impersonation"],
                evidence="; ".join(impersonations[:2]),
                why_it_matters=(
                    "Phishing pages commonly place a trusted brand's name in a subdomain, "
                    "lookalike spelling, or URL path to deceive users into entering credentials."
                ),
            )
        )

    is_shortener = registered_domain in URL_SHORTENERS or host in URL_SHORTENERS
    if is_shortener:
        indicators.append(
            URLIndicator(
                rule_id="url_shortener",
                rule_name="URL Shortener Service",
                description="URL uses a link-shortening service that masks the true destination.",
                weight=w["url_shortener"],
                evidence=f"Shortener domain: {registered_domain}",
                why_it_matters=(
                    "While shortened links have legitimate uses, attackers abuse them to hide "
                    "malicious domains and bypass simple email link filters."
                ),
            )
        )

    uses_http = scheme == "http" and cleaned_input.lower().startswith("http://")
    if uses_http:
        indicators.append(
            URLIndicator(
                rule_id="unencrypted_http",
                rule_name="Unencrypted HTTP Link",
                description="URL explicitly uses unencrypted HTTP instead of HTTPS.",
                weight=w["unencrypted_http"],
                evidence=f"Protocol: {scheme.upper()}",
                why_it_matters=(
                    "Modern legitimate login and financial portals require HTTPS encryption. "
                    "Plain HTTP links expose traffic in transit and appear often in low-cost phishing kits."
                ),
            )
        )

    if subdomain_count >= 3:
        indicators.append(
            URLIndicator(
                rule_id="excessive_subdomains",
                rule_name="Excessive Subdomains",
                description="Hostname contains 3 or more nested subdomains.",
                weight=w["excessive_subdomains"],
                evidence=f"{subdomain_count} subdomains in '{host}' (registered: '{registered_domain}')",
                why_it_matters=(
                    "Attackers stack multiple subdomains (e.g., login.secure.bank.attacker.com) "
                    "to push the real domain out of view on mobile screens and browser bars."
                ),
            )
        )

    if url_length >= 85:
        indicators.append(
            URLIndicator(
                rule_id="excessively_long_url",
                rule_name="Excessively Long URL",
                description="URL length is unusually long (85+ characters).",
                weight=w["excessively_long_url"],
                evidence=f"Length: {url_length} characters",
                why_it_matters=(
                    "Long URLs with dense query strings or tracking parameters are frequently "
                    "used to hide redirects or obscure the actual destination domain."
                ),
            )
        )

    if tld in SUSPICIOUS_TLDS:
        indicators.append(
            URLIndicator(
                rule_id="suspicious_tld",
                rule_name="High-Abuse Top-Level Domain",
                description=f"Domain uses the '.{tld}' TLD, which is frequently seen in disposable phishing sites.",
                weight=w["suspicious_tld"],
                evidence=f"TLD: .{tld} ({registered_domain})",
                why_it_matters=(
                    "Free or low-cost TLDs are disproportionately used for short-lived phishing domains. "
                    "This alone does not prove malice, but raises risk when combined with other cues."
                ),
            )
        )

    if not uses_ip:
        host_keywords = [kw for kw in SUSPICIOUS_URL_KEYWORDS if kw in host]
        if host_keywords:
            indicators.append(
                URLIndicator(
                    rule_id="misleading_keywords_in_domain",
                    rule_name="Sensitive Lure Keywords in Domain",
                    description="Hostname embeds authentication or account-security keywords.",
                    weight=w["misleading_keywords_in_domain"],
                    evidence=f"Matched in host '{host}': {', '.join(host_keywords[:4])}",
                    why_it_matters=(
                        "Phishing domains frequently embed words like 'verify', 'secure', or 'login' "
                        "inside the hostname to create a false sense of legitimacy."
                    ),
                )
            )

    path_and_query = f"{parsed.path or ''}?{parsed.query or ''}"
    if "//" in (parsed.path or "").lstrip("/"):
        suspicious_chars.append("Double slash ('//') in path")
    pct_count = len(re.findall(r"%[0-9a-fA-F]{2}", cleaned_input))
    if pct_count >= 4:
        suspicious_chars.append(f"Heavy percent-encoding ({pct_count} encoded sequences)")
    if "\\" in cleaned_input:
        suspicious_chars.append("Backslash ('\\') in URL")
    if ";" in path_and_query:
        suspicious_chars.append("Semicolon (';') in URL path/query")

    if suspicious_chars and not (
        len(suspicious_chars) == 1
        and (
            suspicious_chars[0].startswith("IDN")
            or suspicious_chars[0].startswith("@")
        )
    ):
        indicators.append(
            URLIndicator(
                rule_id="suspicious_characters_or_encoding",
                rule_name="Suspicious Characters or Obfuscation",
                description="URL contains unusual characters, path redirection sequences, or heavy encoding.",
                weight=w["suspicious_characters_or_encoding"],
                evidence="; ".join(suspicious_chars),
                why_it_matters=(
                    "Obfuscation techniques such as percent-encoding or embedded '//' redirects "
                    "are often used to bypass URL filters or disguise malicious parameters."
                ),
            )
        )

    hyphen_count = host.count("-")
    if hyphen_count >= 3:
        suspicious_chars.append(f"Multiple hyphens ({hyphen_count}) in domain")
        indicators.append(
            URLIndicator(
                rule_id="excessive_hyphens_in_domain",
                rule_name="Excessive Hyphens in Hostname",
                description="Hostname contains 3 or more hyphens.",
                weight=w["excessive_hyphens_in_domain"],
                evidence=f"{hyphen_count} hyphens in '{host}'",
                why_it_matters=(
                    "Legitimate corporate domains rarely chain multiple hyphens; attackers often "
                    "combine words like 'secure-account-verify-portal.com'."
                ),
            )
        )

    try:
        port = parsed.port
    except ValueError:
        port = None
    if port is not None and port not in {80, 443}:
        indicators.append(
            URLIndicator(
                rule_id="non_standard_port",
                rule_name="Non-Standard Network Port",
                description=f"URL connects over non-standard port {port}.",
                weight=w["non_standard_port"],
                evidence=f"Port: {port}",
                why_it_matters=(
                    "Standard consumer web services use ports 80 or 443. Unusual ports can "
                    "indicate compromised servers or temporary attacker infrastructure."
                ),
            )
        )

    risk_score = min(100, sum(ind.weight for ind in indicators))
    risk_level = classify_risk_score(risk_score)
    actions = _recommended_actions_for_url(risk_level, indicators)

    return URLAnalysisResult(
        raw_url=cleaned_input,
        defanged_url=defang_url(cleaned_input),
        is_valid=True,
        protocol=scheme.upper(),
        extracted_domain=host,
        registered_domain=registered_domain,
        tld=tld,
        url_length=url_length,
        subdomain_count=subdomain_count,
        suspicious_characters=suspicious_chars,
        uses_ip_address=uses_ip,
        is_punycode_or_lookalike=is_punycode_or_lookalike,
        is_shortener=is_shortener,
        uses_unencrypted_http=uses_http,
        impersonation_indicators=impersonations,
        risk_score=risk_score,
        risk_level=risk_level,
        indicators=indicators,
        recommended_actions=actions,
    )


def extract_urls_from_text(text: str | None) -> list[str]:
    if not text or not isinstance(text, str):
        return []
    seen: set[str] = set()
    urls: list[str] = []
    for match in URL_EXTRACT_RE.findall(text):
        cleaned = match.rstrip(".,;:!?)\"'<>]")
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            urls.append(cleaned)
    return urls


def analyze_urls_in_text(text: str | None) -> list[URLAnalysisResult]:
    return [analyze_url(url) for url in extract_urls_from_text(text)]

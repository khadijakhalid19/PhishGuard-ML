"""Unified risk assessment engine combining ML predictions and cybersecurity rules."""

from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

from src.email_analyzer import (
    HeuristicAnalysisResult,
    run_heuristic_analysis,
)
from src.header_analyzer import HeaderAnalysisResult, analyze_headers
from src.predictor import MLPrediction, PhishingPredictor
from src.url_analyzer import (
    URLAnalysisResult,
    analyze_urls_in_text,
    classify_risk_score,
)


@dataclass
class EmailScanResult:
    report_id: str
    scanned_at_utc: str
    scan_type: str
    ml_prediction: MLPrediction
    heuristic_result: HeuristicAnalysisResult
    header_result: HeaderAnalysisResult
    url_results: list[URLAnalysisResult]
    heuristic_risk_score: int
    heuristic_risk_level: str
    overall_risk_score: int
    overall_classification: str
    explanation: str
    recommended_actions: list[str] = field(default_factory=list)
    detected_indicator_names: list[str] = field(default_factory=list)
    system_limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


SYSTEM_LIMITATIONS = [
    "PhishGuard is an educational defensive analysis tool and not a replacement for enterprise email gateways or SOC tooling.",
    "Neither machine learning probabilities nor heuristic scores guarantee that an email is safe or malicious.",
    "Offline URL analysis inspects lexical structure only; it does not follow redirects, inspect live web pages, or query external threat feeds.",
    "Sophisticated spear-phishing or compromised legitimate accounts can pass SPF/DKIM/DMARC and mimic normal writing style.",
]


def _compute_overall_score(
    heuristic_score: int, ml_pred: MLPrediction
) -> tuple[int, str]:
    if not ml_pred.available:
        score = max(0, min(100, int(heuristic_score)))
        return score, classify_risk_score(score)

    ml_scaled = int(round(ml_pred.phishing_probability * 100))
    blended = int(round(0.50 * heuristic_score + 0.50 * ml_scaled))

    if heuristic_score >= 65 or ml_scaled >= 85:
        blended = max(blended, 60)
    elif heuristic_score >= 35 or ml_scaled >= 60:
        blended = max(blended, 35)

    blended = max(0, min(100, blended))
    return blended, classify_risk_score(blended)


def _build_explanation(
    ml_pred: MLPrediction,
    heuristic: HeuristicAnalysisResult,
    header_result: HeaderAnalysisResult,
    url_results: list[URLAnalysisResult],
    overall_classification: str,
) -> str:
    parts: list[str] = []

    if ml_pred.available:
        parts.append(
            f"The machine learning model ({ml_pred.model_name}) classified the email text as "
            f"**{ml_pred.predicted_label}** with an estimated phishing probability of "
            f"**{ml_pred.phishing_probability * 100:.1f}%** "
            f"(model confidence: {ml_pred.model_confidence * 100:.1f}%)."
        )
    else:
        parts.append(
            "Machine learning text classification was skipped because the email contained "
            "insufficient text tokens; the assessment relies on rule-based cybersecurity checks."
        )

    finding_count = len(heuristic.findings)
    if finding_count == 0:
        parts.append(
            f"The rule-based cybersecurity engine assigned a heuristic risk score of "
            f"**{heuristic.heuristic_risk_score}/100** with no explicit phishing indicators triggered."
        )
    else:
        top_names = ", ".join(f.rule_name for f in heuristic.findings[:3])
        parts.append(
            f"The rule-based cybersecurity engine assigned a heuristic risk score of "
            f"**{heuristic.heuristic_risk_score}/100** based on **{finding_count}** detected "
            f"warning sign(s), including: {top_names}."
        )

    risky_urls = [u for u in url_results if u.is_valid and u.risk_score >= 30]
    if risky_urls:
        parts.append(
            f"Offline link inspection flagged **{len(risky_urls)}** suspicious or high-risk URL(s)."
        )

    if not header_result.headers_provided:
        parts.append(
            "Raw email headers were not supplied, so SPF, DKIM, and DMARC authentication "
            "could not be verified."
        )

    if ml_pred.available:
        ml_high = ml_pred.phishing_probability >= 0.60
        rules_high = heuristic.heuristic_risk_score >= 30
        if ml_high and not rules_high:
            parts.append(
                "Note: The NLP model detected suspicious linguistic patterns even though few explicit "
                "structural rules fired — verify the sender out-of-band before acting."
            )
        elif not ml_high and rules_high:
            parts.append(
                "Note: Even though the email's writing style scored lower in the ML text model, "
                "explicit technical or social-engineering indicators elevated the overall risk."
            )

    parts.append(
        f"Overall assessment: **{overall_classification}**. Treat this score as decision support, "
        "not an absolute guarantee."
    )
    return " ".join(parts)


def _build_recommendations(
    overall_classification: str,
    heuristic: HeuristicAnalysisResult,
    header_result: HeaderAnalysisResult,
    url_results: list[URLAnalysisResult],
) -> list[str]:
    actions: list[str] = []

    if overall_classification == "High Risk":
        actions.extend(
            [
                "Do NOT click any links, download attachments, or reply to this email.",
                "Do NOT enter passwords, one-time passcodes (OTPs), or banking details.",
                "Report the message as phishing to your organization's IT security team or email provider.",
                "If an account alert looks concerning, open a new browser tab and navigate to the official website manually.",
            ]
        )
    elif overall_classification == "Suspicious":
        actions.extend(
            [
                "Verify the sender through a trusted, independent channel (such as an official phone number or internal directory) before acting.",
                "Avoid clicking embedded links or opening attachments until the message is confirmed legitimate.",
                "Inspect the full sender domain and Reply-To address carefully for subtle impersonation.",
            ]
        )
    else:
        actions.extend(
            [
                "No strong phishing indicators were detected, though you should still verify unexpected requests for money, credentials, or sensitive data.",
                "Keep multi-factor authentication (MFA) enabled on all important accounts.",
            ]
        )

    rule_ids = {f.rule_id for f in heuristic.findings}
    if "suspicious_attachment_extension" in rule_ids:
        actions.append(
            "Do NOT open the referenced/attached executable, macro, or archive file without security-team sandbox inspection."
        )
    if header_result.reply_to_mismatch:
        actions.append(
            "Beware of hitting 'Reply' — responses would be routed to a different domain than the visible sender."
        )
    if any(u.is_valid and u.risk_score >= 30 for u in url_results):
        actions.append(
            "Review all flagged URLs in the URL Analyzer (displayed safely as non-clickable text) and never copy-paste untrusted links into a logged-in browser session."
        )
    return actions


def evaluate_email(
    sender: str = "",
    reply_to: str = "",
    subject: str = "",
    body: str = "",
    raw_headers: str = "",
    attachment_names: list[str] | None = None,
    predictor: PhishingPredictor | None = None,
    scan_type: str = "Email Scan",
    rule_weights: dict[str, int] | None = None,
) -> EmailScanResult:
    has_any_content = any(
        (x or "").strip() for x in (sender, reply_to, subject, body, raw_headers)
    ) or bool(attachment_names)
    if not has_any_content:
        raise ValueError(
            "Please enter email details (subject, body, sender, or headers) or upload an .eml/.txt file before analyzing."
        )

    header_result = analyze_headers(
        raw_headers=raw_headers,
        sender_input=sender,
        reply_to_input=reply_to,
    )

    url_results = analyze_urls_in_text(f"{subject or ''}\n{body or ''}")

    heuristic_result = run_heuristic_analysis(
        sender=sender or header_result.from_raw,
        reply_to=reply_to or header_result.reply_to_raw,
        subject=subject,
        body=body,
        url_results=url_results,
        header_result=header_result,
        attachment_names=attachment_names,
        weights=rule_weights,
    )

    if predictor is not None:
        ml_prediction = predictor.predict(subject=subject, body=body)
    else:
        ml_prediction = MLPrediction(
            predicted_label="Model Unavailable",
            phishing_probability=0.0,
            legitimate_probability=0.0,
            model_confidence=0.0,
            model_name="Unavailable",
            top_phishing_contributors=[],
            top_legitimate_contributors=[],
            cleaned_token_count=0,
            available=False,
            note="Trained ML model was not loaded; showing rule-based cybersecurity analysis only.",
        )

    heuristic_level = classify_risk_score(heuristic_result.heuristic_risk_score)
    overall_score, overall_classification = _compute_overall_score(
        heuristic_result.heuristic_risk_score, ml_prediction
    )

    explanation = _build_explanation(
        ml_prediction,
        heuristic_result,
        header_result,
        url_results,
        overall_classification,
    )
    recommendations = _build_recommendations(
        overall_classification, heuristic_result, header_result, url_results
    )

    indicator_names = [f.rule_name for f in heuristic_result.findings]
    report_id = f"PG-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:8].upper()}"

    return EmailScanResult(
        report_id=report_id,
        scanned_at_utc=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        scan_type=scan_type,
        ml_prediction=ml_prediction,
        heuristic_result=heuristic_result,
        header_result=header_result,
        url_results=url_results,
        heuristic_risk_score=heuristic_result.heuristic_risk_score,
        heuristic_risk_level=heuristic_level,
        overall_risk_score=overall_score,
        overall_classification=overall_classification,
        explanation=explanation,
        recommended_actions=recommendations,
        detected_indicator_names=indicator_names,
        system_limitations=list(SYSTEM_LIMITATIONS),
    )

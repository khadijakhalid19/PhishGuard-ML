"""Automated test suite for PhishGuard core engines, security controls, and persistence."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.database import ScanHistoryDB, export_scans_to_csv
from src.email_analyzer import (
    MAX_UPLOAD_BYTES,
    SAMPLE_EMAILS,
    parse_uploaded_email,
)
from src.header_analyzer import analyze_headers
from src.predictor import ModelIntegrityError, PhishingPredictor
from src.preprocessing import clean_email_text
from src.report_generator import (
    generate_html_report,
    generate_pdf_report,
    generate_url_pdf_report,
)
from src.risk_engine import evaluate_email
from src.url_analyzer import analyze_url, classify_risk_score


@pytest.fixture(scope="module")
def predictor() -> PhishingPredictor:
    return PhishingPredictor()


def test_phishing_email_classification_pipeline(predictor: PhishingPredictor) -> None:
    sample = SAMPLE_EMAILS["High-Risk Phishing: Account Suspension & Credential Lure"]
    result = evaluate_email(
        sender=sample["sender"],
        reply_to=sample["reply_to"],
        subject=sample["subject"],
        body=sample["body"],
        raw_headers=sample["raw_headers"],
        predictor=predictor,
    )
    assert result.overall_classification == "High Risk"
    assert result.heuristic_risk_score >= 60
    assert result.ml_prediction.available is True
    assert result.ml_prediction.phishing_probability >= 0.5
    assert result.header_result.reply_to_mismatch is True
    assert result.header_result.spf_status == "fail"
    assert result.header_result.dkim_status == "fail"
    assert result.header_result.dmarc_status == "fail"
    assert len(result.heuristic_result.findings) >= 4
    assert len(result.url_results) == 1
    assert result.url_results[0].risk_level == "High Risk"


def test_legitimate_email_classification_pipeline(predictor: PhishingPredictor) -> None:
    sample = SAMPLE_EMAILS["Legitimate: University Lab Meeting Reminder"]
    result = evaluate_email(
        sender=sample["sender"],
        reply_to=sample["reply_to"],
        subject=sample["subject"],
        body=sample["body"],
        raw_headers=sample["raw_headers"],
        predictor=predictor,
    )
    assert result.overall_classification == "Low Risk"
    assert result.heuristic_risk_score <= 29
    assert result.ml_prediction.available is True
    assert result.ml_prediction.predicted_label == "Legitimate"
    assert result.header_result.reply_to_mismatch is False
    assert result.header_result.spf_status == "pass"
    assert result.header_result.dkim_status == "pass"
    assert result.header_result.dmarc_status == "pass"


def test_suspicious_url_detection_ip_and_http() -> None:
    res = analyze_url("http://198.51.100.42:8080/banking/login/verify")
    assert res.is_valid is True
    assert res.uses_ip_address is True
    assert res.uses_unencrypted_http is True
    assert res.protocol == "HTTP"
    assert res.risk_level in {"Suspicious", "High Risk"}
    assert res.defanged_url.startswith("hxxp://")
    assert "[.]" in res.defanged_url
    rule_ids = {ind.rule_id for ind in res.indicators}
    assert "ip_address_host" in rule_ids
    assert "unencrypted_http" in rule_ids
    assert "non_standard_port" in rule_ids


def test_suspicious_url_brand_impersonation_subdomains_punycode() -> None:
    res = analyze_url(
        "https://secure.login.account.paypal.xn--verify-8va.xyz/confirm?id=" + "a" * 60
    )
    assert res.is_valid is True
    assert res.is_punycode_or_lookalike is True
    assert res.subdomain_count >= 3
    assert res.risk_level == "High Risk"
    rule_ids = {ind.rule_id for ind in res.indicators}
    assert "punycode_or_homograph" in rule_ids
    assert "brand_impersonation" in rule_ids
    assert "excessive_subdomains" in rule_ids
    assert "excessively_long_url" in rule_ids
    assert "suspicious_tld" in rule_ids


def test_url_shortener_and_at_obfuscation() -> None:
    short_res = analyze_url("https://bit.ly/3xTestLink")
    assert short_res.is_valid is True
    assert short_res.is_shortener is True
    assert any(i.rule_id == "url_shortener" for i in short_res.indicators)

    at_res = analyze_url("https://paypal.com@evil-login.xyz/auth")
    assert at_res.is_valid is True
    assert any(i.rule_id == "at_symbol_obfuscation" for i in at_res.indicators)


def test_benign_url_low_risk() -> None:
    res = analyze_url("https://docs.python.org/3/library/email.html")
    assert res.is_valid is True
    assert res.risk_level == "Low Risk"
    assert res.risk_score <= 29


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "not a url with spaces",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "just-a-word",
        "https://a." + "b" * 4100 + ".com",
    ],
)
def test_invalid_urls_rejected_gracefully(bad_url: str) -> None:
    res = analyze_url(bad_url)
    assert res.is_valid is False
    assert res.error_message != ""


def test_sender_reply_to_mismatch_detected() -> None:
    hr = analyze_headers(
        sender_input="HR Payroll <payroll@company-example.com>",
        reply_to_input="attacker@external-drop.xyz",
    )
    assert hr.reply_to_mismatch is True
    assert any(issue.rule_id == "reply_to_mismatch" for issue in hr.issues)


def test_missing_email_headers_never_assumed_pass() -> None:
    hr = analyze_headers(raw_headers="", sender_input="user@example.com")
    assert hr.headers_provided is False
    assert hr.spf_status == "Missing / Unverified"
    assert hr.dkim_status == "Missing / Unverified"
    assert hr.dmarc_status == "Missing / Unverified"
    assert "does NOT assume" in hr.auth_explanations["SPF"]
    assert "unverified" in hr.summary_note.lower()


def test_empty_email_input_raises_validation_error(predictor: PhishingPredictor) -> None:
    with pytest.raises(ValueError, match="Please enter email details"):
        evaluate_email(sender="", reply_to="", subject="", body="", raw_headers="", predictor=predictor)


def test_malformed_and_disallowed_uploaded_files() -> None:
    with pytest.raises(ValueError, match="Unsupported file type"):
        parse_uploaded_email("invoice.exe", b"MZ\x90\x00")

    with pytest.raises(ValueError, match="empty"):
        parse_uploaded_email("sample.eml", b"")

    with pytest.raises(ValueError, match="safety limit"):
        parse_uploaded_email("huge.eml", b"A" * (MAX_UPLOAD_BYTES + 1))

    parsed = parse_uploaded_email("weird.eml", b"\xff\xfe\x00not valid headers")
    assert parsed.source_filename == "weird.eml"


def test_parse_valid_eml_sample_safely() -> None:
    sample_path = (
        Path(__file__).resolve().parent.parent
        / "data"
        / "samples"
        / "fictional_phishing_sample.eml"
    )
    parsed = parse_uploaded_email(sample_path.name, sample_path.read_bytes())
    assert "paypal-verify-security.invalid" in parsed.sender
    assert "mail-recovery-center.invalid" in parsed.reply_to
    assert "URGENT" in parsed.subject
    assert "Authentication-Results" in parsed.raw_headers


def test_text_preprocessing_strips_html_and_scripts() -> None:
    raw = "<script>alert('xss')</script><p>Click https://evil.test for $5000!</p>"
    cleaned = clean_email_text(raw)
    assert "script" not in cleaned
    assert "alert" not in cleaned
    assert "urltoken" in cleaned
    assert "moneytoken" in cleaned


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (-5, "Low Risk"),
        (0, "Low Risk"),
        (29, "Low Risk"),
        (30, "Suspicious"),
        (59, "Suspicious"),
        (60, "High Risk"),
        (100, "High Risk"),
        (140, "High Risk"),
    ],
)
def test_risk_score_boundaries(score: int, expected: str) -> None:
    assert classify_risk_score(score) == expected


def test_model_integrity_verification_rejects_tampering(tmp_path: Path) -> None:
    fake_model = tmp_path / "phishguard_model.joblib"
    fake_model.write_bytes(b"untrusted payload")
    fake_sha = tmp_path / "phishguard_model.sha256"
    fake_sha.write_text("0" * 64 + "  phishguard_model.joblib\n", encoding="utf-8")

    with pytest.raises(ModelIntegrityError, match="checksum verification failed"):
        PhishingPredictor(models_dir=tmp_path)


def test_database_crud_search_filter_stats_and_csv(tmp_path: Path) -> None:
    db = ScanHistoryDB(db_path=tmp_path / "test_history.db")
    assert db.get_dashboard_stats()["total_scans"] == 0

    db.save_scan(
        scan_id="PG-20261228-AAA111",
        scanned_at_utc="2026-12-28T10:00:00+00:00",
        scan_type="Email Scan",
        risk_score=88,
        heuristic_score=82,
        ml_probability=0.94,
        classification="High Risk",
        indicators=["Urgent or Threatening Language", "OTP / MFA Code Request"],
        target_summary="Domain: fake-bank.invalid",
    )
    db.save_scan(
        scan_id="PG-20261228-BBB222",
        scanned_at_utc="2026-12-28T10:05:00+00:00",
        scan_type="Email Scan",
        risk_score=10,
        heuristic_score=0,
        ml_probability=0.05,
        classification="Low Risk",
        indicators=[],
        target_summary="Domain: university.example.edu",
    )

    high_only = db.get_scans(risk_filter="High Risk")
    assert len(high_only) == 1
    assert high_only[0]["scan_id"] == "PG-20261228-AAA111"

    sqli_attempt = db.get_scans(search_query="' OR '1'='1")
    assert len(sqli_attempt) == 0

    stats = db.get_dashboard_stats()
    assert stats["total_emails_analyzed"] == 2
    assert stats["high_risk_count"] == 1
    assert stats["low_risk_count"] == 1
    assert stats["phishing_detection_rate"] == 50.0

    csv_text = export_scans_to_csv(db.get_scans())
    assert "PG-20261228-AAA111" in csv_text
    assert "OTP / MFA Code Request" in csv_text

    formula_csv = export_scans_to_csv(
        [
            {
                "scan_id": "PG-CSV-1",
                "scanned_at_utc": "2026-12-28T10:10:00+00:00",
                "scan_type": "Email Scan",
                "classification": "Suspicious",
                "risk_score": 40,
                "heuristic_score": 40,
                "ml_probability": 0.4,
                "indicator_count": 1,
                "indicators": ["=CMD('calc')"],
                "target_summary": "+SUM(A1:A2)",
            }
        ]
    )
    assert "'=CMD('calc')" in formula_csv
    assert "'+SUM(A1:A2)" in formula_csv

    assert db.delete_scan("PG-20261228-AAA111") is True
    assert len(db.get_scans()) == 1

    cleared = db.clear_all_scans()
    assert cleared == 1
    assert db.get_dashboard_stats()["total_scans"] == 0


def test_report_generation_pdf_and_html_exclude_sensitive_body(
    predictor: PhishingPredictor,
) -> None:
    secret_body = "URGENT verify your password now! SECRET_TOKEN_DO_NOT_LEAK_9911"
    result = evaluate_email(
        sender="alerts@fake-bank.xyz",
        subject="Action Required: Verify Password",
        body=secret_body,
        predictor=predictor,
    )

    pdf_bytes = generate_pdf_report(result)
    assert pdf_bytes.startswith(b"%PDF-1.4")
    assert b"%%EOF" in pdf_bytes
    assert b"SECRET_TOKEN_DO_NOT_LEAK_9911" not in pdf_bytes

    html_report = generate_html_report(result)
    assert result.report_id in html_report
    assert "SECRET_TOKEN_DO_NOT_LEAK_9911" not in html_report
    assert "<script>" not in html_report

    url_res = analyze_url("http://198.51.100.42/login")
    url_pdf = generate_url_pdf_report(url_res, "PG-URL-TEST01", "2026-12-28T10:00:00+00:00")
    assert url_pdf.startswith(b"%PDF-1.4")
    assert b"%%EOF" in url_pdf

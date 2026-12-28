# 📘 How PhishGuard Works — Beginner-Friendly Architecture & Code Walkthrough

This guide explains every major component of **PhishGuard** in plain, practical language so you can walk an interviewer through the codebase confidently from end to end.

---

## 1. Big Picture: Why Two Detection Engines?

PhishGuard uses a **hybrid defense-in-depth design** combining two independent engines:

1. **Machine Learning Engine (`src/preprocessing.py`, `src/train_model.py`, `src/predictor.py`)**
   - Reads the *language and writing style* of the email (word frequencies and 2-word phrases) and estimates a **Phishing Probability (0%–100%)**.
   - Great at recognizing subtle phishing phrasing even when no obvious keywords or bad links appear.
2. **Rule-Based Cybersecurity Engine (`src/email_analyzer.py`, `src/url_analyzer.py`, `src/header_analyzer.py`)**
   - Checks concrete *technical and social-engineering evidence* (urgent threats, OTP/password asks, brand impersonation, Reply-To mismatch, SPF/DKIM/DMARC failures, IP-based URLs, Punycode, risky attachments) and calculates an explainable **Heuristic Risk Score (0–100)**.
   - Great at catching zero-day lures, very short emails, and technical spoofing anomalies that bag-of-words ML might miss.

By showing **both scores side by side** and combining them transparently in `src/risk_engine.py`, an analyst always sees *why* an email was flagged—never just a mystery number.

---

## 2. Module-by-Module Breakdown

### `src/preprocessing.py` — Safe Text Normalization
- Takes raw subject + body text, caps length at 100,000 characters, strips `<script>`/`<style>` blocks and HTML tags safely (without ever rendering HTML), and replaces variable values like URLs, emails, IPv4 addresses, currency amounts, and long IDs with semantic tokens (`urltoken`, `emailtoken`, `ipaddrtoken`, `moneytoken`, `numtoken`).

### `src/train_model.py` — Leak-Free ML Training Pipeline
1. Loads `data/Phishing_Email.csv` (`18,650` rows).
2. Drops missing or `"empty"` rows (`552` dropped) and normalizes text.
3. Removes exact duplicate emails (`691`) **before** splitting into train and test (preventing data leakage).
4. Stratified 80/20 split (`13,920` train / `3,480` untouched test, `random_state=42`).
5. Fits `TfidfVectorizer` inside a scikit-learn `Pipeline` strictly on training folds during 5-fold cross-validation.
6. Compares **Logistic Regression** (`class_weight="balanced"`) vs. **Multinomial Naive Bayes**, selecting the best model using CV (`55% Recall + 45% F1`).
7. Evaluates on the untouched test split (`98.19%` accuracy, `97.98%` recall, `97.57%` F1, `0.9972` ROC-AUC), saves `models/phishguard_model.joblib`, computes its **SHA-256 hash** into `models/phishguard_model.sha256`, and exports metrics to `models/model_metrics.json`.

### `src/predictor.py` — Integrity-Verified Model Loader & Local Explainer
- Recomputes the SHA-256 hash of `phishguard_model.joblib` before calling `joblib.load` and rejects tampered/unverified artifacts with `ModelIntegrityError`.
- Computes per-email feature contributions so the UI shows which words inside *that* email pushed the probability toward Phishing or Legitimate.

### `src/url_analyzer.py` — Purely Offline Structural URL Inspection
- Never makes network requests or resolves DNS; defangs URLs (`http://evil.com` → `hxxp://evil[.]com`).
- Checks 13 structural rules: IP host, Punycode/homograph, `@` authority trick, brand impersonation/typosquatting, URL shorteners, unencrypted HTTP, excessive subdomains, long URLs, high-abuse TLDs, sensitive lure keywords in host, suspicious encoding, excessive hyphens, and non-standard ports.

### `src/header_analyzer.py` — RFC 5322 Header & Authentication Inspector
- Parses `From`, `Reply-To`, `Return-Path`, `Message-ID`, and `Authentication-Results` (`SPF`, `DKIM`, `DMARC`).
- Explicitly labels missing headers as `Missing / Unverified` and never assumes missing headers passed.

### `src/email_analyzer.py` — Safe `.eml`/`.txt` Parser & Rule-Based Engine
- Enforces `.eml`/`.txt` allowlist and 5 MB limit; reads attachment filenames purely as metadata strings without executing files.
- Evaluates configurable weighted rules capped at `100`.

### `src/risk_engine.py`, `src/database.py`, `src/report_generator.py`
- Combines ML + heuristics into transparent `0–29` (`Low Risk`), `30–59` (`Suspicious`), `60–100` (`High Risk`) bands.
- Uses strictly parameterized SQLite queries (`?`), neutralizes CSV formula injection (CWE-1236), and generates zero-dependency privacy-safe PDF 1.4 and escaped printable HTML reports excluding raw email bodies by default.

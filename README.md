# 🛡️ PhishGuard — Intelligent Phishing Email Detection System

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-06B6D4?logo=python&logoColor=white)](https://www.python.org/)
[![Streamlit](https://img.shields.io/badge/UI-Streamlit-14B8A6?logo=streamlit&logoColor=white)](https://streamlit.io/)
[![scikit-learn](https://img.shields.io/badge/ML-scikit--learn-F59E0B?logo=scikit-learn&logoColor=white)](https://scikit-learn.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-10B981)](LICENSE)

**PhishGuard** is an open-source, privacy-first, defensive cybersecurity web application that detects and explains potential phishing emails by combining **supervised machine learning (TF-IDF + Logistic Regression / Multinomial Naive Bayes)** with an **explainable rule-based cybersecurity engine**, **offline structural URL analysis**, and **RFC 5322 email header authentication inspection (SPF, DKIM, DMARC)**.

Rather than outputting an opaque "Phishing / Safe" label, PhishGuard shows **why** an email or URL appears suspicious, keeps statistical ML probabilities clearly separate from heuristic risk scores, and runs 100% locally with zero paid APIs or external data transmission.

---

## 🎯 Project Objectives

1. **Explainable Phishing Detection:** Combine NLP text classification with transparent, weighted cybersecurity heuristics so analysts and learners understand the concrete evidence behind every alert.
2. **Defense-in-Depth Inspection:** Inspect email body text, sender vs. Reply-To mismatches, SPF/DKIM/DMARC authentication headers, risky attachment file types, and embedded URLs offline.
3. **Methodological ML Rigor:** Prevent data leakage by deduplicating emails before splitting and fitting TF-IDF strictly inside cross-validation and training folds, prioritizing phishing recall while controlling false positives.
4. **Security & Privacy by Design:** Never visit suspicious links, execute uploaded attachments, load remote HTML content, transmit private emails externally, or deserialize unverified serialized models.

---

## ✨ Key Features

- **📊 Overview Dashboard:** Live threat telemetry computed strictly from local SQLite scan records (KPI cards, classification donut chart, threat indicator breakdown, most frequent warning signs, recent scans, and an honest empty state when no scans exist).
- **📧 Email Scanner:** Manual email entry, safe `.eml`/`.txt` file upload (size/extension validated, attachments never executed), built-in fictional sample emails, separate ML probability & heuristic risk score cards, per-email influential TF-IDF term breakdown, header inspection, and one-click downloadable **PDF** and **printable HTML** reports.
- **🔗 Offline URL Analyzer:** Static structural analysis checking IP hosts, Punycode/homographs, brand impersonation, `@` authority obfuscation, URL shorteners, unencrypted HTTP, excessive subdomains, long URLs, high-abuse TLDs, and non-standard ports—rendered exclusively as non-clickable defanged text (`hxxp://...[.]...`).
- **📨 Email Header Analyzer:** Extracts `From`, `Reply-To`, `Return-Path`, `Message-ID`, and `Authentication-Results` (`SPF`, `DKIM`, `DMARC`), explaining failures in plain English and explicitly reporting missing headers as `Missing / Unverified`.
- **🗂️ Local Scan History (Optional):** Privacy-preserving SQLite storage (omits full email bodies and credentials by default) with search, risk/type filtering, individual deletion, clear-all confirmation, formula-safe CSV export, and an opt-out toggle.
- **🤖 Model Performance Dashboard:** Real calculated evaluation metrics, interactive Confusion Matrix heatmap, ROC curve comparison, 5-fold CV vs. untouched test comparison, dataset split breakdown, and most influential TF-IDF features.
- **🎓 Security Awareness Hub:** Beginner-friendly guide covering phishing, spear phishing, whaling, smishing, vishing, BEC, red flags, incident response, and annotated fictional suspicious vs. legitimate examples.

---

## 🛠️ Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Web Application & UI** | Python 3, Streamlit, Custom Dark CSS, Plotly |
| **Machine Learning & NLP** | scikit-learn (TF-IDF, Logistic Regression, Multinomial Naive Bayes), Pandas, NumPy, Joblib |
| **Cybersecurity Analysis** | Python `email` (RFC 5322), `urllib.parse`, `ipaddress`, Regular Expressions (`re`), SHA-256 verification (`hashlib`) |
| **Storage & Reporting** | SQLite (`sqlite3`, parameterized queries), Pure-Python PDF 1.4 Generator, Escaped Printable HTML, CSV |
| **Testing & Version Control** | Pytest (30 automated tests), Git & GitHub |

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    User["User (Web Browser)"] --> UI["Streamlit Dark Dashboard (app.py + pages/)"]

    UI --> EmailMod["Email Scanner & Safe .eml/.txt Parser (src/email_analyzer.py)"]
    UI --> UrlMod["Offline URL Analyzer (src/url_analyzer.py)"]
    UI --> HistMod["Scan History & Dashboard Stats (src/database.py)"]
    UI --> PerfMod["Model Performance View (models/model_metrics.json)"]

    EmailMod --> HeaderMod["RFC 5322 Header & SPF/DKIM/DMARC Analyzer (src/header_analyzer.py)"]
    EmailMod --> UrlMod
    EmailMod --> Preproc["Text Cleaning & Normalization (src/preprocessing.py)"]
    Preproc --> Predictor["Verified ML Predictor (src/predictor.py)"]
    ModelFile["models/phishguard_model.joblib + .sha256"] -->|SHA-256 Verified Load| Predictor

    EmailMod --> RiskEngine["Unified Risk Engine (src/risk_engine.py)"]
    HeaderMod --> RiskEngine
    UrlMod --> RiskEngine
    Predictor --> RiskEngine

    RiskEngine --> ReportGen["Privacy-Safe PDF / HTML Report Generator (src/report_generator.py)"]
    RiskEngine -->|"Non-Sensitive Metadata Only (Opt-In)"| SQLite[("Local SQLite: data/scan_history.db")]
    SQLite --> HistMod
```

---

## 🤖 Machine Learning Workflow

```mermaid
flowchart LR
    A["Load CSV Dataset (18,650 rows)"] --> B["Drop Missing/Empty (552) & Clean Text"]
    B --> C["Deduplicate Pre-Split (691 removed -> 17,400)"]
    C --> D["Stratified 80/20 Split (seed=42)"]
    D --> E["Training Split (13,920)"]
    D --> F["Untouched Test Split (3,480)"]
    E --> G["5-Fold Stratified CV (TF-IDF fit per fold only)"]
    G --> H["Compare Logistic Regression vs Multinomial NB"]
    H --> I["Select Best Model (55% Recall + 45% F1)"]
    I --> J["Evaluate on Untouched Test Split"]
    J --> K["Save Joblib Pipeline + SHA-256 + model_metrics.json"]
```

### Dataset Source, License & Redistribution

- **Dataset:** [`zefang-liu/phishing-email-dataset`](https://huggingface.co/datasets/zefang-liu/phishing-email-dataset) (`Phishing_Email.csv`)
- **License:** GNU Lesser General Public License v3.0 (`LGPL-3.0`)
- **Citation:** Zefang Liu, *Phishing Email Dataset*, Hugging Face Datasets, available at `https://huggingface.co/datasets/zefang-liu/phishing-email-dataset`.
- **Redistribution Policy:** The raw 50 MB CSV (`data/Phishing_Email.csv`) is excluded via `.gitignore` so users download it directly from Hugging Face under its `LGPL-3.0` license. The compact trained artifact (`models/phishguard_model.joblib`, ~383 KB) contains only learned TF-IDF feature weights and linear coefficients (no raw emails or PII) and is accompanied by [models/LICENSE_AND_PROVENANCE.md](models/LICENSE_AND_PROVENANCE.md) and `models/phishguard_model.sha256`.
- **Preprocessing Summary:**
  - Raw rows: `18,650`
  - Missing / empty rows dropped: `552`
  - Duplicate cleaned emails removed prior to splitting: `691`
  - Final deduplicated dataset: `17,400` (`10,957` legitimate, `6,443` phishing — `37.03%` phishing)
  - Stratified split (`random_state=42`): `13,920` training samples (`80%`), `3,480` untouched test samples (`20%`)

---

## 📊 Actual Model Evaluation Results

All metrics below were calculated directly by `src/train_model.py` using a leak-free scikit-learn `Pipeline` (TF-IDF unigrams + bigrams, 20,000 max features, fitted strictly inside training folds).

### 5-Fold Stratified Cross-Validation (Training Split, n = 13,920)

| Model | CV Accuracy | CV Precision | CV Recall (Phishing) | CV F1-Score | CV ROC-AUC |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Logistic Regression (Selected)** | **98.20%** | 97.03% | **98.16% ± 0.28%** | **97.59% ± 0.22%** | **0.9975** |
| Multinomial Naive Bayes | 97.31% | **98.07%** | 94.61% ± 0.57% | 96.31% ± 0.32% | 0.9970 |

### Untouched Test Set Evaluation (n = 3,480: 2,191 Legitimate, 1,289 Phishing)

| Model | Accuracy | Precision | Recall (Phishing) | F1-Score | ROC-AUC | TN / FP / FN / TP |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Logistic Regression (Selected)** | **98.19%** | 97.15% | **97.98%** | **97.57%** | **0.9972** | `2154 / 37 / 26 / 1263` |
| Multinomial Naive Bayes | 97.27% | **98.22%** | 94.34% | 96.24% | 0.9961 | `2169 / 22 / 73 / 1216` |

**Why Logistic Regression was selected:** In phishing defense, missing a phishing email (*False Negative*) carries higher risk than flagging a benign email for review (*False Positive*). Logistic Regression (`class_weight="balanced"`) reduced missed phishing emails from **73** down to **26** (`97.98%` recall) while maintaining strong precision (`97.15%`) and overall F1-score (`97.57%`).

---

## 📸 Application Screenshots

### Overview Dashboard
![Overview Dashboard](assets/screenshots/overview_dashboard.png)

### Email Scanner (High-Risk Analysis)
![Email Scanner](assets/screenshots/email_scanner.png)

### Offline URL Analyzer
![URL Analyzer](assets/screenshots/url_analyzer.png)

### Model Performance Dashboard
![Model Performance](assets/screenshots/model_performance.png)

### About PhishGuard & Risk Methodology
![About PhishGuard](assets/screenshots/about_phishguard.png)

---

## 📐 Risk Scoring Methodology

PhishGuard keeps the **Machine Learning Phishing Probability (0–100%)** and the **Rule-Based Heuristic Risk Score (0–100)** strictly separated on screen and in exported reports:

- **0 – 29 (`Low Risk`):** Few or no phishing indicators detected.
- **30 – 59 (`Suspicious`):** Notable anomalies detected; verify out-of-band before acting.
- **60 – 100 (`High Risk`):** Strong social engineering, impersonation, URL, header, or ML signals detected.

> **Important:** No single indicator—and neither ML probability nor heuristic score—guarantees that an email is safe or malicious.

---

## 🚀 Installation & Running Locally (macOS & Windows)

### 1. Clone the Repository

```bash
git clone https://github.com/<your-username>/PhishGuard.git
cd PhishGuard
```

### 2. Create & Activate a Virtual Environment

**macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Run the Application

A pre-trained, SHA-256 verified model (`models/phishguard_model.joblib`) and its metrics (`models/model_metrics.json`) are ready to use:

```bash
streamlit run app.py
```

Open `http://localhost:8501` in your browser.

### 5. Retrain the Machine Learning Model (Optional)

Because the raw 50 MB CSV is excluded from Git via `.gitignore`, download it first if you wish to reproduce training locally:

```bash
curl -L -o data/Phishing_Email.csv https://huggingface.co/datasets/zefang-liu/phishing-email-dataset/resolve/58597b0594a380409a81e7f7537da30a666577b1/Phishing_Email.csv
python -m src.train_model
```

### 6. Run Automated Tests

```bash
pytest -v
```

---

## ☁️ Deployment (Streamlit Community Cloud)

See [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) for step-by-step instructions to publish on GitHub and deploy for free on Streamlit Community Cloud.

---

## 🔒 Security & Privacy Considerations

- **Offline-Only Execution:** Private emails and URLs are processed locally and never transmitted to third-party APIs.
- **No Active Link Visiting or Rendering:** Suspicious URLs are analyzed statically and displayed as defanged non-clickable text; HTML bodies have tags and `<script>` blocks stripped safely.
- **Safe File Upload Parsing:** `.eml` and `.txt` uploads enforce strict extension allowlists and a 5 MB limit; attachments are extracted as metadata names only and never executed.
- **Model Integrity Checking:** `PhishingPredictor` verifies `models/phishguard_model.joblib` against `models/phishguard_model.sha256` before calling `joblib.load`.
- **Privacy-Safe Persistence & Exports:** Parameterized SQLite queries prevent SQL injection; CSV exports neutralize spreadsheet formula injection (CWE-1236); scan history and PDF/HTML reports omit raw email bodies and credentials by default.

---

## ⚠️ Known Limitations & Future Improvements

**Known Limitations:**
- Educational defensive tool—not a replacement for enterprise Secure Email Gateways (SEGs) or SOC platforms.
- Static offline URL analysis does not follow redirects, inspect live DOM content, or query WHOIS/domain age.
- Historical English dataset may exhibit drift against newly crafted multilingual or LLM-generated phishing lures.
- Compromised legitimate accounts can pass SPF, DKIM, and DMARC while sending malicious messages.

**Planned Improvements:**
- Multi-language phishing corpora and optional transformer embeddings.
- HTML anchor display-text vs. actual `href` mismatch diffing for `.eml` files.
- Configurable custom rule weight profiles inside the UI.

---

## 📚 Additional Documentation

- [`docs/HOW_IT_WORKS.md`](docs/HOW_IT_WORKS.md) — Beginner-friendly explanation of every module and design choice.
- [`docs/INTERVIEW_AND_CAREER_KIT.md`](docs/INTERVIEW_AND_CAREER_KIT.md) — Internship interview Q&A, CV bullet points, and LinkedIn announcement.
- [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) — GitHub & free Streamlit Community Cloud deployment guide.

---

## 📄 License

This project is licensed under the [MIT License](LICENSE). The training dataset (`zefang-liu/phishing-email-dataset`) is governed separately by its upstream `LGPL-3.0` license (see [models/LICENSE_AND_PROVENANCE.md](models/LICENSE_AND_PROVENANCE.md)).

---

## 👩‍💻 Author

**Khadija Khalid Lakdawala**  
BSc Cyber Security Student  
University of Doha for Science and Technology, Qatar

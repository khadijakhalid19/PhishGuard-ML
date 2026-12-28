# 🎯 PhishGuard — Internship Interview Prep & Career Kit

Prepared for **Khadija Khalid Lakdawala** (BSc Cyber Security Student, University of Doha for Science and Technology, Qatar).

---

## Part 1: Cybersecurity & Machine Learning Interview Q&A

### 1. Walk me through PhishGuard in 60 seconds.
> "PhishGuard is an open-source, offline phishing email detection and analysis platform I built in Python and Streamlit. Instead of relying solely on a black-box classifier, it combines a TF-IDF + Logistic Regression NLP pipeline with an independent, explainable rule-based cybersecurity engine, an offline structural URL analyzer, and an RFC 5322 email header inspector for SPF, DKIM, and DMARC. For every email, it keeps the ML phishing probability separate from the 0–100 heuristic risk score, explains the exact warning signs detected, and generates privacy-safe PDF reports without ever sending private emails to external APIs or visiting suspicious links."

### 2. Why did you combine Machine Learning with a Rule-Based Engine instead of using only ML?
> "Each approach covers the other's blind spots. TF-IDF + Logistic Regression excels at spotting linguistic patterns across thousands of historical phishing emails, even when no obvious keywords exist. However, pure text ML struggles on very short emails, brand-new social engineering pretexts, or technical spoofing like a `Reply-To` domain mismatch, failing DMARC headers, or a Punycode URL. Pairing both engines gives defense-in-depth AND explainability—analysts can see both the statistical text probability and the concrete technical evidence."

### 3. How did you prevent data leakage in your ML pipeline?
> "I enforced three strict anti-leakage controls:
> 1. **Pre-split deduplication:** I cleaned and removed 691 duplicate emails *before* splitting so identical emails could never appear in both training and test sets.
> 2. **Pipeline-scoped TF-IDF:** I placed `TfidfVectorizer` inside a scikit-learn `Pipeline`, so vocabulary and inverse-document-frequency weights were learned strictly on each training fold during 5-fold cross-validation—never seeing validation or test data.
> 3. **Untouched test set:** Model comparison and selection happened strictly on 5-fold CV over the 13,920 training samples; the 3,480-sample test split was held untouched for final reporting."

### 4. Why did you choose Logistic Regression over Multinomial Naive Bayes?
> "On 5-fold cross-validation and the untouched test set, Multinomial Naive Bayes had slightly higher precision (98.22% vs. 97.15%), meaning slightly fewer false positives, but lower phishing recall (94.34% vs. 97.98% — missing 73 phishing emails vs. only 26). In cybersecurity, a **False Negative** (letting a phishing email reach a user's inbox) is usually much costlier than a **False Positive** (flagging a legitimate email for review). Using `class_weight='balanced'`, Logistic Regression gave substantially stronger phishing recall (97.98%) and F1-score (97.57%) with an ROC-AUC of 0.9972—and its linear weights make per-email feature explanations straightforward."

### 5. What security and privacy safeguards did you build into the application itself?
> "I treated PhishGuard itself as an attack surface:
> - **Deserialization safety:** Joblib relies on `pickle`, which is unsafe on untrusted files, so `PhishingPredictor` verifies the model's SHA-256 checksum before calling `joblib.load`.
> - **Offline & defanged URLs:** The URL analyzer never makes network requests and renders links as non-clickable defanged text (`hxxp://...[.]...`).
> - **Safe file uploads:** `.eml`/`.txt` uploads enforce extension allowlists and a 5 MB cap, strip HTML/scripts safely, and read attachment filenames as metadata only without executing anything.
> - **SQL injection, CSV injection & privacy:** SQLite queries are strictly parameterized, CSV exports neutralize formula injection (CWE-1236), and both local scan history and exported PDF/HTML reports omit raw email bodies and credentials by default."

### 6. Can an email pass SPF, DKIM, and DMARC and still be phishing?
> "Yes—absolutely. SPF, DKIM, and DMARC verify domain authorization and message integrity, not sender intent. If an attacker compromises a legitimate corporate or university email account—or registers a lookalike domain like `paypa1-support.xyz` and configures valid SPF/DKIM/DMARC records for their own malicious domain—all three checks will return `pass`. That is why PhishGuard explicitly reminds users that passing headers or low scores never guarantee safety."

---

## Part 2: Three Concise, Truthful CV Bullet Points

- **PhishGuard — Intelligent Phishing Email Detection System (Python, scikit-learn, Streamlit, SQLite):** Engineered a full-stack, offline defensive web application combining a leak-free TF-IDF + Logistic Regression NLP classifier (**98.19% accuracy**, **97.98% phishing recall**, **0.9972 ROC-AUC** on 3,480 untouched test emails) with an explainable rule-based cybersecurity engine across 7 interactive dashboard views.
- Built offline threat-analysis modules for RFC 5322 email header inspection (SPF, DKIM, DMARC alignment and `Reply-To` mismatch detection), safe `.eml`/`.txt` parsing, and 13 structural URL phishing checks (IP hosts, Punycode/homographs, brand impersonation, shorteners) rendered strictly as defanged non-clickable text.
- Implemented secure engineering practices including SHA-256 model integrity verification prior to Joblib deserialization, parameterized SQLite scan history omitting sensitive email bodies, CSV formula-injection neutralization (CWE-1236), privacy-safe PDF/HTML security report generation, and 30 automated `pytest` unit and security tests.

---

## Part 3: Professional LinkedIn Project Announcement

> 🛡️ Excited to share my latest cybersecurity portfolio project: **PhishGuard — Intelligent Phishing Email Detection System**!
>
> As a third-year BSc Cyber Security student at the **University of Doha for Science and Technology**, I wanted to go beyond a black-box spam classifier and build an explainable, privacy-first defensive tool that shows *why* an email or URL looks suspicious.
>
> **What PhishGuard does:**
> 🔹 **Dual-Engine Detection:** Pairs a supervised Machine Learning pipeline (TF-IDF + Logistic Regression, evaluated against Multinomial Naive Bayes via 5-fold cross-validation on 17,400 deduplicated emails — achieving **98.19% accuracy**, **97.98% phishing recall**, and **0.9972 ROC-AUC** on an untouched test split) with an independent, explainable **Rule-Based Cybersecurity Engine**.
> 🔹 **Offline URL & Header Forensics:** Inspects suspicious links statically (IP hosts, Punycode lookalikes, brand impersonation, URL shorteners, excessive subdomains) rendered as non-clickable defanged text, and parses RFC 5322 email headers for `From`/`Reply-To` mismatches and **SPF, DKIM, and DMARC** status without assuming missing headers are valid.
> 🔹 **Security & Privacy by Design:** Runs 100% locally with zero external API calls, safely parses `.eml`/`.txt` files without executing attachments, verifies the serialized Joblib model with a **SHA-256 integrity hash** before loading, stores only non-sensitive metadata in parameterized SQLite, and exports privacy-safe **PDF & printable HTML reports**.
> 🔹 **Tested & Documented:** Backed by 30 automated `pytest` tests, an interactive Model Performance dashboard, and a Security Awareness hub.
>
> I'd love feedback from fellow students, SOC analysts, and cybersecurity engineers—and I am actively looking for **Cybersecurity Internship** opportunities!
>
> 🔗 GitHub Repository: `[Add your GitHub repo link here]`
>
> #CyberSecurity #PhishingDetection #MachineLearning #BlueTeam #SOC #Python #Streamlit #InfoSec #UDST #CyberSecurityStudent #PortfolioProject

# ☁️ Deployment & GitHub Publishing Guide

This guide walks you through publishing **PhishGuard** using **GitHub Desktop** (or CLI) and deploying it for free on **Streamlit Community Cloud**.

---

## 1. Publishing with GitHub Desktop

1. Open **GitHub Desktop**.
2. Go to **File → Add Local Repository...**
3. Choose your local PhishGuard folder (e.g., `<path-to-your>/PhishGuard`).
4. Review the **History** tab to confirm your initial commit contains only clean project files (no `.db`, no `Phishing_Email.csv`, no secrets).
5. Click **Publish repository** in the top bar, pick your repository name (`PhishGuard`), choose Public or Private, and publish!

---

## 2. Deploy for Free on Streamlit Community Cloud

1. Go to [share.streamlit.io](https://share.streamlit.io/) and sign in with GitHub.
2. Click **Create app → Yup, I have an app**.
3. Select:
   - **Repository:** `<your-username>/PhishGuard`
   - **Branch:** `main`
   - **Main file path:** `app.py`
   - **Python version (Advanced settings):** `3.11` or `3.12`
4. Click **Deploy!**

---

## 3. Updating Your Deployed Application

1. Make changes locally and verify tests pass:
   ```bash
   pytest -v
   ```
2. Commit and push via **GitHub Desktop** (or `git commit && git push`).
3. Streamlit Community Cloud redeploys automatically within ~1–2 minutes.

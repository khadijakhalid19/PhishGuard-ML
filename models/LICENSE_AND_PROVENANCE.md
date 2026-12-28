# Model Artifact Provenance & License Notice

## Trained Model Artifact

- **File:** `phishguard_model.joblib` (TF-IDF Vectorizer + Logistic Regression classifier)
- **Integrity File:** `phishguard_model.sha256`
- **Evaluation Record:** `model_metrics.json`
- **Training Script:** `src/train_model.py` (MIT License)

## Training Dataset Attribution & Redistribution

`phishguard_model.joblib` was trained on the publicly available **`zefang-liu/phishing-email-dataset`** hosted on Hugging Face:

- **Source:** `https://huggingface.co/datasets/zefang-liu/phishing-email-dataset`
- **Upstream License:** GNU Lesser General Public License v3.0 (`LGPL-3.0`)
- **Raw Dataset Policy:** The raw 50 MB CSV (`data/Phishing_Email.csv`) is intentionally **excluded from this Git repository** via `.gitignore` to keep the repository lightweight and ensure users retrieve the upstream dataset directly under its `LGPL-3.0` terms.
- **Model Redistribution Notice:** `LGPL-3.0` permits redistribution with proper attribution and license notice. The serialized model contains only learned TF-IDF vocabulary weights and linear Logistic Regression coefficients—it does **not** contain raw email texts, sender addresses, or personal data. To reproduce or replace the model from scratch at any time, run:

```bash
python -m src.train_model --dataset path/to/Phishing_Email.csv
```

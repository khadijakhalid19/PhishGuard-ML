"""Model Performance Dashboard for PhishGuard."""

from __future__ import annotations

import html
from typing import Any

import plotly.graph_objects as go
import streamlit as st

from src.ui_theme import (
    COLORS,
    apply_dark_plotly_layout,
    render_html,
    render_kpi_card,
    render_page_header,
)


def render_model_performance_page(metrics: dict[str, Any] | None) -> None:
    render_page_header(
        "Machine Learning Model Performance",
        "Verified evaluation metrics computed on a leak-free, deduplicated, untouched test split.",
    )

    if not metrics:
        st.error(
            "Model evaluation metrics (`models/model_metrics.json`) were not found. "
            "Run `python -m src.train_model` to train and evaluate the models."
        )
        return

    if metrics.get("is_synthetic_dataset"):
        st.warning(
            "⚠️ **Synthetic Testing Mode:** The loaded model was trained on a small synthetic testing "
            "dataset and MUST NOT be treated as evidence of real-world phishing detection accuracy."
        )

    selected_name = metrics["selected_model"]
    sel = metrics["selected_test_metrics"]
    ds_stats = metrics["dataset_stats"]
    ds_meta = metrics["dataset_metadata"]

    render_html(
        f"""
        <div class="pg-card" style="border-left: 4px solid #06B6D4;">
            <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px;">
                <div>
                    <div style="font-size:0.78rem; text-transform:uppercase; letter-spacing:0.06em; color:#22D3EE; font-weight:700;">
                        Selected Production Pipeline
                    </div>
                    <div style="font-size:1.25rem; font-weight:800; color:#F8FAFC; margin-top:2px;">
                        TF-IDF (1–2 n-grams, {metrics.get('vocabulary_size', 0):,} features) + {html.escape(selected_name)}
                    </div>
                    <div style="color:#94A3B8; font-size:0.84rem; margin-top:4px;">
                        {html.escape(metrics.get('selection_criterion', ''))}
                    </div>
                </div>
                <span class="pg-badge pg-badge-cyan">Random Seed: {metrics.get('random_seed', 42)}</span>
            </div>
        </div>
        """
    )

    m1, m2, m3, m4, m5 = st.columns(5)
    with m1:
        render_kpi_card("Accuracy", f"{sel['accuracy'] * 100:.2f}%", "Overall correct classifications", COLORS["accent_cyan"])
    with m2:
        render_kpi_card("Precision", f"{sel['precision'] * 100:.2f}%", "Flagged emails truly phishing", COLORS["accent_teal"])
    with m3:
        render_kpi_card("Recall (Phishing)", f"{sel['recall'] * 100:.2f}%", "Actual phishing caught", COLORS["low_risk"])
    with m4:
        render_kpi_card("F1-Score", f"{sel['f1_score'] * 100:.2f}%", "Precision / Recall balance", "#38BDF8")
    with m5:
        render_kpi_card("ROC-AUC", f"{sel['roc_auc']:.4f}", "Threshold-independent ranking", "#A78BFA")

    with st.expander("📘 What do these metrics mean for phishing detection?", expanded=False):
        st.markdown(
            """
            - **Recall (Sensitivity — Prioritized in Security):** Out of all real phishing emails in the test set, what percentage did PhishGuard successfully catch? Missing a phishing email (*False Negative*) can lead to account compromise or ransomware, so high recall is critical.
            - **Precision:** Out of all emails PhishGuard flagged as phishing, what percentage were genuinely phishing? Low precision causes *False Positives* (blocking legitimate emails and creating alert fatigue).
            - **F1-Score:** The harmonic mean of Precision and Recall, ensuring we do not achieve high recall simply by flagging every email as phishing.
            - **Accuracy:** Total percentage of correct predictions across both legitimate and phishing classes.
            - **ROC-AUC:** Measures how well the model ranks phishing emails above legitimate ones across all possible probability thresholds (1.0 is perfect; 0.5 is random guessing).
            """
        )

    st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)

    c1, c2 = st.columns(2)

    with c1:
        st.markdown(f'<div class="pg-card-title">🧩 Confusion Matrix — {html.escape(selected_name)} (Untouched Test Set, n={ds_stats["test_size"]:,})</div>', unsafe_allow_html=True)
        cm = sel["confusion_matrix"]
        tn, fp = cm[0][0], cm[0][1]
        fn, tp = cm[1][0], cm[1][1]
        annotations = [
            [f"TN: {tn:,}\n(Safe -> Safe)", f"FP: {fp:,}\n(Safe -> Phish)"],
            [f"FN: {fn:,}\n(Phish -> Safe)", f"TP: {tp:,}\n(Phish -> Phish)"],
        ]
        fig_cm = go.Figure(
            go.Heatmap(
                z=cm,
                x=["Predicted Legitimate", "Predicted Phishing"],
                y=["Actual Legitimate", "Actual Phishing"],
                text=annotations,
                texttemplate="%{text}",
                textfont={"size": 13, "color": "#F8FAFC"},
                colorscale=[[0, "#0D1527"], [0.5, "#0E7490"], [1, "#06B6D4"]],
                showscale=False,
            )
        )
        apply_dark_plotly_layout(fig_cm, height=340)
        fig_cm.update_yaxes(autorange="reversed")
        st.plotly_chart(fig_cm, use_container_width=True, config={"displayModeBar": False})
        st.caption(
            f"Untouched test breakdown: **{tp:,} True Positives**, **{tn:,} True Negatives**, "
            f"**{fp:,} False Positives** (safe emails misclassified), and **{fn:,} False Negatives** (missed phishing emails)."
        )

    with c2:
        st.markdown('<div class="pg-card-title">📈 ROC Curve Comparison (Untouched Test Set)</div>', unsafe_allow_html=True)
        fig_roc = go.Figure()
        palette = [COLORS["accent_cyan"], COLORS["suspicious"]]
        for idx, (model_name, res) in enumerate(metrics["test_evaluation"].items()):
            roc = res["roc_curve"]
            fig_roc.add_trace(
                go.Scatter(
                    x=roc["fpr"],
                    y=roc["tpr"],
                    mode="lines",
                    name=f"{model_name} (AUC = {res['roc_auc']:.4f})",
                    line=dict(color=palette[idx % len(palette)], width=2.6),
                )
            )
        fig_roc.add_trace(
            go.Scatter(
                x=[0, 1],
                y=[0, 1],
                mode="lines",
                name="Random Classifier (AUC = 0.50)",
                line=dict(color="#64748B", width=1.4, dash="dash"),
            )
        )
        apply_dark_plotly_layout(fig_roc, height=340)
        fig_roc.update_layout(
            xaxis_title="False Positive Rate",
            yaxis_title="True Positive Rate (Recall)",
            legend=dict(x=0.36, y=0.08),
        )
        st.plotly_chart(fig_roc, use_container_width=True, config={"displayModeBar": False})
        st.caption("Curves closer to the top-left corner represent stronger separation between phishing and legitimate emails.")

    st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)

    c3, c4 = st.columns([1.25, 1])

    with c3:
        st.markdown('<div class="pg-card-title">⚖️ Model Comparison (Untouched Test Set)</div>', unsafe_allow_html=True)
        metric_keys = ["accuracy", "precision", "recall", "f1_score", "roc_auc"]
        metric_labels = ["Accuracy", "Precision", "Recall", "F1-Score", "ROC-AUC"]
        fig_comp = go.Figure()
        bar_colors = [COLORS["accent_cyan"], COLORS["accent_teal"]]
        for idx, (model_name, res) in enumerate(metrics["test_evaluation"].items()):
            fig_comp.add_trace(
                go.Bar(
                    name=model_name,
                    x=metric_labels,
                    y=[res[k] * 100 for k in metric_keys],
                    marker_color=bar_colors[idx % len(bar_colors)],
                    text=[f"{res[k] * 100:.1f}%" for k in metric_keys],
                    textposition="outside",
                    textfont=dict(color="#E2E8F0", size=11),
                )
            )
        apply_dark_plotly_layout(fig_comp, height=340)
        fig_comp.update_layout(barmode="group", yaxis=dict(range=[80, 104], title="Score (%)"))
        st.plotly_chart(fig_comp, use_container_width=True, config={"displayModeBar": False})

    with c4:
        st.markdown('<div class="pg-card-title">📦 Dataset Distribution & Split Sizes</div>', unsafe_allow_html=True)
        fig_ds = go.Figure(
            data=[
                go.Bar(
                    name="Legitimate Emails",
                    x=["Training Split (80%)", "Test Split (20%)"],
                    y=[ds_stats["train_legitimate"], ds_stats["test_legitimate"]],
                    marker_color=COLORS["low_risk"],
                    text=[f"{ds_stats['train_legitimate']:,}", f"{ds_stats['test_legitimate']:,}"],
                    textposition="inside",
                ),
                go.Bar(
                    name="Phishing Emails",
                    x=["Training Split (80%)", "Test Split (20%)"],
                    y=[ds_stats["train_phishing"], ds_stats["test_phishing"]],
                    marker_color=COLORS["high_risk"],
                    text=[f"{ds_stats['train_phishing']:,}", f"{ds_stats['test_phishing']:,}"],
                    textposition="inside",
                ),
            ]
        )
        apply_dark_plotly_layout(fig_ds, height=340)
        fig_ds.update_layout(barmode="stack", yaxis_title="Email Samples")
        st.plotly_chart(fig_ds, use_container_width=True, config={"displayModeBar": False})

        render_html(
            f"""
            <div class="pg-card" style="font-size:0.84rem; color:#CBD5E1; line-height:1.65;">
                <strong>Dataset:</strong> {html.escape(ds_meta.get('name', 'N/A'))}<br/>
                <strong>License:</strong> {html.escape(ds_meta.get('license', 'N/A'))}<br/>
                <strong>Raw Rows:</strong> {ds_stats['raw_rows']:,} &nbsp;|&nbsp;
                <strong>Missing/Empty Removed:</strong> {ds_stats['missing_or_empty_dropped']:,}<br/>
                <strong>Duplicates Removed Pre-Split:</strong> {ds_stats['duplicates_removed']:,} &nbsp;|&nbsp;
                <strong>Final Clean Dataset:</strong> {ds_stats['final_rows']:,}<br/>
                <strong>Train / Test Sizes:</strong> {ds_stats['train_size']:,} / {ds_stats['test_size']:,}
            </div>
            """
        )

    st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)

    cv_rows = []
    for name, cv_m in metrics["cv_comparison"].items():
        cv_rows.append(
            {
                "Model": name + (" (Selected)" if name == selected_name else ""),
                "CV Accuracy": f"{cv_m['accuracy'] * 100:.2f}%",
                "CV Precision": f"{cv_m['precision'] * 100:.2f}%",
                "CV Recall": f"{cv_m['recall'] * 100:.2f}% ± {cv_m['recall_std'] * 100:.2f}%",
                "CV F1-Score": f"{cv_m['f1_score'] * 100:.2f}% ± {cv_m['f1_std'] * 100:.2f}%",
                "CV ROC-AUC": f"{cv_m['roc_auc']:.4f}",
            }
        )
    st.markdown('<div class="pg-card-title">📋 5-Fold Stratified Cross-Validation Summary (Training Split Only)</div>', unsafe_allow_html=True)
    st.dataframe(cv_rows, use_container_width=True, hide_index=True)

    st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)

    top_feat = metrics.get("top_features", {})
    st.markdown(
        f'<div class="pg-card-title">🔬 Most Influential Text Features ({html.escape(top_feat.get("method", ""))})</div>',
        unsafe_allow_html=True,
    )
    f_col1, f_col2 = st.columns(2)

    with f_col1:
        phish_terms = top_feat.get("top_phishing_terms", [])[:15]
        if phish_terms:
            fig_pt = go.Figure(
                go.Bar(
                    x=[t["weight"] for t in reversed(phish_terms)],
                    y=[t["term"] for t in reversed(phish_terms)],
                    orientation="h",
                    marker_color=COLORS["high_risk"],
                )
            )
            apply_dark_plotly_layout(fig_pt, height=370)
            fig_pt.update_layout(title="Top Phishing-Indicative Terms", xaxis_title="Model Weight")
            st.plotly_chart(fig_pt, use_container_width=True, config={"displayModeBar": False})

    with f_col2:
        legit_terms = top_feat.get("top_legitimate_terms", [])[:15]
        if legit_terms:
            fig_lt = go.Figure(
                go.Bar(
                    x=[abs(t["weight"]) for t in reversed(legit_terms)],
                    y=[t["term"] for t in reversed(legit_terms)],
                    orientation="h",
                    marker_color=COLORS["low_risk"],
                )
            )
            apply_dark_plotly_layout(fig_lt, height=370)
            fig_lt.update_layout(title="Top Legitimate-Indicative Terms", xaxis_title="Weight Magnitude (Legitimate)")
            st.plotly_chart(fig_lt, use_container_width=True, config={"displayModeBar": False})

    render_html(
        """
        <div class="pg-card" style="border-left: 4px solid #F59E0B;">
            <div class="pg-card-title">⚠️ Known Machine Learning Limitations</div>
            <ul style="color:#CBD5E1; font-size:0.88rem; line-height:1.65; margin:0; padding-left:20px;">
                <li><strong>Dataset & Temporal Drift:</strong> The model is trained on historical English email corpora; attackers continually adapt wording, AI-generated phrasing, and seasonal lures.</li>
                <li><strong>Bag-of-Words / TF-IDF Scope:</strong> TF-IDF evaluates word and bigram frequencies rather than deep conversational context or sender reputation. That is why PhishGuard pairs ML with an independent rule-based engine and header checks.</li>
                <li><strong>Short or Image-Only Emails:</strong> Phishing emails containing minimal text (e.g., QR code images or single links) provide limited NLP signal and rely heavily on heuristic and URL inspection.</li>
                <li><strong>Non-Guarantee:</strong> High benchmark scores on test data do not guarantee 100% accuracy in live operational environments.</li>
            </ul>
        </div>
        """
    )

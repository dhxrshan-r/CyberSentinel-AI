"""Exploratory Data Analysis (EDA) visualizations for processed network traffic and system logs."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns

ROOT = Path(__file__).resolve().parent.parent
PROCESSED_DIR = ROOT / "data" / "processed"
EDA_DIR = ROOT / "reports" / "eda"


def generate_eda_visualizations(dataset_key: str = "cicids2018") -> Dict[str, Any]:
    """Generate actual EDA charts from preprocessed network traffic and LogHub data under reports/eda/."""
    EDA_DIR.mkdir(parents=True, exist_ok=True)
    sns.set_theme(style="darkgrid")
    generated: List[str] = []

    net_pq = PROCESSED_DIR / "network_traffic" / dataset_key / f"{dataset_key}_cleaned.parquet"
    train_dir = PROCESSED_DIR / "training" / dataset_key
    log_pq = PROCESSED_DIR / "system_logs" / "loghub_normalized.parquet"
    prep_summary_path = PROCESSED_DIR / "preprocessing_summary.json"

    if net_pq.exists():
        df = pd.read_parquet(net_pq)

        # 1. Normal vs Suspicious Traffic
        fig, ax = plt.subplots(figsize=(7, 4.5))
        bin_counts = df["binary_label"].map({0: "Normal (Benign)", 1: "Suspicious (Attack)"}).value_counts()
        sns.barplot(x=bin_counts.index, y=bin_counts.values, palette=["#22c55e", "#ef4444"], ax=ax)
        ax.set_title(f"{dataset_key.upper()}: Normal vs Suspicious Traffic")
        ax.set_ylabel("Flow Record Count")
        ax.set_xlabel("")
        for i, v in enumerate(bin_counts.values):
            ax.text(i, v, f"{int(v):,}", ha="center", va="bottom", fontsize=9)
        p1 = EDA_DIR / "normal_vs_suspicious_traffic.png"
        fig.tight_layout()
        fig.savefig(p1, dpi=140)
        plt.close(fig)
        generated.append(str(p1.relative_to(ROOT)))

        # 2. Security Event Categories
        fig, ax = plt.subplots(figsize=(8.5, 4.8))
        cat_counts = df["normalized_label"].value_counts()
        sns.barplot(x=cat_counts.values, y=cat_counts.index, palette="viridis", ax=ax)
        ax.set_title(f"{dataset_key.upper()}: Security Event Categories")
        ax.set_xlabel("Record Count")
        ax.set_ylabel("Category")
        for i, v in enumerate(cat_counts.values):
            ax.text(v, i, f" {int(v):,}", va="center", fontsize=9)
        p2 = EDA_DIR / "security_event_categories.png"
        fig.tight_layout()
        fig.savefig(p2, dpi=140)
        plt.close(fig)
        generated.append(str(p2.relative_to(ROOT)))

        # 3. Class Distribution across Train / Val / Test
        if (train_dir / "train.parquet").exists():
            splits = []
            for sname in ("train", "val", "test"):
                sdf = pd.read_parquet(train_dir / f"{sname}.parquet")
                vc = sdf["normalized_label"].value_counts().reset_index()
                vc.columns = ["class", "count"]
                vc["split"] = sname
                splits.append(vc)
            split_df = pd.concat(splits, ignore_index=True)
            fig, ax = plt.subplots(figsize=(9, 5))
            sns.barplot(data=split_df, x="class", y="count", hue="split", ax=ax)
            ax.set_title(f"{dataset_key.upper()}: Stratified Train / Val / Test Class Distribution")
            ax.set_xlabel("Class")
            ax.set_ylabel("Record Count")
            plt.xticks(rotation=20, ha="right")
            p3 = EDA_DIR / "class_distribution.png"
            fig.tight_layout()
            fig.savefig(p3, dpi=140)
            plt.close(fig)
            generated.append(str(p3.relative_to(ROOT)))

        # 5. Feature Correlation Heatmap (top numeric variance features)
        exclude = {"binary_label", "dst_port"}
        num_cols = [c for c in df.select_dtypes(include=[np.number]).columns if c not in exclude]
        variances = df[num_cols].var(numeric_only=True).sort_values(ascending=False)
        top_corr_cols = [c for c in variances.head(12).index if variances[c] > 0]
        if len(top_corr_cols) >= 3:
            corr = df[top_corr_cols].corr()
            fig, ax = plt.subplots(figsize=(10, 8))
            sns.heatmap(corr, annot=True, fmt=".2f", cmap="coolwarm", center=0, square=True, cbar_kws={"shrink": 0.8}, ax=ax)
            ax.set_title(f"{dataset_key.upper()}: Top Network Feature Correlation Matrix")
            p5 = EDA_DIR / "feature_correlation.png"
            fig.tight_layout()
            fig.savefig(p5, dpi=140)
            plt.close(fig)
            generated.append(str(p5.relative_to(ROOT)))

        # 6. Important Network Traffic Features (Benign vs Attack comparison)
        candidate_feats = [c for c in ["flow_duration", "tot_fwd_pkts", "totlen_fwd_pkts", "flow_byts_s", "fwd_pkt_len_mean", "dst_port"] if c in df.columns]
        if candidate_feats:
            sample_df = df.sample(n=min(len(df), 8000), random_state=42).copy()
            sample_df["Traffic"] = sample_df["binary_label"].map({0: "Normal", 1: "Suspicious"})
            n_plots = min(len(candidate_feats), 4)
            fig, axes = plt.subplots(2, 2, figsize=(10, 7.5))
            for ax, feat in zip(axes.flat, candidate_feats[:n_plots]):
                vals = pd.to_numeric(sample_df[feat], errors="coerce").clip(lower=0)
                sample_df["_plot_val"] = np.log1p(vals)
                sns.boxplot(data=sample_df, x="Traffic", y="_plot_val", palette=["#22c55e", "#ef4444"], ax=ax)
                ax.set_title(f"log1p({feat})")
                ax.set_xlabel("")
            for ax in axes.flat[n_plots:]:
                ax.axis("off")
            fig.suptitle(f"{dataset_key.upper()}: Important Network Traffic Features", y=1.01)
            p6 = EDA_DIR / "important_network_features.png"
            fig.tight_layout()
            fig.savefig(p6, dpi=140, bbox_inches="tight")
            plt.close(fig)
            generated.append(str(p6.relative_to(ROOT)))

    # 4. Missing Values Overview (from preprocessing_summary.json)
    if prep_summary_path.exists():
        prep = json.loads(prep_summary_path.read_text(encoding="utf-8"))
        miss_rows: List[Dict[str, Any]] = []
        for ds_name, ds_info in prep.get("datasets", {}).items():
            for col_name, cnt in ds_info.get("missing_value_stats", {}).items():
                miss_rows.append({"field": f"{ds_name}:{col_name}", "missing_count": int(cnt)})
        fig, ax = plt.subplots(figsize=(8, 4.2))
        if miss_rows:
            mdf = pd.DataFrame(miss_rows).sort_values("missing_count", ascending=False).head(12)
            sns.barplot(data=mdf, x="missing_count", y="field", palette="magma", ax=ax)
            ax.set_title("Missing / Infinite Values Detected Before Cleaning")
            ax.set_xlabel("Missing Count")
            ax.set_ylabel("Dataset : Field")
        else:
            ax.text(0.5, 0.5, "No missing values detected in processed datasets.", ha="center", va="center")
            ax.set_title("Missing Values Overview")
        p4 = EDA_DIR / "missing_values.png"
        fig.tight_layout()
        fig.savefig(p4, dpi=140)
        plt.close(fig)
        generated.append(str(p4.relative_to(ROOT)))

    # 7. System Log Event Distribution (LogHub)
    if log_pq.exists():
        ldf = pd.read_parquet(log_pq)
        fig, ax = plt.subplots(figsize=(9, 4.8))
        ct = pd.crosstab(ldf["source_system"], ldf["log_category"])
        ct.plot(kind="bar", stacked=True, colormap="tab10", ax=ax)
        ax.set_title("LogHub System Log Event Distribution by Source & Category")
        ax.set_xlabel("Source System")
        ax.set_ylabel("Deduplicated Log Lines")
        plt.xticks(rotation=0)
        p7 = EDA_DIR / "system_log_event_distribution.png"
        fig.tight_layout()
        fig.savefig(p7, dpi=140)
        plt.close(fig)
        generated.append(str(p7.relative_to(ROOT)))

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset_key": dataset_key,
        "plots_count": len(generated),
        "plots": generated,
    }
    (EDA_DIR / "eda_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


if __name__ == "__main__":
    out = generate_eda_visualizations()
    print(json.dumps(out, indent=2))

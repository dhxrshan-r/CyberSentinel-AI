"""Subphase 7.2: Leakage-free domain feature engineering & shortcut auditing for network traffic flows."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

import numpy as np
import pandas as pd

# Features that often encode capture-day / environment shortcuts rather than intrinsic flow physics
SHORTCUT_RISK_FEATURES = ["dst_port"]

ENGINEERED_FEATURE_NAMES: List[str] = [
    "eng_log_flow_duration",
    "eng_log_total_bytes",
    "eng_log_total_packets",
    "eng_bytes_per_pkt",
    "eng_fwd_bwd_byte_ratio",
    "eng_pkt_len_range",
    "eng_pkt_len_cv",
    "eng_fwd_pkt_len_cv",
    "eng_bwd_pkt_len_cv",
    "eng_flow_iat_cv",
    "eng_fwd_iat_ratio",
    "eng_header_payload_ratio",
    "eng_flag_density",
    "eng_syn_ack_balance",
    "eng_rst_fin_ratio",
    "eng_fwd_bwd_rate_ratio",
]


def _safe_col(df: pd.DataFrame, col: str) -> np.ndarray:
    if col not in df.columns:
        return np.zeros(len(df), dtype=np.float64)
    arr = pd.to_numeric(df[col], errors="coerce").to_numpy(dtype=np.float64)
    return np.nan_to_num(arr, nan=0.0, posinf=0.0, neginf=0.0)


def _safe_div(num: np.ndarray, den: np.ndarray, eps: float = 1e-3) -> np.ndarray:
    safe_den = np.where(np.abs(den) > eps, den, eps)
    out = num / safe_den
    return np.nan_to_num(np.clip(out, -1e6, 1e6), nan=0.0, posinf=1e6, neginf=-1e6)


def engineer_flow_features(df: pd.DataFrame, drop_shortcut_features: bool = False) -> pd.DataFrame:
    """Compute strictly per-flow scale-invariant traffic ratios, variability, and burst features (zero leakage)."""
    out = df.copy()

    dur = np.maximum(_safe_col(out, "flow_duration"), 0.0)
    tot_fwd = np.maximum(_safe_col(out, "tot_fwd_pkts"), 0.0)
    tot_bwd = np.maximum(_safe_col(out, "tot_bwd_pkts"), 0.0)
    tot_pkts = np.maximum(_safe_col(out, "total_packets"), tot_fwd + tot_bwd)

    fwd_bytes = np.maximum(_safe_col(out, "totlen_fwd_pkts"), 0.0)
    bwd_bytes = np.maximum(_safe_col(out, "totlen_bwd_pkts"), 0.0)
    tot_bytes = np.maximum(_safe_col(out, "total_bytes"), fwd_bytes + bwd_bytes)

    pkt_min = _safe_col(out, "pkt_len_min")
    pkt_max = _safe_col(out, "pkt_len_max")
    pkt_mean = np.maximum(_safe_col(out, "pkt_len_mean"), 0.0)
    pkt_std = np.maximum(_safe_col(out, "pkt_len_std"), 0.0)

    fwd_mean = np.maximum(_safe_col(out, "fwd_pkt_len_mean"), 0.0)
    fwd_std = np.maximum(_safe_col(out, "fwd_pkt_len_std"), 0.0)
    bwd_mean = np.maximum(_safe_col(out, "bwd_pkt_len_mean"), 0.0)
    bwd_std = np.maximum(_safe_col(out, "bwd_pkt_len_std"), 0.0)

    iat_mean = np.maximum(_safe_col(out, "flow_iat_mean"), 0.0)
    iat_std = np.maximum(_safe_col(out, "flow_iat_std"), 0.0)
    fwd_iat_tot = np.maximum(_safe_col(out, "fwd_iat_tot"), 0.0)

    fwd_hdr = np.maximum(_safe_col(out, "fwd_header_len"), 0.0)
    bwd_hdr = np.maximum(_safe_col(out, "bwd_header_len"), 0.0)

    syn_c = np.maximum(_safe_col(out, "syn_flag_cnt"), 0.0)
    ack_c = np.maximum(_safe_col(out, "ack_flag_cnt"), 0.0)
    rst_c = np.maximum(_safe_col(out, "rst_flag_cnt"), 0.0)
    fin_c = np.maximum(_safe_col(out, "fin_flag_cnt"), 0.0)
    psh_c = np.maximum(_safe_col(out, "psh_flag_cnt"), 0.0)
    urg_c = np.maximum(_safe_col(out, "urg_flag_cnt"), 0.0)

    fwd_rate = np.maximum(_safe_col(out, "fwd_pkts_s"), 0.0)
    bwd_rate = np.maximum(_safe_col(out, "bwd_pkts_s"), 0.0)

    out["eng_log_flow_duration"] = np.log1p(dur)
    out["eng_log_total_bytes"] = np.log1p(tot_bytes)
    out["eng_log_total_packets"] = np.log1p(tot_pkts)
    out["eng_bytes_per_pkt"] = _safe_div(tot_bytes, np.maximum(tot_pkts, 1.0))
    out["eng_fwd_bwd_byte_ratio"] = _safe_div(fwd_bytes + 1.0, bwd_bytes + 1.0)
    out["eng_pkt_len_range"] = np.maximum(pkt_max - pkt_min, 0.0)
    out["eng_pkt_len_cv"] = _safe_div(pkt_std, pkt_mean + 1.0)
    out["eng_fwd_pkt_len_cv"] = _safe_div(fwd_std, fwd_mean + 1.0)
    out["eng_bwd_pkt_len_cv"] = _safe_div(bwd_std, bwd_mean + 1.0)
    out["eng_flow_iat_cv"] = _safe_div(iat_std, iat_mean + 1.0)
    out["eng_fwd_iat_ratio"] = _safe_div(fwd_iat_tot, dur + 1.0)
    out["eng_header_payload_ratio"] = _safe_div(fwd_hdr + bwd_hdr, tot_bytes + 1.0)
    out["eng_flag_density"] = _safe_div(syn_c + ack_c + rst_c + fin_c + psh_c + urg_c, np.maximum(tot_pkts, 1.0))
    out["eng_syn_ack_balance"] = _safe_div(syn_c - ack_c, syn_c + ack_c + 1.0)
    out["eng_rst_fin_ratio"] = _safe_div(rst_c + fin_c, np.maximum(tot_pkts, 1.0))
    out["eng_fwd_bwd_rate_ratio"] = _safe_div(fwd_rate + 0.1, bwd_rate + 0.1)

    if drop_shortcut_features:
        for col in SHORTCUT_RISK_FEATURES:
            if col in out.columns:
                out = out.drop(columns=[col])

    return out


def audit_feature_schema_for_shortcuts(feature_cols: List[str]) -> Dict[str, Any]:
    """Identify potential capture-day or identifier shortcut columns in a schema."""
    flagged = [c for c in feature_cols if c in SHORTCUT_RISK_FEATURES or any(tok in c for tok in ("timestamp", "flow_id", "src_ip", "dst_ip"))]
    return {
        "total_input_features": len(feature_cols),
        "shortcut_risk_columns": flagged,
        "engineered_features_added": list(ENGINEERED_FEATURE_NAMES),
    }


def select_engineered_columns(base_numeric: List[str], base_categorical: List[str], include_port: bool = False) -> Tuple[List[str], List[str]]:
    num = [c for c in base_numeric if include_port or c not in SHORTCUT_RISK_FEATURES]
    for ef in ENGINEERED_FEATURE_NAMES:
        if ef not in num:
            num.append(ef)
    cat = list(base_categorical)
    return num, cat

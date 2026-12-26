"""
SentinelML V2 — Empirical CIC-MalMem-2022 Training & Anti-Leakage Evaluation
=============================================================================
Trains and evaluates independent empirical ransomware vs benign classifiers
using pre-extracted CIC-MalMem-2022 Volatility 2 memory forensics CSV data.

Strict Anti-Leakage Protocol:
1. Removes label-derived/metadata columns ('Class', 'Category', 'Filename').
2. Uses Benign (y=0) vs Ransomware (y=1) rows cleanly; drops exact duplicate
   feature vectors so identical snapshots never cross train/test splits.
3. Uses GroupShuffleSplit by ransomware executable SHA256 hash so multiple
   memory dumps from the same ransomware binary never appear in both splits.
4. Fits VarianceThreshold and StandardScaler strictly on X_train only.
5. Evaluates RF, LogisticRegression, and GradientBoosting on held-out test data,
   plus Leave-One-Family-Out CV across the 5 ransomware families, and exports
   probability calibration (Brier score & ECE), models/empirical/, and held-out CSVs.
"""

from __future__ import annotations

import csv
import json
import os
import sys
import time
from pathlib import Path
from typing import Dict, List, Tuple

import joblib
import numpy as np
from sklearn.calibration import calibration_curve
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.feature_selection import VarianceThreshold
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.preprocessing import StandardScaler

DATASET_PATH = Path("tools/out/datasets_audit/MalMem2022.csv")
EMPIRICAL_MODEL_DIR = Path("models/empirical")
DEMO_SAMPLES_DIR = Path("demo_samples")
AUDIT_METRICS_OUT = Path("tools/out/empirical_training_report.json")


def _extract_sha256_and_family(category: str, filename: str) -> Tuple[str, str]:
    parts = filename.split("-")
    fam = parts[1] if len(parts) >= 2 else (category.split("-")[1] if "-" in category else category)
    sha = parts[2] if len(parts) >= 4 else filename
    return fam, sha


def _expected_calibration_error(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 10) -> float:
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(y_true)
    if n == 0:
        return 0.0
    for i in range(n_bins):
        lo, hi = bins[i], bins[i + 1]
        if i == n_bins - 1:
            mask = (y_prob >= lo) & (y_prob <= hi)
        else:
            mask = (y_prob >= lo) & (y_prob < hi)
        cnt = int(np.sum(mask))
        if cnt > 0:
            acc_bin = float(np.mean(y_true[mask]))
            conf_bin = float(np.mean(y_prob[mask]))
            ece += (cnt / n) * abs(acc_bin - conf_bin)
    return float(ece)


def _compute_metrics(y_true: np.ndarray, y_prob: np.ndarray, threshold: float = 0.5) -> Dict[str, object]:
    y_pred = (y_prob >= threshold).astype(int)
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = [int(v) for v in cm.ravel()]
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    brier = float(brier_score_loss(y_true, y_prob))
    ece = _expected_calibration_error(y_true, y_prob, n_bins=10)
    prob_true, prob_pred = calibration_curve(y_true, y_prob, n_bins=10, strategy="uniform")
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 6),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 6),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 6),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 6),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 6),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "false_positive_rate": round(float(fpr), 6),
        "false_negative_rate": round(float(fnr), 6),
        "brier_score": round(brier, 6),
        "ece": round(ece, 6),
        "calibration_bins": [
            {"mean_pred": round(float(p), 4), "frac_pos": round(float(t), 4)}
            for t, p in zip(prob_true, prob_pred)
        ],
    }


def load_deduplicated_malmem(csv_path: Path = DATASET_PATH):
    if not csv_path.exists():
        raise FileNotFoundError(f"Dataset not found: {csv_path}")

    from collections import defaultdict

    ben_X, ben_meta = [], []
    ran_X, ran_groups, ran_families, ran_meta = [], [], [], []
    seen_ben = set()
    seen_ran = set()
    raw_ben_count = 0
    raw_ran_count = 0
    dup_ben_dropped = 0
    dup_ran_dropped = 0
    labels_by_exact_vec = defaultdict(set)
    labels_by_round2_vec = defaultdict(set)

    with open(csv_path, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        raw_cols = list(reader.fieldnames or [])
        meta_cols = {"Class", "Category", "Filename"}
        feat_cols = [c for c in raw_cols if c not in meta_cols]

        for row in reader:
            cls = row["Class"].strip()
            cat = row["Category"].strip()
            fn = row["Filename"].strip()
            if cls != "Benign" and not cat.startswith("Ransomware"):
                continue

            vec = tuple(float(row[c]) for c in feat_cols)
            if not np.isfinite(vec).all():
                continue

            lbl = 0 if cls == "Benign" else 1
            labels_by_exact_vec[vec].add(lbl)
            labels_by_round2_vec[tuple(round(v, 2) for v in vec)].add(lbl)

            if cls == "Benign":
                raw_ben_count += 1
                if vec in seen_ben:
                    dup_ben_dropped += 1
                    continue
                seen_ben.add(vec)
                ben_X.append(vec)
                ben_meta.append({"class": "Benign", "family": "Benign", "filename": fn})
            else:
                raw_ran_count += 1
                if vec in seen_ran:
                    dup_ran_dropped += 1
                    continue
                seen_ran.add(vec)
                fam, sha = _extract_sha256_and_family(cat, fn)
                ran_X.append(vec)
                ran_groups.append(f"{fam}:{sha}")
                ran_families.append(fam)
                ran_meta.append({"class": "Malware", "family": fam, "sha256": sha, "filename": fn})

    exact_conflicts = sum(1 for v in labels_by_exact_vec.values() if len(v) > 1)
    round2_conflicts = sum(1 for v in labels_by_round2_vec.values() if len(v) > 1)
    audit_counts = {
        "raw_benign_rows": raw_ben_count,
        "raw_ransomware_rows": raw_ran_count,
        "exact_duplicate_benign_dropped": dup_ben_dropped,
        "exact_duplicate_ransomware_dropped": dup_ran_dropped,
        "conflicting_label_vectors_exact": exact_conflicts,
        "conflicting_label_vectors_rounded_2dp": round2_conflicts,
    }

    return (
        feat_cols,
        np.array(ben_X, dtype=np.float64),
        ben_meta,
        np.array(ran_X, dtype=np.float64),
        np.array(ran_groups),
        np.array(ran_families),
        ran_meta,
        audit_counts,
    )


def _make_candidates() -> Dict[str, object]:
    return {
        "Random Forest": RandomForestClassifier(
            n_estimators=200,
            random_state=42,
            class_weight="balanced_subsample",
            n_jobs=-1,
        ),
        "Logistic Regression": LogisticRegression(
            max_iter=2000,
            random_state=42,
            class_weight="balanced",
        ),
        "Gradient Boosting": GradientBoostingClassifier(
            random_state=42,
        ),
    }


def main() -> int:
    t0 = time.perf_counter()
    print(f"Loading & deduplicating {DATASET_PATH} (Benign vs Ransomware)...")
    feat_cols, ben_X, ben_meta, ran_X, ran_groups, ran_fams, ran_meta, audit_counts = load_deduplicated_malmem()
    print(f"  Features (non-label): {len(feat_cols)}")
    print(f"  Deduplicated Benign rows: {len(ben_X)} | Deduplicated Ransomware rows: {len(ran_X)} across {len(set(ran_groups))} unique SHA256 hashes")
    print(
        f"  Duplicate/Conflict audit: dropped ben={audit_counts['exact_duplicate_benign_dropped']}, "
        f"ran={audit_counts['exact_duplicate_ransomware_dropped']}, "
        f"conflicts_exact={audit_counts['conflicting_label_vectors_exact']}, "
        f"conflicts_2dp={audit_counts['conflicting_label_vectors_rounded_2dp']}"
    )

    # Independent split:
    # 1. Ransomware split strictly grouped by executable SHA256 hash (80/20)
    gss = GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=42)
    r_train_idx, r_test_idx = next(gss.split(ran_X, np.ones(len(ran_X)), groups=ran_groups))

    # Assert zero SHA256 hash overlap
    train_hashes = set(ran_groups[r_train_idx])
    test_hashes = set(ran_groups[r_test_idx])
    assert len(train_hashes & test_hashes) == 0, "Hash group leakage detected!"

    # 2. Deduplicated Benign split (80/20)
    b_idx = np.arange(len(ben_X))
    b_train_idx, b_test_idx = train_test_split(b_idx, test_size=0.20, random_state=42, shuffle=True)

    X_train_raw = np.vstack([ben_X[b_train_idx], ran_X[r_train_idx]])
    y_train = np.concatenate([np.zeros(len(b_train_idx), dtype=int), np.ones(len(r_train_idx), dtype=int)])

    X_test_raw = np.vstack([ben_X[b_test_idx], ran_X[r_test_idx]])
    y_test = np.concatenate([np.zeros(len(b_test_idx), dtype=int), np.ones(len(r_test_idx), dtype=int)])

    # Assert zero exact feature overlap across train and test splits
    train_vec_set = {tuple(row) for row in X_train_raw.tolist()}
    test_vec_set = {tuple(row) for row in X_test_raw.tolist()}
    assert len(train_vec_set & test_vec_set) == 0, "Cross-split exact duplicate feature leakage detected!"

    print(f"  Train split: {len(X_train_raw)} rows (Benign={len(b_train_idx)}, Ransomware={len(r_train_idx)}, hashes={len(train_hashes)})")
    print(f"  Test split : {len(X_test_raw)} rows (Benign={len(b_test_idx)}, Ransomware={len(r_test_idx)}, hashes={len(test_hashes)})")

    # Inner train-only grouped validation for unbiased model selection (zero test-set peaking)
    gss_inner = GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=101)
    r_sub_tr_pos, r_sub_val_pos = next(
        gss_inner.split(ran_X[r_train_idx], np.ones(len(r_train_idx)), groups=ran_groups[r_train_idx])
    )
    b_sub_tr_pos, b_sub_val_pos = train_test_split(
        np.arange(len(b_train_idx)), test_size=0.20, random_state=101, shuffle=True
    )
    X_sub_tr = np.vstack([ben_X[b_train_idx[b_sub_tr_pos]], ran_X[r_train_idx[r_sub_tr_pos]]])
    y_sub_tr = np.concatenate([np.zeros(len(b_sub_tr_pos), dtype=int), np.ones(len(r_sub_tr_pos), dtype=int)])
    X_sub_val = np.vstack([ben_X[b_train_idx[b_sub_val_pos]], ran_X[r_train_idx[r_sub_val_pos]]])
    y_sub_val = np.concatenate([np.zeros(len(b_sub_val_pos), dtype=int), np.ones(len(r_sub_val_pos), dtype=int)])

    vt_inner = VarianceThreshold(threshold=0.0)
    sc_inner = StandardScaler()
    X_sub_tr_sc = sc_inner.fit_transform(vt_inner.fit_transform(X_sub_tr))
    X_sub_val_sc = sc_inner.transform(vt_inner.transform(X_sub_val))

    inner_val_scores: Dict[str, Dict[str, object]] = {}
    for name, clf in _make_candidates().items():
        clf.fit(X_sub_tr_sc, y_sub_tr)
        pos_idx = list(clf.classes_).index(1)
        yp_val = clf.predict_proba(X_sub_val_sc)[:, pos_idx]
        inner_val_scores[name] = _compute_metrics(y_sub_val, yp_val)

    best_name = max(
        inner_val_scores.keys(),
        key=lambda n: (inner_val_scores[n]["f1_score"], -inner_val_scores[n]["brier_score"]),
    )
    print(f"  Inner validation selection (no test peeking): selected '{best_name}'")

    # Fit preprocessing strictly on X_train_raw
    vt = VarianceThreshold(threshold=0.0)
    X_train_vt = vt.fit_transform(X_train_raw)
    X_test_vt = vt.transform(X_test_raw)

    kept_mask = vt.get_support()
    selected_features = [c for c, keep in zip(feat_cols, kept_mask) if keep]
    dropped_features = [c for c, keep in zip(feat_cols, kept_mask) if not keep]
    print(f"  VarianceThreshold (train-only): kept {len(selected_features)}, dropped {dropped_features}")

    scaler = StandardScaler()
    X_train_sc = scaler.fit_transform(X_train_vt)
    X_test_sc = scaler.transform(X_test_vt)

    results: Dict[str, Dict[str, object]] = {}
    trained_models = {}
    for name, clf in _make_candidates().items():
        t_fit0 = time.perf_counter()
        clf.fit(X_train_sc, y_train)
        fit_s = time.perf_counter() - t_fit0
        classes = list(clf.classes_)
        pos_idx = classes.index(1)
        y_prob = clf.predict_proba(X_test_sc)[:, pos_idx]
        m = _compute_metrics(y_test, y_prob)
        m["train_seconds"] = round(fit_s, 3)
        results[name] = m
        trained_models[name] = clf
        print(
            f"\n[{name}] Acc={m['accuracy']:.4f} | Prec={m['precision']:.4f} | Rec={m['recall']:.4f} | "
            f"F1={m['f1_score']:.4f} | AUC={m['roc_auc']:.5f} | FPR={m['false_positive_rate']:.4f} | "
            f"FNR={m['false_negative_rate']:.4f} | Brier={m['brier_score']:.5f} | ECE={m['ece']:.5f} | CM={m['confusion_matrix']}"
        )

    best_model = trained_models[best_name]
    print(f"\nSelected Empirical Model (via inner grouped validation): {best_name}")

    # Contiguous-block Benign temporal snapshot check + single-feature separability audit
    blk_cut = int(0.8 * len(ben_X))
    X_blk_tr = np.vstack([ben_X[:blk_cut], ran_X[r_train_idx]])
    y_blk_tr = np.concatenate([np.zeros(blk_cut, dtype=int), np.ones(len(r_train_idx), dtype=int)])
    X_blk_te = np.vstack([ben_X[blk_cut:], ran_X[r_test_idx]])
    y_blk_te = np.concatenate([np.zeros(len(ben_X) - blk_cut, dtype=int), np.ones(len(r_test_idx), dtype=int)])
    vt_blk = VarianceThreshold(threshold=0.0)
    sc_blk = StandardScaler()
    X_blk_tr_sc = sc_blk.fit_transform(vt_blk.fit_transform(X_blk_tr))
    X_blk_te_sc = sc_blk.transform(vt_blk.transform(X_blk_te))
    rf_blk = RandomForestClassifier(
        n_estimators=200, random_state=42, class_weight="balanced_subsample", n_jobs=-1
    ).fit(X_blk_tr_sc, y_blk_tr)
    blk_metrics = _compute_metrics(y_blk_te, rf_blk.predict_proba(X_blk_te_sc)[:, list(rf_blk.classes_).index(1)])

    single_aucs = []
    X_all_dedup = np.vstack([ben_X, ran_X])
    y_all_dedup = np.concatenate([np.zeros(len(ben_X), dtype=int), np.ones(len(ran_X), dtype=int)])
    for i, fname in enumerate(feat_cols):
        col = X_all_dedup[:, i]
        if np.std(col) > 0:
            raw_auc = float(roc_auc_score(y_all_dedup, col))
            single_aucs.append({"feature": fname, "auc": round(max(raw_auc, 1.0 - raw_auc), 5)})
    single_aucs.sort(key=lambda d: -d["auc"])

    # Leave-One-Family-Out evaluation for unseen ransomware family generalization
    unique_fams = sorted(set(ran_fams.tolist()))
    lofo_results: Dict[str, Dict[str, float]] = {}
    for held_fam in unique_fams:
        tr_r = ran_X[ran_fams != held_fam]
        te_r = ran_X[ran_fams == held_fam]
        X_tr_lofo = np.vstack([ben_X[b_train_idx], tr_r])
        y_tr_lofo = np.concatenate([np.zeros(len(b_train_idx), dtype=int), np.ones(len(tr_r), dtype=int)])
        X_te_lofo = np.vstack([ben_X[b_test_idx], te_r])
        y_te_lofo = np.concatenate([np.zeros(len(b_test_idx), dtype=int), np.ones(len(te_r), dtype=int)])

        vt_f = VarianceThreshold(threshold=0.0)
        sc_f = StandardScaler()
        X_tr_f = sc_f.fit_transform(vt_f.fit_transform(X_tr_lofo))
        X_te_f = sc_f.transform(vt_f.transform(X_te_lofo))

        clf_f = RandomForestClassifier(
            n_estimators=200,
            random_state=42,
            class_weight="balanced_subsample",
            n_jobs=-1,
        )
        clf_f.fit(X_tr_f, y_tr_lofo)
        pos_idx = list(clf_f.classes_).index(1)
        yp_f = clf_f.predict_proba(X_te_f)[:, pos_idx]
        m_f = _compute_metrics(y_te_lofo, yp_f)
        lofo_results[held_fam] = {
            "test_ransom_rows": int(len(te_r)),
            "recall": m_f["recall"],
            "fpr": m_f["false_positive_rate"],
            "f1_score": m_f["f1_score"],
            "brier_score": m_f["brier_score"],
        }
        print(f"  LOFO Unseen Family '{held_fam:<6}': Recall={m_f['recall']:.4f}, FPR={m_f['false_positive_rate']:.4f}, F1={m_f['f1_score']:.4f}")

    # Save empirical model artifacts
    EMPIRICAL_MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(best_model, EMPIRICAL_MODEL_DIR / "malmem_model.pkl")
    joblib.dump(scaler, EMPIRICAL_MODEL_DIR / "malmem_scaler.pkl")

    meta_payload = {
        "dataset": "CIC-MalMem-2022 (Benign vs Ransomware)",
        "dataset_source": "https://www.unb.ca/cic/datasets/malmem-2022.html",
        "selected_model": best_name,
        "selected_features": selected_features,
        "dropped_zero_variance_features": dropped_features,
        "raw_feature_count": len(feat_cols),
        "split_protocol": {
            "ransomware_grouping": "GroupShuffleSplit by executable SHA256 hash (0 shared test/train hashes)",
            "benign_deduplication": "Exact duplicate feature vectors removed prior to 80/20 split",
            "train_rows": int(len(X_train_raw)),
            "train_benign": int(len(b_train_idx)),
            "train_ransomware": int(len(r_train_idx)),
            "train_unique_ransom_hashes": int(len(train_hashes)),
            "test_rows": int(len(X_test_raw)),
            "test_benign": int(len(b_test_idx)),
            "test_ransomware": int(len(r_test_idx)),
            "test_unique_ransom_hashes": int(len(test_hashes)),
        },
        "scaler_mean": [round(float(x), 6) for x in scaler.mean_.tolist()],
        "scaler_scale": [round(float(x), 6) for x in scaler.scale_.tolist()],
        "model_comparison": results,
        "leave_one_family_out_rf": lofo_results,
        "leakage_and_bias_audit": {
            "selection_method": "train_inner_grouped_validation_no_test_peeking",
            "inner_validation_scores": {
                k: {
                    "accuracy": v["accuracy"],
                    "f1_score": v["f1_score"],
                    "brier_score": v["brier_score"],
                }
                for k, v in inner_val_scores.items()
            },
            "duplicate_and_conflict_counts": audit_counts,
            "cross_split_exact_overlap": 0,
            "cross_split_sha256_hash_overlap": 0,
            "contiguous_benign_block_rf": {
                "accuracy": blk_metrics["accuracy"],
                "false_positive_rate": blk_metrics["false_positive_rate"],
                "false_negative_rate": blk_metrics["false_negative_rate"],
                "confusion_matrix": blk_metrics["confusion_matrix"],
            },
            "top_single_feature_aucs": single_aucs[:5],
        },
        "limitations": [
            "CIC-MalMem-2022 captures offline Volatility 2 memory forensics dumps on Windows 7 SP1 x64 VMs, NOT live Ring-3 Windows 11 psutil scans.",
            "Public Benign rows in MalMem2022.csv share Filename='Benign' without VM-run session IDs; exact feature duplicates were removed, though temporal snapshot correlation across benign VM dumps may remain.",
            "Incompatible with SentinelML's live 19-feature psutil telemetry; use ONLY with pre-extracted CIC-MalMem-2022 CSV telemetry.",
        ],
    }
    (EMPIRICAL_MODEL_DIR / "malmem_metadata.json").write_text(json.dumps(meta_payload, indent=2), encoding="utf-8")

    # Export separate held-out demonstration CSVs (pure feature columns ONLY — zero label columns!)
    DEMO_SAMPLES_DIR.mkdir(parents=True, exist_ok=True)
    kept_indices = [i for i, keep in enumerate(kept_mask) if keep]

    # Select 25 held-out benign + 25 held-out ransomware rows (balanced across unseen test families)
    ben_demo_rows = ben_X[b_test_idx[:25]]
    ran_test_fams = ran_fams[r_test_idx]
    ran_test_meta_list = [ran_meta[i] for i in r_test_idx]
    picked_ran_pos = []
    for fam in unique_fams:
        fam_pos = [pos for pos, f in enumerate(ran_test_fams) if f == fam][:5]
        picked_ran_pos.extend(fam_pos)
    ran_demo_rows = ran_X[r_test_idx[picked_ran_pos]]

    def _write_clean_csv(path: Path, raw_matrix: np.ndarray):
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(selected_features)
            for row in raw_matrix:
                w.writerow([row[i] for i in kept_indices])

    _write_clean_csv(DEMO_SAMPLES_DIR / "malmem_benign_heldout.csv", ben_demo_rows)
    _write_clean_csv(DEMO_SAMPLES_DIR / "malmem_malware_heldout.csv", ran_demo_rows)
    mixed_raw = np.vstack([ben_demo_rows[:10], ran_demo_rows[:10]])
    _write_clean_csv(DEMO_SAMPLES_DIR / "malmem_mixed_heldout.csv", mixed_raw)

    # Companion ground-truth verification manifest (separate from CSVs; never read by predictor!)
    manifest = {
        "note": "Ground-truth labels for verification only; NOT included in the CSVs passed to the empirical predictor.",
        "malmem_benign_heldout.csv": [{"row": i, "true_label": 0, "family": "Benign"} for i in range(len(ben_demo_rows))],
        "malmem_malware_heldout.csv": [
            {
                "row": i,
                "true_label": 1,
                "family": ran_test_meta_list[p]["family"],
                "sha256": ran_test_meta_list[p]["sha256"],
            }
            for i, p in enumerate(picked_ran_pos)
        ],
    }
    (DEMO_SAMPLES_DIR / "heldout_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    AUDIT_METRICS_OUT.parent.mkdir(parents=True, exist_ok=True)
    AUDIT_METRICS_OUT.write_text(json.dumps(meta_payload, indent=2), encoding="utf-8")

    print(f"\nSaved empirical model -> {EMPIRICAL_MODEL_DIR}")
    print(f"Saved held-out CSV demo files -> {DEMO_SAMPLES_DIR} (Elapsed: {time.perf_counter()-t0:.2f}s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

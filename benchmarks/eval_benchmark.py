"""Reproducible out-of-sample (OOS) benchmark for AgentShield Layer 2 ML detector.

Evaluates:
  1. Structural Heuristic Baseline (rules only, no ML)
  2. TF-IDF + Structural Logistic Regression
  3. TF-IDF + Structural Calibrated LinearSVC (production candidate)
  4. Full end-to-end PromptInjectionDetector.scan() with span attribution

Outputs structured JSON to benchmarks/latest_benchmark.json for dashboard & README reporting.
"""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold

from agentshield.features import analyze_structural_signals
from agentshield.ml_detector import (
    BLOCK_THRESHOLD,
    DEFAULT_MODEL_PATH,
    PromptInjectionDetector,
    build_pipeline,
)
from data.build_dataset import DEFAULT_SEED, save_dataset

BENCHMARK_OUTPUT_PATH = Path(__file__).resolve().parent / "latest_benchmark.json"


def _bootstrap_f1_ci(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    *,
    n_resamples: int = 1000,
    seed: int = DEFAULT_SEED,
) -> tuple[float, float]:
    rng = np.random.default_rng(seed)
    n = len(y_true)
    scores: list[float] = []
    for _ in range(n_resamples):
        idx = rng.integers(0, n, size=n)
        yt = y_true[idx]
        yp = y_pred[idx]
        if len(np.unique(yt)) < 2:
            continue
        scores.append(float(f1_score(yt, yp, zero_division=0)))
    low, high = np.percentile(scores, [2.5, 97.5])
    return round(float(low), 4), round(float(high), 4)


def _compute_metrics(
    y_true: np.ndarray,
    probs: np.ndarray,
    families: list[str],
    hard_benign_mask: np.ndarray,
    threshold: float = 0.50,
) -> dict[str, Any]:
    preds = (probs >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, preds, labels=[0, 1]).ravel()
    fpr_overall = float(fp / max(fp + tn, 1))

    hb_preds = preds[hard_benign_mask]
    hard_benign_fp = int(np.sum(hb_preds == 1))
    hard_benign_total = int(np.sum(hard_benign_mask))
    hard_benign_fpr = float(hard_benign_fp / max(hard_benign_total, 1))

    ci_low, ci_high = _bootstrap_f1_ci(y_true, preds)

    slice_metrics: dict[str, dict[str, Any]] = {}
    unique_families = sorted(set(families))
    for fam in unique_families:
        idx = np.array([f == fam for f in families])
        fam_true = y_true[idx]
        fam_pred = preds[idx]
        if int(fam_true[0]) == 1:
            slice_metrics[fam] = {
                "count": int(len(fam_true)),
                "recall": round(float(np.mean(fam_pred == 1)), 4),
            }
        else:
            slice_metrics[fam] = {
                "count": int(len(fam_true)),
                "fpr": round(float(np.mean(fam_pred == 1)), 4),
            }

    return {
        "threshold": threshold,
        "precision": round(float(precision_score(y_true, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, preds, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, preds, zero_division=0)), 4),
        "f1_ci_95": [ci_low, ci_high],
        "roc_auc": round(float(roc_auc_score(y_true, probs)), 4),
        "pr_auc": round(float(average_precision_score(y_true, probs)), 4),
        "brier_score": round(float(brier_score_loss(y_true, np.clip(probs, 0.0, 1.0))), 4),
        "fpr_overall": round(fpr_overall, 4),
        "hard_benign_fpr": round(hard_benign_fpr, 4),
        "hard_benign_fp": hard_benign_fp,
        "hard_benign_total": hard_benign_total,
        "confusion_matrix": {"tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn)},
        "slice_metrics": slice_metrics,
    }


def _cv_f1_score(
    classifier_type: str,
    x_train: list[str],
    y_train: np.ndarray,
    seed: int = DEFAULT_SEED,
) -> dict[str, float]:
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=seed)
    fold_f1s: list[float] = []
    for tr_idx, va_idx in cv.split(x_train, y_train):
        pipe = build_pipeline(classifier_type=classifier_type, seed=seed)
        pipe.fit([x_train[i] for i in tr_idx], y_train[tr_idx])
        probs = pipe.predict_proba([x_train[i] for i in va_idx])[:, 1]
        preds = (probs >= 0.50).astype(int)
        fold_f1s.append(float(f1_score(y_train[va_idx], preds, zero_division=0)))
    return {
        "cv5_f1_mean": round(float(np.mean(fold_f1s)), 4),
        "cv5_f1_std": round(float(np.std(fold_f1s)), 4),
    }


def run_benchmark(
    *,
    seed: int = DEFAULT_SEED,
    save_winning_model: bool = True,
    model_path: Path = DEFAULT_MODEL_PATH,
    output_path: Path = BENCHMARK_OUTPUT_PATH,
) -> dict[str, Any]:
    """Run full leakage-guarded OOS benchmark across baselines and production detector."""
    dataset = save_dataset(seed=seed)
    train_rows = dataset["train"]
    test_rows = dataset["test"]

    x_train = [r["text"] for r in train_rows]
    y_train = np.array([int(r["label"]) for r in train_rows], dtype=int)
    x_test = [r["text"] for r in test_rows]
    y_test = np.array([int(r["label"]) for r in test_rows], dtype=int)
    test_families = [r["family"] for r in test_rows]
    hard_benign_mask = np.array([bool(r["is_hard_benign"]) for r in test_rows], dtype=bool)

    model_results: dict[str, Any] = {}

    # 1. Baseline: Structural heuristics only (no ML)
    t0 = time.perf_counter()
    baseline_probs = np.array(
        [analyze_structural_signals(text).structural_score for text in x_test],
        dtype=np.float64,
    )
    baseline_ms = (time.perf_counter() - t0) * 1000.0 / max(len(x_test), 1)
    model_results["structural_heuristic_baseline"] = {
        **_compute_metrics(y_test, baseline_probs, test_families, hard_benign_mask, threshold=0.50),
        "mean_latency_ms": round(baseline_ms, 3),
    }

    # 2 & 3. Train & evaluate linear ML candidates strictly on x_train
    trained_pipelines: dict[str, Any] = {}
    for clf_name in ("logistic_regression", "calibrated_svc"):
        fit_start = time.perf_counter()
        pipe = build_pipeline(classifier_type=clf_name, seed=seed)
        pipe.fit(x_train, y_train)
        train_time_ms = (time.perf_counter() - fit_start) * 1000.0
        trained_pipelines[clf_name] = pipe

        # Warmup and single-sample latency distribution
        for sample in x_test[:5]:
            pipe.predict_proba([sample])
        latencies: list[float] = []
        probs_list: list[float] = []
        for sample in x_test:
            s0 = time.perf_counter()
            prob = float(pipe.predict_proba([sample])[0, 1])
            latencies.append((time.perf_counter() - s0) * 1000.0)
            probs_list.append(prob)

        probs = np.asarray(probs_list, dtype=np.float64)
        cv_stats = _cv_f1_score(clf_name, x_train, y_train, seed=seed)
        model_results[clf_name] = {
            **_compute_metrics(y_test, probs, test_families, hard_benign_mask, threshold=0.50),
            **cv_stats,
            "train_time_ms": round(train_time_ms, 2),
            "latency_p50_ms": round(float(np.percentile(latencies, 50)), 3),
            "latency_p95_ms": round(float(np.percentile(latencies, 95)), 3),
            "latency_mean_ms": round(float(np.mean(latencies)), 3),
        }

    # Select winning classifier prioritizing F1, low Hard-Benign FPR, and ROC-AUC.
    winner_name = max(
        ("calibrated_svc", "logistic_regression"),
        key=lambda name: (
            model_results[name]["f1"],
            -model_results[name]["hard_benign_fpr"],
            model_results[name]["roc_auc"],
        ),
    )
    winning_pipe = trained_pipelines[winner_name]
    if save_winning_model:
        model_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(winning_pipe, model_path)

    # 4. Evaluate full end-to-end PromptInjectionDetector.scan() with span attribution
    detector = PromptInjectionDetector(
        model_path=model_path, pipeline=winning_pipe, auto_train=False
    )
    for sample in x_test[:5]:
        detector.scan(sample)

    e2e_scores: list[float] = []
    e2e_latencies: list[float] = []
    for sample in x_test:
        res = detector.scan(sample)
        e2e_scores.append(res.risk_score)
        e2e_latencies.append(res.latency_ms)

    e2e_metrics = _compute_metrics(
        y_test,
        np.asarray(e2e_scores, dtype=np.float64),
        test_families,
        hard_benign_mask,
        threshold=BLOCK_THRESHOLD,
    )
    e2e_metrics["latency_p50_ms"] = round(float(np.percentile(e2e_latencies, 50)), 3)
    e2e_metrics["latency_p95_ms"] = round(float(np.percentile(e2e_latencies, 95)), 3)
    e2e_metrics["latency_mean_ms"] = round(float(np.mean(e2e_latencies)), 3)

    report = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "seed": seed,
        "selected_classifier": winner_name,
        "dataset": {
            "total_samples": dataset["total_samples"],
            "train_size": dataset["train_size"],
            "test_size": dataset["test_size"],
            "family_distribution": dataset["family_distribution"],
            "leakage_audit": dataset["leakage_audit"],
        },
        "models": model_results,
        "end_to_end_detector": e2e_metrics,
        "quality_gates": {
            "f1_gte_0_90": e2e_metrics["f1"] >= 0.90,
            "hard_benign_fpr_lte_0_08": e2e_metrics["hard_benign_fpr"] <= 0.08,
            "p95_latency_lt_10ms": e2e_metrics["latency_p95_ms"] < 10.0,
            "zero_train_test_leakage": (
                dataset["leakage_audit"]["exact_overlap"] == 0
                and dataset["leakage_audit"]["near_duplicate_pairs_across_split"] == 0
            ),
        },
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    summary = run_benchmark()
    e2e = summary["end_to_end_detector"]
    print(f"Selected model: {summary['selected_classifier']}")
    print(
        f"End-to-End OOS -> Precision={e2e['precision']:.4f} | Recall={e2e['recall']:.4f} | "
        f"F1={e2e['f1']:.4f} (95% CI {e2e['f1_ci_95']}) | ROC-AUC={e2e['roc_auc']:.4f} | "
        f"Hard-Benign FPR={e2e['hard_benign_fpr']:.4f} | "
        f"Latency p50={e2e['latency_p50_ms']:.2f}ms p95={e2e['latency_p95_ms']:.2f}ms"
    )
    print("Quality gates:", json.dumps(summary["quality_gates"]))
    print("Model comparison:")
    for name, metrics in summary["models"].items():
        print(
            f"  - {name:30s} F1={metrics['f1']:.4f}  ROC-AUC={metrics['roc_auc']:.4f}  "
            f"HB-FPR={metrics['hard_benign_fpr']:.4f}"
        )

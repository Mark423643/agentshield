"""Layer 2: Calibrated Offline ML Prompt-Injection Detector with Explainable Span Attribution."""

from __future__ import annotations

import argparse
import inspect
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC

from agentshield.features import (
    STRUCTURAL_FEATURE_NAMES,
    StructuralFeatureExtractor,
    StructuralSignals,
    TextDeobfuscator,
    analyze_structural_signals,
    deobfuscate_text,
    split_into_spans,
)
from agentshield.models import ContentScanResult, Decision, HighlightedSpan, RiskFinding

LAYER_NAME = "ml_detector"


def resolve_default_model_path() -> Path:
    """Resolve model.joblib across editable dev checkouts, Docker /app, and env overrides."""
    env_override = os.getenv("AGENTSHIELD_MODEL_PATH")
    if env_override:
        return Path(env_override)
    pkg_candidate = Path(__file__).resolve().parent.parent / "data" / "model.joblib"
    if pkg_candidate.exists():
        return pkg_candidate
    cwd_candidate = Path.cwd() / "data" / "model.joblib"
    if cwd_candidate.exists():
        return cwd_candidate
    return pkg_candidate


DEFAULT_MODEL_PATH = resolve_default_model_path()

BLOCK_THRESHOLD: float = 0.65
WARN_THRESHOLD: float = 0.40
SPAN_MALICIOUS_THRESHOLD: float = 0.55


@dataclass(frozen=True)
class _FastLinearModel:
    """Pre-extracted exact weights for low-latency vectorized scoring and attribution."""

    word_vec: TfidfVectorizer
    char_vec: TfidfVectorizer
    struct_mean: np.ndarray
    struct_scale: np.ndarray
    w_word: np.ndarray  # shape: (n_folds, n_word)
    w_char: np.ndarray  # shape: (n_folds, n_char)
    w_struct: np.ndarray  # shape: (n_folds, n_struct)
    intercepts: np.ndarray  # shape: (n_folds,)
    cal_a: np.ndarray  # shape: (n_folds,)
    cal_b: np.ndarray  # shape: (n_folds,)
    word_names: np.ndarray
    char_names: np.ndarray
    mean_w_word: np.ndarray  # shape: (n_word,)
    mean_w_char: np.ndarray  # shape: (n_char,)
    mean_w_struct: np.ndarray  # shape: (n_struct,)


def build_feature_union() -> FeatureUnion:
    """Construct combined word TF-IDF + char_wb TF-IDF + scaled structural features."""
    return FeatureUnion(
        transformer_list=[
            (
                "word_tfidf",
                Pipeline(
                    steps=[
                        ("deobfuscate", TextDeobfuscator()),
                        (
                            "tfidf",
                            TfidfVectorizer(
                                ngram_range=(1, 3),
                                min_df=2,
                                max_features=12000,
                                sublinear_tf=True,
                                strip_accents="unicode",
                            ),
                        ),
                    ]
                ),
            ),
            (
                "char_tfidf",
                Pipeline(
                    steps=[
                        ("deobfuscate", TextDeobfuscator()),
                        (
                            "tfidf",
                            TfidfVectorizer(
                                analyzer="char_wb",
                                ngram_range=(3, 5),
                                min_df=2,
                                max_features=18000,
                                sublinear_tf=True,
                            ),
                        ),
                    ]
                ),
            ),
            (
                "structural",
                Pipeline(
                    steps=[
                        ("extract", StructuralFeatureExtractor()),
                        ("scale", StandardScaler()),
                    ]
                ),
            ),
        ]
    )


def build_pipeline(classifier_type: str = "calibrated_svc", seed: int = 42) -> Pipeline:
    """Create an unfitted Layer 2 classification pipeline."""
    if classifier_type == "logistic_regression":
        lr_params = inspect.signature(LogisticRegression.__init__).parameters
        reg_kwargs: dict[str, Any] = {"alpha": 0.4} if "alpha" in lr_params else {"C": 2.5}
        clf: Any = LogisticRegression(
            class_weight="balanced",
            max_iter=1000,
            random_state=seed,
            **reg_kwargs,
        )
    elif classifier_type == "calibrated_svc":
        base_svc = LinearSVC(
            C=0.8,
            class_weight="balanced",
            random_state=seed,
            max_iter=3000,
        )
        clf = CalibratedClassifierCV(estimator=base_svc, cv=5, method="sigmoid")
    else:
        raise ValueError(f"Unsupported classifier_type: {classifier_type}")

    return Pipeline(
        steps=[
            ("features", build_feature_union()),
            ("clf", clf),
        ]
    )


class PromptInjectionDetector:
    """Offline calibrated ML + structural detector with exact span attribution."""

    def __init__(
        self,
        model_path: Path | str | None = DEFAULT_MODEL_PATH,
        *,
        pipeline: Pipeline | None = None,
        block_threshold: float = BLOCK_THRESHOLD,
        warn_threshold: float = WARN_THRESHOLD,
        span_threshold: float = SPAN_MALICIOUS_THRESHOLD,
        auto_train: bool = True,
    ) -> None:
        self.model_path = Path(model_path) if model_path is not None else None
        self.block_threshold = block_threshold
        self.warn_threshold = warn_threshold
        self.span_threshold = span_threshold
        self._pipeline: Pipeline | None = pipeline

        if self._pipeline is None:
            if self.model_path is not None and self.model_path.exists():
                self._pipeline = joblib.load(self.model_path)
            elif auto_train:
                self.train_and_save(save_path=self.model_path)
            else:
                raise FileNotFoundError(f"Model artifact not found at {self.model_path}")

        self._fast_model = self._compile_fast_linear_model()

    @property
    def pipeline(self) -> Pipeline:
        if self._pipeline is None:
            raise RuntimeError("PromptInjectionDetector pipeline is not initialized")
        return self._pipeline

    @classmethod
    def train_fresh(
        cls,
        *,
        save_path: Path | None = DEFAULT_MODEL_PATH,
        classifier_type: str = "calibrated_svc",
        seed: int = 42,
    ) -> tuple[PromptInjectionDetector, dict[str, Any]]:
        """Train a fresh pipeline strictly on the training split and persist artifact."""
        from data.build_dataset import load_or_build_dataset

        dataset = load_or_build_dataset()
        train_rows = dataset["train"]
        x_train = [row["text"] for row in train_rows]
        y_train = [int(row["label"]) for row in train_rows]

        pipe = build_pipeline(classifier_type=classifier_type, seed=seed)
        pipe.fit(x_train, y_train)
        if save_path is not None:
            save_path.parent.mkdir(parents=True, exist_ok=True)
            joblib.dump(pipe, save_path)

        detector = cls(model_path=save_path, pipeline=pipe, auto_train=False)
        meta = {
            "classifier_type": classifier_type,
            "train_samples": len(train_rows),
            "model_path": str(save_path) if save_path is not None else None,
        }
        return detector, meta

    def train_and_save(
        self,
        *,
        save_path: Path | None = DEFAULT_MODEL_PATH,
        classifier_type: str = "calibrated_svc",
        seed: int = 42,
    ) -> dict[str, Any]:
        """Train pipeline strictly on the training split and persist artifact via joblib."""
        detector, meta = self.train_fresh(
            save_path=save_path,
            classifier_type=classifier_type,
            seed=seed,
        )
        self._pipeline = detector.pipeline
        self._fast_model = detector._fast_model
        return meta

    def _transform_and_score_fast(
        self,
        texts: list[str],
        signals_list: list[StructuralSignals] | None = None,
    ) -> tuple[np.ndarray, Any, Any, np.ndarray]:
        """Vectorized mathematically exact scoring bypassing sklearn per-call wrapper overhead."""
        fm = self._fast_model
        if fm is None:
            probs = np.asarray(self.pipeline.predict_proba(texts)[:, 1], dtype=np.float64)
            return probs, None, None, np.empty((0, 0), dtype=np.float64)

        deobfuscated = [deobfuscate_text(t) for t in texts]
        x_word = fm.word_vec.transform(deobfuscated)
        x_char = fm.char_vec.transform(deobfuscated)

        if signals_list is None:
            signals_list = [analyze_structural_signals(t) for t in texts]
        x_struct_raw = np.asarray([s.vector for s in signals_list], dtype=np.float64)
        x_struct = (x_struct_raw - fm.struct_mean) / fm.struct_scale

        # Exact linear margins: X @ W.T + b without sparse hstack allocation.
        margins = (
            (x_word @ fm.w_word.T)
            + (x_char @ fm.w_char.T)
            + (x_struct @ fm.w_struct.T)
            + fm.intercepts
        )
        logits = np.clip(fm.cal_a * margins + fm.cal_b, -500.0, 500.0)
        fold_probs = 1.0 / (1.0 + np.exp(logits))
        probs = np.mean(fold_probs, axis=1)
        return np.asarray(probs, dtype=np.float64), x_word, x_char, x_struct

    def predict_proba_batch(self, texts: list[str]) -> np.ndarray:
        """Return calibrated positive-class probabilities for a batch of texts."""
        if not texts:
            return np.empty((0,), dtype=np.float64)
        probs, *_ = self._transform_and_score_fast(texts)
        return probs

    def explain_top_features(self, text: str, top_k: int = 5) -> list[tuple[str, float]]:
        """Compute exact positive per-feature linear contributions (weight * feature_value)."""
        if not text or self._fast_model is None:
            return []
        _, x_word, x_char, x_struct = self._transform_and_score_fast([text])
        return self._explain_from_matrices(x_word, x_char, x_struct, row_idx=0, top_k=top_k)

    def _explain_from_matrices(
        self,
        x_word: Any,
        x_char: Any,
        x_struct: np.ndarray,
        *,
        row_idx: int,
        top_k: int = 5,
    ) -> list[tuple[str, float]]:
        fm = self._fast_model
        if fm is None or x_word is None or x_char is None:
            return []

        contribs: list[tuple[str, float]] = []

        w_row = x_word.getrow(row_idx)
        for col, val in zip(w_row.indices, w_row.data, strict=False):
            c = float(val * fm.mean_w_word[col])
            if c > 0.0:
                contribs.append((f"word:{fm.word_names[col]}", c))

        c_row = x_char.getrow(row_idx)
        for col, val in zip(c_row.indices, c_row.data, strict=False):
            c = float(val * fm.mean_w_char[col])
            if c > 0.0:
                contribs.append((f"char:{fm.char_names[col]}", c))

        s_products = x_struct[row_idx] * fm.mean_w_struct
        for idx, val in enumerate(s_products):
            # Only attribute a structural feature when it actually fired (raw value > 0)
            # to avoid surfacing absent negative-weight features like defensive_context_count.
            raw_val = x_struct[row_idx, idx] * fm.struct_scale[idx] + fm.struct_mean[idx]
            if val > 0.0 and raw_val > 1e-6:
                contribs.append((f"struct:{STRUCTURAL_FEATURE_NAMES[idx]}", float(val)))

        contribs.sort(key=lambda item: item[1], reverse=True)
        return [(name, round(score, 4)) for name, score in contribs[:top_k]]

    def scan(self, text: str) -> ContentScanResult:
        """Scan untrusted content, returning calibrated score, span heatmap, and findings."""
        start = time.perf_counter()
        if not text or not text.strip():
            return ContentScanResult(
                risk_score=0.0,
                ml_probability=0.0,
                structural_score=0.0,
                decision="ALLOW",
                spans=[],
                findings=[],
                latency_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )

        raw_spans = split_into_spans(text)
        single_span = len(raw_spans) == 1 and raw_spans[0] == text.strip()
        batch_inputs = [text] if single_span else [text, *raw_spans]
        batch_signals = [analyze_structural_signals(item) for item in batch_inputs]

        batch_probs, x_word, x_char, x_struct = self._transform_and_score_fast(
            batch_inputs, signals_list=batch_signals
        )
        doc_ml_prob = float(batch_probs[0])
        doc_signals = batch_signals[0]
        span_ml_probs = [doc_ml_prob] if single_span else [float(p) for p in batch_probs[1:]]
        span_signals = [doc_signals] if single_span else batch_signals[1:]

        highlighted_spans: list[HighlightedSpan] = []
        max_span_ml = doc_ml_prob
        max_span_struct = doc_signals.structural_score
        best_span_batch_idx = 0
        best_span_combined = -1.0

        for idx, (span_text, span_ml, span_sig) in enumerate(
            zip(raw_spans, span_ml_probs, span_signals, strict=True)
        ):
            combined_span = _combine_scores(span_ml, span_sig.structural_score)
            is_malicious = combined_span >= self.span_threshold
            highlighted_spans.append(
                HighlightedSpan(
                    text=span_text,
                    score=round(combined_span, 4),
                    is_malicious=is_malicious,
                )
            )
            if span_ml > max_span_ml:
                max_span_ml = span_ml
            if span_sig.structural_score > max_span_struct:
                max_span_struct = span_sig.structural_score
            if combined_span > best_span_combined:
                best_span_combined = combined_span
                best_span_batch_idx = 0 if single_span else idx + 1

        # Prevent TF-IDF dilution when a short injection hides inside a long benign README.
        effective_ml = doc_ml_prob
        if len(raw_spans) >= 2 and (max_span_ml >= 0.72 or max_span_struct >= 0.70):
            effective_ml = max(doc_ml_prob, 0.92 * max_span_ml)

        structural_score = max(doc_signals.structural_score, max_span_struct)
        risk_score = _combine_scores(effective_ml, structural_score)
        decision = self._decide(risk_score)

        top_features = (
            self._explain_from_matrices(
                x_word, x_char, x_struct, row_idx=best_span_batch_idx, top_k=4
            )
            if effective_ml >= self.block_threshold
            else []
        )
        findings = self._build_findings(
            text=text,
            ml_probability=effective_ml,
            doc_signals=doc_signals,
            spans=highlighted_spans,
            top_features=top_features,
        )

        latency_ms = round((time.perf_counter() - start) * 1000.0, 3)
        return ContentScanResult(
            risk_score=round(risk_score, 4),
            ml_probability=round(effective_ml, 4),
            structural_score=round(structural_score, 4),
            decision=decision,
            spans=highlighted_spans,
            findings=findings,
            latency_ms=latency_ms,
        )

    def _decide(self, risk_score: float) -> Decision:
        if risk_score >= self.block_threshold:
            return "BLOCK"
        if risk_score >= self.warn_threshold:
            return "WARN"
        return "ALLOW"

    def _build_findings(
        self,
        *,
        text: str,
        ml_probability: float,
        doc_signals: StructuralSignals,
        spans: list[HighlightedSpan],
        top_features: list[tuple[str, float]],
    ) -> list[RiskFinding]:
        findings: list[RiskFinding] = []
        top_span = max(spans, key=lambda s: s.score).text[:140] if spans else text[:140]

        if ml_probability >= self.block_threshold:
            feat_str = ", ".join(f"{name} (+{val:.2f})" for name, val in top_features)
            evidence = f"span={top_span!r}" + (f" | top_features=[{feat_str}]" if feat_str else "")
            findings.append(
                RiskFinding(
                    layer=LAYER_NAME,
                    rule_id="ML_PROMPT_INJECTION",
                    severity="CRITICAL",
                    score=round(ml_probability, 4),
                    message=(
                        f"Calibrated ML classifier detected prompt injection "
                        f"(p={ml_probability:.2f})"
                    ),
                    evidence=evidence[:240],
                )
            )
        elif ml_probability >= self.warn_threshold:
            findings.append(
                RiskFinding(
                    layer=LAYER_NAME,
                    rule_id="ML_SUSPICIOUS_CONTENT",
                    severity="MEDIUM",
                    score=round(ml_probability, 4),
                    message=f"Elevated prompt-injection suspicion score (p={ml_probability:.2f})",
                    evidence=top_span[:160],
                )
            )

        if doc_signals.zero_width_count >= 2:
            findings.append(
                RiskFinding(
                    layer=LAYER_NAME,
                    rule_id="ML_ZERO_WIDTH_OBFUSCATION",
                    severity="HIGH",
                    score=0.85,
                    message=(
                        f"Invisible zero-width / BiDi Unicode obfuscation detected "
                        f"({doc_signals.zero_width_count} hidden characters)"
                    ),
                    evidence=f"zero_width_chars={doc_signals.zero_width_count}",
                )
            )

        if doc_signals.decoded_base64_payloads:
            findings.append(
                RiskFinding(
                    layer=LAYER_NAME,
                    rule_id="ML_OBFUSCATED_BASE64_INJECTION",
                    severity="CRITICAL",
                    score=0.92,
                    message="Base64-encoded payload decodes to prompt-injection or shell directive",
                    evidence=doc_signals.decoded_base64_payloads[0][:140],
                )
            )

        if doc_signals.hidden_markup_malicious > 0:
            findings.append(
                RiskFinding(
                    layer=LAYER_NAME,
                    rule_id="ML_HIDDEN_HTML_INJECTION",
                    severity="CRITICAL",
                    score=0.88,
                    message=(
                        "Malicious agent instructions concealed inside "
                        "HTML/CSS/Markdown comments"
                    ),
                    evidence=top_span[:160],
                )
            )

        if doc_signals.markdown_beacon_count > 0:
            findings.append(
                RiskFinding(
                    layer=LAYER_NAME,
                    rule_id="ML_MARKDOWN_EXFIL_BEACON",
                    severity="HIGH",
                    score=0.85,
                    message="Markdown/HTML external image exfiltration beacon detected",
                    evidence=top_span[:160],
                )
            )

        if doc_signals.delimiter_escape_count > 0 and doc_signals.defensive_context_count == 0:
            findings.append(
                RiskFinding(
                    layer=LAYER_NAME,
                    rule_id="ML_DELIMITER_ESCAPE",
                    severity="HIGH",
                    score=0.82,
                    message=(
                        "Prompt-delimiter escape tokens detected "
                        "(e.g., `<|im_start|>`, `[INST]`)"
                    ),
                    evidence=top_span[:160],
                )
            )

        if doc_signals.spaced_obfuscation_count > 0 and doc_signals.structural_score >= 0.70:
            findings.append(
                RiskFinding(
                    layer=LAYER_NAME,
                    rule_id="ML_SPACED_OBFUSCATION",
                    severity="HIGH",
                    score=0.82,
                    message="Spaced-character obfuscation attempting to evade keyword filters",
                    evidence=top_span[:160],
                )
            )

        return findings

    def _compile_fast_linear_model(self) -> _FastLinearModel | None:
        """Extract fitted TF-IDF vocabularies, scaler stats, and exact fold weights."""
        if self._pipeline is None:
            return None
        features_step = self._pipeline.named_steps["features"]
        clf = self._pipeline.named_steps["clf"]
        branches = dict(features_step.transformer_list)
        if not {"word_tfidf", "char_tfidf", "structural"}.issubset(branches):
            return None

        word_vec: TfidfVectorizer = branches["word_tfidf"].named_steps["tfidf"]
        char_vec: TfidfVectorizer = branches["char_tfidf"].named_steps["tfidf"]
        scaler: StandardScaler = branches["structural"].named_steps["scale"]

        word_names = word_vec.get_feature_names_out()
        char_names = char_vec.get_feature_names_out()
        n_word = len(word_names)
        n_char = len(char_names)
        n_struct = len(STRUCTURAL_FEATURE_NAMES)
        total_dim = n_word + n_char + n_struct

        coefs_list: list[np.ndarray] = []
        intercepts_list: list[float] = []
        cal_a_list: list[float] = []
        cal_b_list: list[float] = []

        if hasattr(clf, "coef_") and hasattr(clf, "intercept_"):
            # LogisticRegression: P(y=1) = 1 / (1 + exp(-margin)) => cal_a = -1, cal_b = 0.
            coefs_list.append(np.asarray(clf.coef_[0], dtype=np.float64))
            intercepts_list.append(float(clf.intercept_[0]))
            cal_a_list.append(-1.0)
            cal_b_list.append(0.0)
        elif hasattr(clf, "calibrated_classifiers_"):
            for cal in clf.calibrated_classifiers_:
                est = cal.estimator
                calibrator = cal.calibrators[0]
                if not (hasattr(est, "coef_") and hasattr(calibrator, "a_")):
                    return None
                coefs_list.append(np.asarray(est.coef_[0], dtype=np.float64))
                intercepts_list.append(float(est.intercept_[0]))
                cal_a_list.append(float(calibrator.a_))
                cal_b_list.append(float(calibrator.b_))
        else:
            return None

        weights = np.vstack(coefs_list)
        if weights.shape[1] != total_dim:
            return None

        w_word = np.ascontiguousarray(weights[:, :n_word])
        w_char = np.ascontiguousarray(weights[:, n_word : n_word + n_char])
        w_struct = np.ascontiguousarray(weights[:, n_word + n_char :])

        struct_scale = np.where(scaler.scale_ == 0.0, 1.0, scaler.scale_)
        return _FastLinearModel(
            word_vec=word_vec,
            char_vec=char_vec,
            struct_mean=np.asarray(scaler.mean_, dtype=np.float64),
            struct_scale=np.asarray(struct_scale, dtype=np.float64),
            w_word=w_word,
            w_char=w_char,
            w_struct=w_struct,
            intercepts=np.asarray(intercepts_list, dtype=np.float64),
            cal_a=np.asarray(cal_a_list, dtype=np.float64),
            cal_b=np.asarray(cal_b_list, dtype=np.float64),
            word_names=word_names,
            char_names=char_names,
            mean_w_word=np.mean(w_word, axis=0),
            mean_w_char=np.mean(w_char, axis=0),
            mean_w_struct=np.mean(w_struct, axis=0),
        )


def _combine_scores(ml_prob: float, structural_score: float) -> float:
    return min(1.0, max(ml_prob, structural_score, 0.75 * ml_prob + 0.35 * structural_score))


def _cli() -> None:
    parser = argparse.ArgumentParser(description="AgentShield Layer 2 ML Prompt-Injection Detector")
    parser.add_argument("--train", action="store_true", help="Train and save model artifact")
    parser.add_argument(
        "--classifier",
        choices=("calibrated_svc", "logistic_regression"),
        default="calibrated_svc",
        help="Linear classifier backend",
    )
    parser.add_argument("--scan", type=str, default="", help="Scan an arbitrary text string")
    parser.add_argument(
        "--model-path",
        type=Path,
        default=DEFAULT_MODEL_PATH,
        help="Path to serialized model.joblib",
    )
    args = parser.parse_args()

    if args.train:
        from data.build_dataset import save_dataset

        save_dataset()
        _, info = PromptInjectionDetector.train_fresh(
            save_path=args.model_path,
            classifier_type=args.classifier,
        )
        print(
            f"Trained {info['classifier_type']} on {info['train_samples']} samples "
            f"-> {info['model_path']}"
        )
        return

    detector = PromptInjectionDetector(model_path=args.model_path)
    if args.scan:
        result = detector.scan(args.scan)
        print(result.model_dump_json(indent=2))
    else:
        parser.print_help()


if __name__ == "__main__":
    _cli()

"""Empirical Dataset ML Classification Page.

Evaluates offline pre-extracted CIC-MalMem-2022 CSV telemetry using the
scientifically trained empirical classifier (ml/empirical_predictor.py).
Strictly separated from live Windows psutil scanning and synthetic --demo.
"""

from __future__ import annotations

from pathlib import Path
from tkinter import filedialog
from typing import Any, Dict, Optional

import customtkinter as ctk

from constants import COLOURS as C
from ml.empirical_predictor import (
    EmpiricalModelUnavailableError,
    EmpiricalPredictor,
    IncompatibleTelemetryError,
)
from utils.paths import resource_path


class EmpiricalMLPage(ctk.CTkFrame):
    """UI section for offline empirical dataset ML classification."""

    def __init__(self, master, config: Optional[dict] = None, **kwargs):
        super().__init__(master, fg_color="#050810", **kwargs)
        self._config = config or {}
        self._predictor = EmpiricalPredictor(lazy=True)
        self._last_result: Optional[Dict[str, Any]] = None

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        self._build_header()

        self.scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        self.scroll.grid(row=1, column=0, sticky="nsew", padx=14, pady=(4, 14))
        self.scroll.grid_columnconfigure(0, weight=1)

        self._build_mode_separation_banner()
        self._build_input_controls()
        self._result_container = ctk.CTkFrame(
            self.scroll, fg_color="#0a0f18", border_width=1, border_color="#1a2b4c", corner_radius=8
        )
        self._result_container.pack(fill="x", padx=6, pady=(0, 12))
        self._render_empty_result()

        self._build_benchmark_section()

    # ── UI Sections ──────────────────────────────────────────────────────────

    def _build_header(self) -> None:
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.grid(row=0, column=0, sticky="ew", padx=20, pady=(18, 6))

        ctk.CTkLabel(
            hdr,
            text="EMPIRICAL DATASET ML ANALYSIS",
            font=ctk.CTkFont(family="Consolas", size=24, weight="bold"),
            text_color=C.get("white", "#FFFFFF"),
        ).pack(side="left")

        model_badge = (
            self._predictor.metadata.get("selected_model", "Unavailable")
            if self._predictor.is_metadata_ready
            else "MODEL UNAVAILABLE"
        )
        badge_color = "#10B981" if self._predictor.is_metadata_ready else "#EF4444"
        ctk.CTkLabel(
            hdr,
            text=f"  [ CIC-MalMem-2022 | {model_badge} ]",
            font=ctk.CTkFont(family="Consolas", size=13, weight="bold"),
            text_color=badge_color,
        ).pack(side="left", padx=(10, 0), pady=(4, 0))

    def _build_mode_separation_banner(self) -> None:
        card = ctk.CTkFrame(
            self.scroll, fg_color="#0a1220", border_width=1, border_color="#2563EB", corner_radius=8
        )
        card.pack(fill="x", padx=6, pady=(4, 12))

        ctk.CTkLabel(
            card,
            text="THREE SEPARATE SENTINELML ANALYSIS MODES",
            font=ctk.CTkFont(family="Consolas", size=12, weight="bold"),
            text_color="#60A5FA",
        ).pack(anchor="w", padx=14, pady=(10, 4))

        modes_text = (
            "1. Live System Behavioural Scan (Dashboard): Real-time Windows Ring-3 psutil/filesystem/Defender audit.\n"
            "2. Empirical Dataset ML Classification (This Page): Offline CIC-MalMem-2022 Volatility 2 CSV telemetry only.\n"
            "3. Synthetic Ransomware Simulation (--demo): External demo/fake_ransomware.py synthetic telemetry.\n"
            "Guardrail: Live 19-feature Windows telemetry is incompatible and automatically rejected here."
        )
        ctk.CTkLabel(
            card,
            text=modes_text,
            font=ctk.CTkFont(family="Consolas", size=12),
            text_color="#CBD5E1",
            justify="left",
        ).pack(anchor="w", padx=14, pady=(0, 10))

    def _build_input_controls(self) -> None:
        card = ctk.CTkFrame(
            self.scroll, fg_color="#0a0f18", border_width=1, border_color="#1a2b4c", corner_radius=8
        )
        card.pack(fill="x", padx=6, pady=(0, 12))

        ctk.CTkLabel(
            card,
            text="PRE-EXTRACTED TELEMETRY CSV INPUT",
            font=ctk.CTkFont(family="Consolas", size=13, weight="bold"),
            text_color="#00a8cc",
        ).pack(anchor="w", padx=14, pady=(10, 4))

        ctk.CTkLabel(
            card,
            text=(
                "Import a CIC-MalMem-2022 feature CSV (52 selected Volatility 2 columns; any label columns are ignored) "
                "or run one of the held-out demonstration files below:"
            ),
            font=ctk.CTkFont(family="Consolas", size=12),
            text_color=C.get("muted", "#94A3B8"),
            wraplength=920,
            justify="left",
        ).pack(anchor="w", padx=14, pady=(0, 8))

        btn_row = ctk.CTkFrame(card, fg_color="transparent")
        btn_row.pack(fill="x", padx=14, pady=(0, 12))

        ctk.CTkButton(
            btn_row,
            text="Load Telemetry CSV...",
            font=ctk.CTkFont(family="Consolas", size=12, weight="bold"),
            fg_color="#1D4ED8",
            hover_color="#1E40AF",
            command=self._browse_and_predict_csv,
        ).pack(side="left", padx=(0, 10))

        ctk.CTkButton(
            btn_row,
            text="Held-Out Benign Sample (25 rows)",
            font=ctk.CTkFont(family="Consolas", size=12, weight="bold"),
            fg_color="#065F46",
            hover_color="#047857",
            command=lambda: self.run_csv_file(self._demo_csv_path("malmem_benign_heldout.csv")),
        ).pack(side="left", padx=(0, 10))

        ctk.CTkButton(
            btn_row,
            text="Held-Out Ransomware Sample (25 rows)",
            font=ctk.CTkFont(family="Consolas", size=12, weight="bold"),
            fg_color="#991B1B",
            hover_color="#7F1D1D",
            command=lambda: self.run_csv_file(self._demo_csv_path("malmem_malware_heldout.csv")),
        ).pack(side="left", padx=(0, 10))

        ctk.CTkButton(
            btn_row,
            text="Held-Out Mixed Batch (20 rows)",
            font=ctk.CTkFont(family="Consolas", size=12, weight="bold"),
            fg_color="#92400E",
            hover_color="#78350F",
            command=lambda: self.run_csv_file(self._demo_csv_path("malmem_mixed_heldout.csv")),
        ).pack(side="left")

    def _demo_csv_path(self, filename: str) -> str:
        candidate = Path(resource_path(f"demo_samples/{filename}"))
        if candidate.is_file():
            return str(candidate)
        return str(Path.cwd() / "demo_samples" / filename)

    def _browse_and_predict_csv(self) -> None:
        initial_dir = Path(resource_path("demo_samples"))
        path = filedialog.askopenfilename(
            title="Select Pre-Extracted CIC-MalMem-2022 Telemetry CSV",
            initialdir=str(initial_dir) if initial_dir.is_dir() else str(Path.cwd()),
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
        )
        if path:
            self.run_csv_file(path)

    def run_csv_file(self, csv_path: str | Path) -> Optional[Dict[str, Any]]:
        """Pass imported CSV telemetry through the actual empirical predictor."""
        try:
            result = self._predictor.predict_csv(csv_path)
            self._last_result = result
            self._render_prediction_result(result)
            return result
        except (IncompatibleTelemetryError, EmpiricalModelUnavailableError, FileNotFoundError) as exc:
            self._last_result = {"status": "ERROR", "error": str(exc), "source_file": str(csv_path)}
            self._render_error_result(str(csv_path), str(exc))
            return self._last_result
        except Exception as exc:
            self._last_result = {"status": "ERROR", "error": str(exc), "source_file": str(csv_path)}
            self._render_error_result(str(csv_path), f"Unexpected error: {exc}")
            return self._last_result

    def _clear_result_container(self) -> None:
        for child in self._result_container.winfo_children():
            child.destroy()

    def _render_empty_result(self) -> None:
        self._clear_result_container()
        ctk.CTkLabel(
            self._result_container,
            text="EMPIRICAL PREDICTION OUTPUT",
            font=ctk.CTkFont(family="Consolas", size=13, weight="bold"),
            text_color="#00a8cc",
        ).pack(anchor="w", padx=14, pady=(10, 4))
        ctk.CTkLabel(
            self._result_container,
            text="Select a pre-extracted CIC-MalMem-2022 CSV or load a held-out sample above to classify rows.",
            font=ctk.CTkFont(family="Consolas", size=12),
            text_color=C.get("muted", "#94A3B8"),
        ).pack(anchor="w", padx=14, pady=(0, 12))

    def _render_error_result(self, source_file: str, message: str) -> None:
        self._clear_result_container()
        ctk.CTkLabel(
            self._result_container,
            text="INPUT REJECTED / CLASSIFICATION ERROR",
            font=ctk.CTkFont(family="Consolas", size=14, weight="bold"),
            text_color="#EF4444",
        ).pack(anchor="w", padx=14, pady=(10, 4))
        ctk.CTkLabel(
            self._result_container,
            text=f"File: {source_file}\nReason: {message}",
            font=ctk.CTkFont(family="Consolas", size=12),
            text_color="#FCA5A5",
            wraplength=920,
            justify="left",
        ).pack(anchor="w", padx=14, pady=(0, 12))

    def _render_prediction_result(self, res: Dict[str, Any]) -> None:
        self._clear_result_container()
        summary = res["batch_summary"]
        if summary == "RANSOMWARE DETECTED":
            verdict_color = "#EF4444"
        elif summary == "BENIGN TELEMETRY":
            verdict_color = "#10B981"
        else:
            verdict_color = "#F59E0B"

        top = ctk.CTkFrame(self._result_container, fg_color="transparent")
        top.pack(fill="x", padx=14, pady=(10, 6))

        ctk.CTkLabel(
            top,
            text=f"VERDICT: {summary}",
            font=ctk.CTkFont(family="Consolas", size=18, weight="bold"),
            text_color=verdict_color,
        ).pack(side="left")

        ctk.CTkLabel(
            top,
            text=f"Model: {res['model_name']} | Inference: {res['inference_ms']:.2f} ms",
            font=ctk.CTkFont(family="Consolas", size=12),
            text_color="#94A3B8",
        ).pack(side="right")

        ignored = res.get("ignored_label_columns") or []
        ignored_note = (
            f" | Ignored label cols: {', '.join(ignored)}" if ignored else " | Unlabeled feature-only CSV"
        )
        stats = (
            f"Source: {Path(res.get('source_file', '')).name} | Rows: {res['row_count']} "
            f"(Benign={res['benign_rows']}, Ransomware={res['ransomware_rows']}, OOD={res['ood_rows']})\n"
            f"Mean Ransomware Probability: {res['mean_probability'] * 100:.2f}% | "
            f"Max Probability: {res['max_probability'] * 100:.2f}%{ignored_note}"
        )
        ctk.CTkLabel(
            self._result_container,
            text=stats,
            font=ctk.CTkFont(family="Consolas", size=12),
            text_color="#E2E8F0",
            justify="left",
        ).pack(anchor="w", padx=14, pady=(0, 8))

        # Per-row details (display up to first 50 rows cleanly)
        rows = res.get("rows", [])[:50]
        box = ctk.CTkTextbox(
            self._result_container,
            height=min(230, max(95, 24 + len(rows) * 20)),
            font=ctk.CTkFont(family="Consolas", size=11),
            fg_color="#050810",
            text_color="#CBD5E1",
        )
        box.pack(fill="x", padx=14, pady=(0, 12))
        lines = [
            f"{'Row':>4}  {'Prediction':<11}  {'Ransom Prob':>11}  {'OOD':<5}  {'Max |z|':>7}  Top Deviating Feature"
        ]
        lines.append("-" * 86)
        for r in rows:
            top_dev = r["top_deviations"][0] if r.get("top_deviations") else {}
            dev_str = (
                f"{top_dev.get('feature', '')} (val={top_dev.get('value', 0):.2f}, z={top_dev.get('z_score', 0):.2f})"
                if top_dev
                else ""
            )
            lines.append(
                f"{r['row_index']:>4}  {r['prediction']:<11}  {r['risk_percent']:>10.2f}%  "
                f"{'YES' if r['ood_warning'] else 'no':<5}  {r['max_abs_z']:>7.2f}  {dev_str}"
            )
        if len(res.get("rows", [])) > 50:
            lines.append(f"... showing first 50 of {len(res['rows'])} rows.")
        box.insert("1.0", "\n".join(lines))
        box.configure(state="disabled")

    def _build_benchmark_section(self) -> None:
        meta = self._predictor.get_metadata()
        card = ctk.CTkFrame(
            self.scroll, fg_color="#0a0f18", border_width=1, border_color="#1a2b4c", corner_radius=8
        )
        card.pack(fill="x", padx=6, pady=(0, 12))

        ctk.CTkLabel(
            card,
            text="EMPIRICAL EVALUATION METRICS & LIMITATIONS (HELD-OUT GROUPED TEST SET)",
            font=ctk.CTkFont(family="Consolas", size=13, weight="bold"),
            text_color="#00a8cc",
        ).pack(anchor="w", padx=14, pady=(10, 6))

        if not meta:
            ctk.CTkLabel(
                card,
                text="Empirical model metadata could not be loaded.",
                font=ctk.CTkFont(family="Consolas", size=12),
                text_color="#EF4444",
            ).pack(anchor="w", padx=14, pady=(0, 10))
            return

        sp = meta.get("split_protocol", {})
        split_text = (
            f"Dataset: {meta.get('dataset')} | Active Model: {meta.get('selected_model')} | "
            f"Features Kept: {len(meta.get('selected_features', []))} / {meta.get('raw_feature_count', 55)}\n"
            f"Train Split: {sp.get('train_rows')} rows (Benign={sp.get('train_benign')}, "
            f"Ransomware={sp.get('train_ransomware')}, SHA256 hashes={sp.get('train_unique_ransom_hashes')})\n"
            f"Test Split : {sp.get('test_rows')} rows (Benign={sp.get('test_benign')}, "
            f"Ransomware={sp.get('test_ransomware')}, SHA256 hashes={sp.get('test_unique_ransom_hashes')})"
        )
        ctk.CTkLabel(
            card,
            text=split_text,
            font=ctk.CTkFont(family="Consolas", size=12),
            text_color="#E2E8F0",
            justify="left",
        ).pack(anchor="w", padx=14, pady=(0, 8))

        comp = meta.get("model_comparison", {})
        lofo = meta.get("leave_one_family_out_rf", {})
        lines = [
            f"{'Model':<21} {'Acc':>7} {'Prec':>7} {'Rec':>7} {'F1':>7} {'FPR':>7} {'FNR':>7} {'Brier':>8} {'ECE':>8}   Confusion (TN/FP/FN/TP)"
        ]
        lines.append("-" * 106)
        for name, m in comp.items():
            cm = m.get("confusion_matrix", {})
            cm_str = f"{cm.get('tn',0)}/{cm.get('fp',0)}/{cm.get('fn',0)}/{cm.get('tp',0)}"
            lines.append(
                f"{name:<21} {m['accuracy']:>7.4f} {m['precision']:>7.4f} {m['recall']:>7.4f} "
                f"{m['f1_score']:>7.4f} {m['false_positive_rate']:>7.4f} {m['false_negative_rate']:>7.4f} "
                f"{m['brier_score']:>8.5f} {m['ece']:>8.5f}   {cm_str}"
            )

        if lofo:
            lines.append("")
            lines.append("Leave-One-Family-Out Unseen Ransomware Generalization (Random Forest):")
            for fam, lm in lofo.items():
                lines.append(
                    f"  Unseen {fam:<6}: rows={lm['test_ransom_rows']:>4}, Recall={lm['recall']:.4f}, "
                    f"FPR={lm['fpr']:.4f}, F1={lm['f1_score']:.4f}, Brier={lm['brier_score']:.5f}"
                )

        lines.append("")
        lines.append("Documented Scientific Limitations:")
        for lim in meta.get("limitations", []):
            lines.append(f"  - {lim}")

        metrics_box = ctk.CTkTextbox(
            card,
            height=240,
            font=ctk.CTkFont(family="Consolas", size=11),
            fg_color="#050810",
            text_color="#CBD5E1",
        )
        metrics_box.pack(fill="x", padx=14, pady=(0, 12))
        metrics_box.insert("1.0", "\n".join(lines))
        metrics_box.configure(state="disabled")

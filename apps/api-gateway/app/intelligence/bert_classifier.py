"""Hugging Face BERT sequence classifier for Cloud Zeus security findings."""
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
from typing import Any

from app.intelligence.redaction import redact_sensitive_text
from app.intelligence.schemas import ClassificationResultSchema, ThreatTaxonomyEnum

BERT_TAXONOMY: list[ThreatTaxonomyEnum] = [
    ThreatTaxonomyEnum.BENIGN,
    ThreatTaxonomyEnum.SUSPICIOUS_IDENTITY_ACTIVITY,
    ThreatTaxonomyEnum.MALICIOUS_CONTENT,
    ThreatTaxonomyEnum.PUBLIC_RESOURCE_EXPOSURE,
    ThreatTaxonomyEnum.PRIVILEGE_ESCALATION_SIGNAL,
    ThreatTaxonomyEnum.POSSIBLE_DATA_EXFILTRATION,
    ThreatTaxonomyEnum.SUSPICIOUS_NETWORK_ACTIVITY,
    ThreatTaxonomyEnum.UNKNOWN,
]

DEFAULT_BASE_MODEL = "prajjwal1/bert-tiny"


@dataclass
class BertConfigSettings:
    model_path: str | None = None
    model_name: str = DEFAULT_BASE_MODEL
    model_version: str = "bert-sec-baseline-0.1.0"
    temperature: float = 1.15
    max_length: int = 256
    use_onnx: bool = False


def build_local_bert_fixture(output_dir: str | Path) -> Path:
    """Create a real, deterministic, tiny PyTorch/Transformers BertForSequenceClassification checkpoint for tests."""
    import torch
    from transformers import BertConfig, BertForSequenceClassification

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    torch.manual_seed(42)
    cfg = BertConfig(
        vocab_size=256,
        hidden_size=32,
        num_hidden_layers=1,
        num_attention_heads=2,
        intermediate_size=64,
        max_position_embeddings=128,
        num_labels=len(BERT_TAXONOMY),
        id2label={i: lbl.value for i, lbl in enumerate(BERT_TAXONOMY)},
        label2id={lbl.value: i for i, lbl in enumerate(BERT_TAXONOMY)},
    )
    model = BertForSequenceClassification(cfg)
    model.eval()
    model.save_pretrained(out)
    return out


def _hash_tokenize(text: str, max_length: int = 128, vocab_size: int = 256) -> list[int]:
    """Deterministic subword-free fallback tokenizer for offline tiny-BERT test fixtures without vocab.txt."""
    tokens = [1]  # [CLS]-like start
    for word in text.lower().split()[: max_length - 2]:
        digest = hashlib.sha256(word.encode("utf-8")).digest()
        token_id = 4 + (int.from_bytes(digest[:2], "big") % (vocab_size - 5))
        tokens.append(token_id)
    tokens.append(2)  # [SEP]-like end
    return tokens


class BertClassifier:
    """Runs genuine Transformers/PyTorch (or ONNX Runtime) BERT inference with explicit error reporting."""

    def __init__(self, settings: BertConfigSettings | None = None):
        self.settings = settings or BertConfigSettings(
            model_path=os.getenv("ZEUS_BERT_MODEL_PATH") or None,
        )
        self._model: Any = None
        self._tokenizer: Any = None
        self._ort_session: Any = None
        self._load_error: str | None = None
        self._is_tiny_fixture = False

        if self.settings.model_path:
            self.load(self.settings.model_path)

    @property
    def is_ready(self) -> bool:
        return self._model is not None or self._ort_session is not None

    @property
    def load_error(self) -> str | None:
        return self._load_error

    def load(self, model_path: str) -> None:
        path = Path(model_path)
        if not path.exists():
            self._load_error = f"BERT model artifact not found at {model_path}"
            return
        try:
            if self.settings.use_onnx and path.suffix == ".onnx":
                import onnxruntime as ort
                from transformers import AutoTokenizer

                self._ort_session = ort.InferenceSession(str(path))
                parent = path.parent
                if (parent / "vocab.txt").exists() or (parent / "tokenizer.json").exists():
                    self._tokenizer = AutoTokenizer.from_pretrained(str(parent))
                self._load_error = None
                return

            from transformers import AutoModelForSequenceClassification, AutoTokenizer

            self._model = AutoModelForSequenceClassification.from_pretrained(str(path))
            self._model.eval()
            if (path / "vocab.txt").exists() or (path / "tokenizer.json").exists():
                self._tokenizer = AutoTokenizer.from_pretrained(str(path))
                self._is_tiny_fixture = False
            else:
                self._tokenizer = None
                self._is_tiny_fixture = True
            self._load_error = None
        except Exception as exc:
            self._model = None
            self._ort_session = None
            self._load_error = f"Failed to load BERT model: {exc}"

    def _calibrate(self, logits: list[float]) -> list[float]:
        import math

        temp = max(self.settings.temperature, 1e-3)
        scaled = [x / temp for x in logits]
        max_l = max(scaled)
        exps = [math.exp(x - max_l) for x in scaled]
        total = sum(exps) or 1.0
        return [e / total for e in exps]

    def classify(
        self,
        *,
        finding_id: str,
        tenant_id: str,
        title: str,
        description: str = "",
        finding_type: str = "",
        provider_service: str = "",
    ) -> ClassificationResultSchema:
        text = redact_sensitive_text(
            f"{provider_service} {finding_type} {title} {description}".strip(),
            max_length=2000,
        )
        if not text:
            return ClassificationResultSchema(
                finding_id=finding_id,
                tenant_id=tenant_id,
                label=ThreatTaxonomyEnum.UNKNOWN,
                confidence=0.0,
                calibrated_probability=0.0,
                probabilities={},
                model_name=self.settings.model_name,
                model_version=self.settings.model_version,
                status="failed",
                error="Empty input text for BERT classification",
            )

        if not self.is_ready:
            return ClassificationResultSchema(
                finding_id=finding_id,
                tenant_id=tenant_id,
                label=ThreatTaxonomyEnum.UNKNOWN,
                confidence=0.0,
                calibrated_probability=0.0,
                probabilities={},
                model_name=self.settings.model_name,
                model_version=self.settings.model_version,
                status="unavailable",
                error=self._load_error or "BERT model not loaded; configure ZEUS_BERT_MODEL_PATH",
            )

        try:
            import torch

            if self._ort_session is not None:
                import numpy as np

                if self._tokenizer is not None:
                    encoded_np = self._tokenizer(
                        text,
                        truncation=True,
                        max_length=self.settings.max_length,
                        return_tensors="np",
                    )
                    inp = encoded_np["input_ids"].astype(np.int64)
                    mask = encoded_np["attention_mask"].astype(np.int64)
                else:
                    ids = _hash_tokenize(text, max_length=min(self.settings.max_length, 128))
                    inp = np.array([ids], dtype=np.int64)
                    mask = np.ones_like(inp, dtype=np.int64)
                logits_np = self._ort_session.run(
                    None, {"input_ids": inp, "attention_mask": mask}
                )[0][0]
                raw_logits = [float(x) for x in logits_np]
            else:
                if self._tokenizer is not None:
                    encoded = self._tokenizer(
                        text,
                        truncation=True,
                        max_length=self.settings.max_length,
                        return_tensors="pt",
                    )
                else:
                    vocab_size = int(getattr(self._model.config, "vocab_size", 256))
                    ids = _hash_tokenize(
                        text,
                        max_length=min(self.settings.max_length, 128),
                        vocab_size=vocab_size,
                    )
                    encoded = {
                        "input_ids": torch.tensor([ids], dtype=torch.long),
                        "attention_mask": torch.ones((1, len(ids)), dtype=torch.long),
                    }
                with torch.no_grad():
                    out = self._model(**encoded)
                    raw_logits = [float(x) for x in out.logits[0].tolist()]

            probs = self._calibrate(raw_logits)
            # Align length with taxonomy
            probs_map = {
                BERT_TAXONOMY[i].value: round(probs[i], 6)
                for i in range(min(len(probs), len(BERT_TAXONOMY)))
            }
            best_idx = max(range(len(probs)), key=lambda i: probs[i])
            best_label = (
                BERT_TAXONOMY[best_idx]
                if best_idx < len(BERT_TAXONOMY)
                else ThreatTaxonomyEnum.UNKNOWN
            )
            best_prob = float(probs[best_idx])

            return ClassificationResultSchema(
                finding_id=finding_id,
                tenant_id=tenant_id,
                label=best_label,
                confidence=round(best_prob, 4),
                calibrated_probability=round(best_prob, 4),
                probabilities=probs_map,
                model_name=self.settings.model_name,
                model_version=self.settings.model_version,
                status="completed",
            )
        except Exception as exc:
            return ClassificationResultSchema(
                finding_id=finding_id,
                tenant_id=tenant_id,
                label=ThreatTaxonomyEnum.UNKNOWN,
                confidence=0.0,
                calibrated_probability=0.0,
                probabilities={},
                model_name=self.settings.model_name,
                model_version=self.settings.model_version,
                status="failed",
                error=f"BERT inference error: {exc}",
            )

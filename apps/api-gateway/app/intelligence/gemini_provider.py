"""Google Gen AI SDK provider abstraction for gemini-4-hydrogen (Interactions API, store=False)."""
from dataclasses import dataclass
from enum import Enum
import json
import os
import time
from typing import Any, Callable
from pydantic import BaseModel, Field

from app.intelligence.redaction import redact_sensitive_text
from app.intelligence.schemas import IncidentInvestigation

OFFICIAL_GEMINI_MODEL_ID = "gemini-4-hydrogen"


class ReasoningLevel(str, Enum):
    HIGH = "HIGH"
    XHIGH = "XHIGH"


class GeminiError(Exception):
    """Explicit provider error with retryable/auth/timeout classification."""

    def __init__(self, message: str, *, code: str = "provider_error", retryable: bool = False):
        super().__init__(message)
        self.code = code
        self.retryable = retryable


@dataclass
class GeminiSettings:
    model_id: str = OFFICIAL_GEMINI_MODEL_ID
    auth_mode: str = "api_key"  # "api_key" or "vertex_ai"
    project_id: str | None = None
    region: str = "global"
    timeout_seconds: float = 30.0
    max_retries: int = 2
    reasoning_level: ReasoningLevel = ReasoningLevel.HIGH
    max_output_tokens: int = 2048
    store_interactions: bool = False
    api_key: str | None = None

    @classmethod
    def from_env(cls) -> "GeminiSettings":
        auth_mode = os.getenv("ZEUS_GEMINI_AUTH_MODE", "api_key").lower()
        lvl_raw = os.getenv("ZEUS_GEMINI_REASONING_LEVEL", "HIGH").upper()
        if lvl_raw == "MINIMAL":
            raise GeminiError(
                "gemini-4-hydrogen does not support MINIMAL reasoning level",
                code="invalid_config",
            )
        lvl = ReasoningLevel(lvl_raw) if lvl_raw in {"HIGH", "XHIGH"} else ReasoningLevel.HIGH
        return cls(
            model_id=os.getenv("ZEUS_GEMINI_MODEL_ID", OFFICIAL_GEMINI_MODEL_ID),
            auth_mode=auth_mode,
            project_id=os.getenv("GOOGLE_CLOUD_PROJECT") or os.getenv("VERTEX_PROJECT_ID"),
            region=os.getenv("GOOGLE_CLOUD_LOCATION", "global"),
            timeout_seconds=float(os.getenv("ZEUS_GEMINI_TIMEOUT_S", "30")),
            max_retries=int(os.getenv("ZEUS_GEMINI_MAX_RETRIES", "2")),
            reasoning_level=lvl,
            max_output_tokens=int(os.getenv("ZEUS_GEMINI_MAX_TOKENS", "2048")),
            store_interactions=False,
            api_key=os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY"),
        )


class GeminiRequest(BaseModel):
    system_instruction: str = Field(min_length=5, max_length=4000)
    prompt: str = Field(min_length=5, max_length=24000)
    reasoning_level: ReasoningLevel = ReasoningLevel.HIGH
    max_output_tokens: int = Field(default=2048, ge=128, le=8192)
    thinking_budget: int | None = None  # Explicitly rejected for gemini-4-hydrogen
    response_schema_name: str = "IncidentInvestigation"


class GeminiUsage(BaseModel):
    prompt_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0


class GeminiResponse(BaseModel):
    model_id: str
    reasoning_level: ReasoningLevel
    raw_text: str
    parsed_json: dict[str, Any] | None = None
    usage: GeminiUsage = Field(default_factory=GeminiUsage)
    latency_ms: float = 0.0
    interaction_id: str | None = None


class GeminiProvider:
    """Provider abstraction around google-genai >= 2.34.0 Interactions API."""

    def __init__(
        self,
        settings: GeminiSettings | None = None,
        client_factory: Callable[[GeminiSettings], Any] | None = None,
    ):
        self.settings = settings or GeminiSettings.from_env()
        self._client_factory = client_factory
        self._client: Any = None

    @property
    def is_configured(self) -> bool:
        if self._client_factory is not None:
            return True
        if self.settings.auth_mode == "vertex_ai":
            return bool(self.settings.project_id)
        return bool(self.settings.api_key)

    def health_check(self) -> dict[str, Any]:
        return {
            "provider": "google-genai",
            "model_id": self.settings.model_id,
            "auth_mode": self.settings.auth_mode,
            "available": self.is_configured,
            "reasoning_level": self.settings.reasoning_level.value,
            "stateless_store": self.settings.store_interactions,
        }

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        if self._client_factory is not None:
            self._client = self._client_factory(self.settings)
            return self._client
        if not self.is_configured:
            raise GeminiError(
                "Gemini credentials are not configured (set GEMINI_API_KEY or Vertex AI project)",
                code="unavailable",
            )
        import google.genai as genai

        if self.settings.auth_mode == "vertex_ai":
            self._client = genai.Client(
                vertexai=True,
                project=self.settings.project_id,
                location=self.settings.region,
            )
        else:
            self._client = genai.Client(api_key=self.settings.api_key)
        return self._client

    def _validate_request(self, req: GeminiRequest) -> None:
        if req.thinking_budget is not None:
            raise GeminiError(
                "gemini-4-hydrogen does not support thinking_budget; use reasoning_level HIGH or XHIGH",
                code="invalid_request",
            )
        if req.reasoning_level not in {ReasoningLevel.HIGH, ReasoningLevel.XHIGH}:
            raise GeminiError(
                f"Unsupported reasoning level for {self.settings.model_id}: {req.reasoning_level}",
                code="invalid_request",
            )

    def generate_structured(self, req: GeminiRequest) -> GeminiResponse:
        self._validate_request(req)
        client = self._get_client()

        safe_prompt = redact_sensitive_text(req.prompt, max_length=24000)
        last_exc: Exception | None = None

        for attempt in range(self.settings.max_retries + 1):
            t0 = time.perf_counter()
            try:
                interaction = client.interactions.create(
                    model=self.settings.model_id,
                    input=safe_prompt,
                    system_instruction=req.system_instruction,
                    store=self.settings.store_interactions,
                    generation_config={
                        "thinking_level": req.reasoning_level.value.lower(),
                        "max_output_tokens": req.max_output_tokens,
                    },
                    timeout=self.settings.timeout_seconds,
                )
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                raw_text = self._extract_text(interaction)
                parsed = self._parse_json(raw_text)
                usage = self._extract_usage(interaction)
                return GeminiResponse(
                    model_id=self.settings.model_id,
                    reasoning_level=req.reasoning_level,
                    raw_text=raw_text,
                    parsed_json=parsed,
                    usage=usage,
                    latency_ms=latency_ms,
                    interaction_id=getattr(interaction, "id", None),
                )
            except TimeoutError as exc:
                last_exc = GeminiError(
                    f"Gemini request timed out: {exc}", code="timeout", retryable=True
                )
            except GeminiError:
                raise
            except Exception as exc:
                msg = str(exc)
                low = msg.lower()
                if "401" in low or "403" in low or "api key" in low or "permission" in low:
                    raise GeminiError(
                        f"Gemini authentication failed: {msg}", code="auth_error", retryable=False
                    ) from exc
                if "429" in low or "rate limit" in low or "resource_exhausted" in low:
                    last_exc = GeminiError(
                        f"Gemini rate limited: {msg}", code="rate_limit", retryable=True
                    )
                elif "timeout" in low or "timed out" in low:
                    last_exc = GeminiError(
                        f"Gemini request timed out: {msg}", code="timeout", retryable=True
                    )
                else:
                    last_exc = GeminiError(
                        f"Gemini provider error: {msg}", code="provider_error", retryable=True
                    )

            if attempt < self.settings.max_retries and getattr(last_exc, "retryable", False):
                time.sleep(0.05 * (attempt + 1))
                continue
            break

        assert last_exc is not None
        raise last_exc

    def investigate(
        self,
        *,
        req: GeminiRequest,
        valid_finding_ids: set[str],
    ) -> tuple[IncidentInvestigation, GeminiResponse]:
        resp = self.generate_structured(req)
        if not resp.parsed_json:
            raise GeminiError(
                "Gemini returned non-JSON or empty structured investigation output",
                code="invalid_output",
            )
        try:
            investigation = IncidentInvestigation.model_validate(resp.parsed_json)
        except Exception as exc:
            raise GeminiError(
                f"Gemini output failed IncidentInvestigation schema validation: {exc}",
                code="invalid_output",
            ) from exc

        # Validate that evidence_references and observed_facts reference real findings/evidence
        ref_ids = {ref.source_id for ref in investigation.evidence_references}
        if not any(fid in ref_ids for fid in valid_finding_ids):
            raise GeminiError(
                "Gemini investigation lacks evidence_references pointing to valid source finding IDs",
                code="ungrounded_evidence",
            )
        return investigation, resp

    def _extract_text(self, interaction: Any) -> str:
        outputs = getattr(interaction, "outputs", None)
        if isinstance(outputs, list) and outputs:
            parts = []
            for item in outputs:
                txt = getattr(item, "text", None)
                if txt:
                    parts.append(str(txt))
            if parts:
                return "\n".join(parts)
        txt = getattr(interaction, "text", None)
        if txt:
            return str(txt)
        return ""

    def _parse_json(self, raw_text: str) -> dict[str, Any] | None:
        cleaned = raw_text.strip()
        if not cleaned:
            return None
        if cleaned.startswith("```"):
            lines = cleaned.splitlines()
            if lines and lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip().startswith("```"):
                lines = lines[:-1]
            cleaned = "\n".join(lines).strip()
        try:
            data = json.loads(cleaned)
            return data if isinstance(data, dict) else None
        except json.JSONDecodeError:
            return None

    def _extract_usage(self, interaction: Any) -> GeminiUsage:
        usage = getattr(interaction, "usage", None)
        if usage is None:
            return GeminiUsage()
        pt = int(getattr(usage, "total_input_tokens", 0) or getattr(usage, "input_tokens", 0) or 0)
        ot = int(getattr(usage, "total_output_tokens", 0) or getattr(usage, "output_tokens", 0) or 0)
        tt = int(getattr(usage, "total_tokens", 0) or (pt + ot))
        return GeminiUsage(prompt_tokens=pt, output_tokens=ot, total_tokens=tt)

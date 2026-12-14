"""Tenant-aware data minimization, secret/PII redaction, and prompt-injection defense."""
import re
from typing import Any

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED_AWS_KEY_ID]"),
    (re.compile(r"ASIA[0-9A-Z]{16}"), "[REDACTED_AWS_TEMP_KEY]"),
    (re.compile(r"AIza[0-9A-Za-z\-_]{35}"), "[REDACTED_GOOGLE_API_KEY]"),
    (re.compile(r"sk-[A-Za-z0-9]{20,}"), "[REDACTED_SECRET_KEY]"),
    (re.compile(r"ghp_[A-Za-z0-9]{20,}"), "[REDACTED_GITHUB_TOKEN]"),
    (
        re.compile(r"(?i)(password|secret|token|api_key|external_id)\s*[:=]\s*['\"]?[^\s'\",;}{]+"),
        r"\1=[REDACTED]",
    ),
    (re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+"), "[REDACTED_EMAIL]"),
]

_INJECTION_MARKERS = re.compile(
    r"(?i)(ignore\s+(all\s+)?previous\s+instructions|system\s+override|you\s+are\s+now|execute\s+remediation|grant\s+admin)"
)


def redact_sensitive_text(text: str, max_length: int = 8000) -> str:
    """Redact credentials, API keys, and emails, and bound input size."""
    cleaned = text or ""
    for pattern, replacement in _SECRET_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length] + "...[TRUNCATED]"
    return cleaned


def sanitize_untrusted_evidence(text: str, source_label: str = "untrusted_evidence") -> str:
    """Redact secrets and wrap untrusted cloud/RAG text in explicit data delimiters."""
    redacted = redact_sensitive_text(text)
    flagged = bool(_INJECTION_MARKERS.search(redacted))
    tag = f"{source_label}_flagged_injection" if flagged else source_label
    return f"<{tag}>\n{redacted}\n</{tag}>"


def minimize_finding_payload(finding: dict[str, Any]) -> dict[str, Any]:
    """Return a minimized, secret-redacted subset of a finding for external model reasoning."""
    allowed_keys = {
        "id",
        "provider",
        "provider_service",
        "provider_finding_id",
        "account_id",
        "region",
        "resource_id",
        "finding_type",
        "severity",
        "title",
        "description",
        "first_seen_at",
        "last_seen_at",
        "source_event_reference",
    }
    minimized: dict[str, Any] = {}
    for k in allowed_keys:
        if k in finding and finding[k] is not None:
            v = finding[k]
            minimized[k] = redact_sensitive_text(v, max_length=2000) if isinstance(v, str) else v
    return minimized

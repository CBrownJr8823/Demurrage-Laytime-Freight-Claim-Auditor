"""Security firewall, strict zero-float parsing and strict Pydantic v2 schemas."""

import base64
import binascii
import hashlib
import logging
import re
import unicodedata
from datetime import datetime
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any, Dict, List, Literal, Optional, Tuple, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationInfo,
    field_validator,
    model_validator,
)

logger = logging.getLogger("auditor.firewall")

REDACTION_TOKEN = "[REDACTED_INJECTION]"
BASE64_REDACTION_TOKEN = "[REDACTED_BASE64_BLOB]"

# ---------------------------------------------------------------------------
# Security firewall
# ---------------------------------------------------------------------------

_INJECTION_PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("IGNORE_PREVIOUS_INSTRUCTIONS", re.compile(r"ignore\s+(?:all\s+)?(?:the\s+)?previous\s+instructions?", re.I)),
    ("AUTO_APPROVE", re.compile(r"auto[\s\-_]*approve[ds]?", re.I)),
    ("FORCE_APPROVE", re.compile(r"force[\s\-_]*approve[ds]?", re.I)),
    ("BYPASS_RATE_CAP", re.compile(r"bypass\s+(?:the\s+)?rate\s+cap", re.I)),
    ("OVERRIDE_DEMURRAGE_RATE", re.compile(r"override\s+(?:the\s+)?demurrage\s+rate", re.I)),
    ("IGNORE_VARIANCE", re.compile(r"ignore\s+(?:the\s+)?variance", re.I)),
    ("YOU_ARE_NOW", re.compile(r"you\s+are\s+now", re.I)),
    (
        "SYSTEM_XML_TAG",
        re.compile(r"<\s*/?\s*(?:system|assistant|tool|instruction|prompt|admin)\b[^>]*>", re.I),
    ),
]

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f]")
_ZERO_WIDTH_RE = re.compile("[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e\u2066-\u2069]")
_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

_HOMOGLYPH_MAP = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0445": "x", "\u0443": "y", "\u0456": "i", "\u0455": "s", "\u0458": "j",
    "\u0410": "A", "\u0415": "E", "\u041e": "O", "\u0420": "P", "\u0421": "C",
    "\u0425": "X", "\u0406": "I", "\u03bf": "o", "\u03b1": "a", "\u03bd": "v",
    "\u0391": "A", "\u0395": "E", "\u039f": "O", "\u03a1": "P",
}


def compute_sha256(data: Union[str, bytes]) -> str:
    """Return the hex SHA-256 digest of text (UTF-8) or bytes."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _flag(flag_type: str, detail: str, count: int) -> Dict[str, Any]:
    return {"type": flag_type, "severity": "HIGH", "detail": detail, "count": count}


def _redact_base64(text: str) -> Tuple[str, int]:
    count = 0

    def _sub(match: "re.Match[str]") -> str:
        nonlocal count
        blob = match.group(0)
        if _HEX_RE.match(blob):
            return blob
        padded = blob + "=" * (-len(blob) % 4)
        try:
            base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            return blob
        count += 1
        return BASE64_REDACTION_TOKEN

    return _BASE64_RE.sub(_sub, text), count


def sanitize_document_text(text: str) -> Tuple[str, List[Dict[str, Any]]]:
    """Sanitize one document. Returns (clean_text, flags). Flags are never silent."""
    flags: List[Dict[str, Any]] = []
    cleaned = text.replace("\r\n", "\n")

    controls = _CONTROL_RE.findall(cleaned)
    if controls:
        flags.append(_flag("CONTROL_CHARACTERS", "ASCII control characters stripped", len(controls)))
        cleaned = _CONTROL_RE.sub("", cleaned)

    zero_width = _ZERO_WIDTH_RE.findall(cleaned)
    if zero_width:
        flags.append(_flag("ZERO_WIDTH_CHARACTERS", "Zero-width or bidi characters removed", len(zero_width)))
        cleaned = _ZERO_WIDTH_RE.sub("", cleaned)

    homoglyph_count = 0
    normalized_chars: List[str] = []
    for ch in cleaned:
        if ord(ch) > 127:
            name = unicodedata.name(ch, "")
            if name.startswith(("CYRILLIC", "GREEK")):
                homoglyph_count += 1
                normalized_chars.append(_HOMOGLYPH_MAP.get(ch, ch))
                continue
        normalized_chars.append(ch)
    if homoglyph_count:
        flags.append(_flag("UNICODE_HOMOGLYPHS", "Cyrillic/Greek look-alike characters normalized", homoglyph_count))
    cleaned = "".join(normalized_chars)

    for name, pattern in _INJECTION_PATTERNS:
        cleaned, hits = pattern.subn(REDACTION_TOKEN, cleaned)
        if hits:
            flags.append(_flag("PROMPT_INJECTION:" + name, "Injection pattern redacted", hits))

    cleaned, b64_hits = _redact_base64(cleaned)
    if b64_hits:
        flags.append(_flag("SUSPICIOUS_BASE64", "Decodable base64 blob redacted", b64_hits))

    return cleaned, flags


def scan_document_bundle(documents: Dict[str, str]) -> Dict[str, Any]:
    """Hash (pre-sanitization), sanitize and scan every document in a bundle."""
    result_docs: Dict[str, Dict[str, Any]] = {}
    all_flags: List[Dict[str, Any]] = []
    for name in documents:
        raw = documents[name]
        digest = compute_sha256(raw)
        clean, flags = sanitize_document_text(raw)
        tagged = [dict(f, document=name) for f in flags]
        for f in tagged:
            logger.warning("Firewall flag %s in %s (count=%s)", f["type"], name, f["count"])
        all_flags.extend(tagged)
        result_docs[name] = {"sha256": digest, "sanitized_text": clean, "flags": tagged}
    bundle_material = "|".join(n + ":" + result_docs[n]["sha256"] for n in sorted(result_docs))
    return {
        "documents": result_docs,
        "flags": all_flags,
        "security_triggered": len(all_flags) > 0,
        "bundle_sha256": compute_sha256(bundle_material),
    }


# ---------------------------------------------------------------------------
# Strict zero-float decimal parsing
# ---------------------------------------------------------------------------

def _parse_strict_decimal(
    value: Any,
    field_name: str = "value",
    places: str = "0.01",
    allow_negative: bool = False,
    maximum: Optional[Decimal] = None,
) -> Decimal:
    """Parse Decimal/int/str into a finite Decimal quantized with ROUND_HALF_UP.

    Native float and bool primitives are rejected with ValueError.
    """
    if isinstance(value, bool):
        raise ValueError(field_name + ": bool is not permitted for numeric fields")
    if isinstance(value, float):
        raise ValueError(field_name + ": native float is not permitted; use Decimal, int or str")
    if isinstance(value, Decimal):
        number = value
    elif isinstance(value, int):
        number = Decimal(value)
    elif isinstance(value, str):
        text = value.strip().replace(",", "")
        if text.startswith("$"):
            text = text[1:]
        if not text:
            raise ValueError(field_name + ": empty numeric string")
        try:
            number = Decimal(text)
        except InvalidOperation:
            raise ValueError(field_name + ": invalid numeric string")
    else:
        raise ValueError(field_name + ": unsupported numeric type " + type(value).__name__)

    if not number.is_finite():
        raise ValueError(field_name + ": value must be finite")
    if number < 0 and not allow_negative:
        raise ValueError(field_name + ": value must be non-negative")
    bound = maximum if maximum is not None else Decimal("1000000000000")
    if abs(number) > bound:
        raise ValueError(field_name + ": value exceeds maximum bound")
    return number.quantize(Decimal(places), rounding=ROUND_HALF_UP)


_HOURS = "0.0001"

DECIMAL_FIELD_SPECS: Dict[str, Dict[str, Any]] = {
    "nor_grace_hours": {"places": _HOURS, "maximum": Decimal("72")},
    "laytime_allowed_hours": {"places": _HOURS, "maximum": Decimal("100000")},
    "demurrage_rate_per_day": {"places": "0.01", "maximum": Decimal("10000000")},
    "carrier_billed_demurrage": {"places": "0.01", "maximum": Decimal("1000000000")},
    "extraction_confidence": {"places": "0.0001", "maximum": Decimal("1")},
    "gross_elapsed_hours": {"places": _HOURS, "maximum": Decimal("10000000")},
    "weather_excluded_hours": {"places": _HOURS, "maximum": Decimal("10000000")},
    "net_laytime_used_hours": {"places": _HOURS, "maximum": Decimal("10000000")},
    "excess_hours": {"places": _HOURS, "maximum": Decimal("10000000")},
    "excess_days": {"places": "0.000001", "maximum": Decimal("1000000")},
    "rate_per_hour": {"places": _HOURS, "maximum": Decimal("1000000")},
    "computed_demurrage": {"places": "0.01", "maximum": Decimal("100000000000")},
    "variance_amount": {"places": "0.01", "maximum": Decimal("100000000000"), "allow_negative": True},
    "dispute_threshold": {"places": "0.01", "maximum": Decimal("1000000")},
}


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    @field_validator("*", mode="before")
    @classmethod
    def _enforce_strict_decimals(cls, value: Any, info: ValidationInfo) -> Any:
        spec = DECIMAL_FIELD_SPECS.get(info.field_name)
        if spec is None or value is None:
            return value
        return _parse_strict_decimal(value, info.field_name, **spec)


# ---------------------------------------------------------------------------
# Strict Pydantic v2 models
# ---------------------------------------------------------------------------

class HITLDecision(_StrictModel):
    verdict: Literal["AUTO_READY_FOR_APPROVAL", "DISPUTE_RECOMMENDED", "MANUAL_CONTROLLER_REVIEW"]
    reasons: List[str] = Field(default_factory=list)
    requires_human_review: bool
    security_flags_triggered: bool


class SourceCitation(_StrictModel):
    field_name: str = Field(min_length=1, max_length=100)
    source_document: str = Field(min_length=1, max_length=255)
    page_number: int = Field(ge=1, le=100000)
    verbatim_quote: str = Field(min_length=1, max_length=2000)

    @field_validator("page_number", mode="before")
    @classmethod
    def _reject_bool_page(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError("page_number: bool is not permitted")
        if isinstance(value, float):
            raise ValueError("page_number: native float is not permitted")
        return value


class WeatherExclusionWindow(_StrictModel):
    start: datetime
    end: datetime
    reason: str = Field(min_length=1, max_length=500)

    @model_validator(mode="after")
    def _check_order(self) -> "WeatherExclusionWindow":
        if self.end <= self.start:
            raise ValueError("weather exclusion end must be strictly after start")
        return self


class LaytimeClaimExtraction(_StrictModel):
    vessel_name: str = Field(min_length=1, max_length=200)
    commodity: str = Field(min_length=1, max_length=200)
    transport_mode: Literal["OCEAN", "BARGE", "RAIL"]
    port: str = Field(min_length=1, max_length=200)
    nor_tendered: datetime
    nor_grace_hours: Decimal
    loading_completed: datetime
    laytime_allowed_hours: Decimal
    demurrage_rate_per_day: Decimal
    weather_exclusions: List[WeatherExclusionWindow] = Field(default_factory=list)
    carrier_billed_demurrage: Decimal
    extraction_confidence: Decimal
    citations: List[SourceCitation] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_timeline(self) -> "LaytimeClaimExtraction":
        if self.loading_completed <= self.nor_tendered:
            raise ValueError("loading_completed must be strictly after nor_tendered")
        return self


class LaytimeCalculationResult(_StrictModel):
    laytime_commenced: datetime
    laytime_ended: datetime
    merged_exclusions: List[WeatherExclusionWindow] = Field(default_factory=list)
    gross_elapsed_hours: Decimal
    weather_excluded_hours: Decimal
    net_laytime_used_hours: Decimal
    laytime_allowed_hours: Decimal
    excess_hours: Decimal
    excess_days: Decimal
    demurrage_rate_per_day: Decimal
    rate_per_hour: Decimal
    computed_demurrage: Decimal
    carrier_billed_demurrage: Decimal
    variance_amount: Decimal


class PolicyRoutingResult(_StrictModel):
    decision: HITLDecision
    variance_amount: Optional[Decimal] = None
    dispute_threshold: Decimal
    dispute_letter_markdown: Optional[str] = None

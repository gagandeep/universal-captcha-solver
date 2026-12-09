from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class CaptchaType(str, Enum):
    RECAPTCHA_V2 = "recaptcha_v2"
    HCAPTCHA = "hcaptcha"
    TURNSTILE = "turnstile"
    IMAGE = "image"
    SLIDER = "slider"
    UNKNOWN = "unknown"


@dataclass
class DetectionResult:
    captcha_type: CaptchaType = CaptchaType.UNKNOWN
    confidence: float = 0.0
    signals: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class SolveResult:
    ok: bool
    captcha_type: CaptchaType = CaptchaType.UNKNOWN
    token: Optional[str] = None
    details: dict[str, Any] = field(default_factory=dict)
    attempts: list[dict[str, Any]] = field(default_factory=list)
    alternatives: list[str] = field(default_factory=list)
    error: Optional[str] = None

    def __bool__(self) -> bool:  # convenience: if result: ...
        return self.ok

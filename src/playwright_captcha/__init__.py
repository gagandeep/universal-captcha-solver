from .solver import CaptchaSolver, solve_captcha, solve_captcha_sync, SolverConfig
from .types import CaptchaType, DetectionResult, SolveResult

__all__ = [
    "CaptchaSolver",
    "solve_captcha",
    "solve_captcha_sync",
    "SolverConfig",
    "SolveResult",
    "DetectionResult",
    "CaptchaType",
]

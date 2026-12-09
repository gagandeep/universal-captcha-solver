from __future__ import annotations

import asyncio
import base64
import importlib.util
import os
import tempfile
from dataclasses import dataclass, field
from typing import Any, Optional

from .types import CaptchaType, DetectionResult, SolveResult
from .adapters.google_recaptcha_bypass import solve_recaptcha_v2_audio as _grb_solve_recaptcha_audio
from .adapters.puzzle_solver import solve_slider_distance as _puzzle_solver_distance


def _has(module: str) -> bool:
    return importlib.util.find_spec(module) is not None


async def _maybe_await(value):
    if asyncio.iscoroutine(value):
        return await value
    return value


@dataclass
class SolverConfig:
    timeout_ms: int = 30000
    poll_interval_ms: int = 500
    # for image/slider challenges
    image_selector: Optional[str] = None
    input_selector: Optional[str] = None
    submit_selector: Optional[str] = None
    slider_background_selector: Optional[str] = None
    slider_piece_selector: Optional[str] = None
    slider_handle_selector: Optional[str] = None
    # behavior
    human_like: bool = True
    prefer_audio_for_recaptcha: bool = True
    # strategy control
    enabled_methods: Optional[list[str]] = None  # if set, only these methods are tried
    # integrations
    gemini_api_key: Optional[str] = None  # for hcaptcha-challenger (AgentV)
    cloudflare_bypass_url: Optional[str] = None  # e.g. http://localhost:8000 (CloudflareBypassForScraping)
    cloudflare_bypass_auth_token: Optional[str] = None
    proxy: Optional[str] = None


class CaptchaSolver:
    """One-call captcha solver for Playwright pages.

    Flow:
      1. detect captcha type from page signals
      2. pick an ordered plan of solving strategies (with alternatives)
      3. try strategies until one succeeds

    Designed to compose open-source tools:
    - Playwright for browser control
    - ddddocr / OpenCV for image & slider challenges
    - SpeechRecognition (+ ffmpeg/pydub) for reCAPTCHA audio
    - Optional playwright-stealth / Patchright / Camoufox for harder targets
    - Optional hcaptcha-challenger for hCaptcha image grids (integration point)

    Best-effort only: success depends on captcha type, fingerprint, and IP reputation.
    Use only on systems you own or are explicitly authorized to test.
    """

    def __init__(self, config: SolverConfig | None = None):
        self.config = config or SolverConfig()

    # ---------------------------- detection ----------------------------
    async def detect(self, page: Any) -> DetectionResult:
        signals: list[str] = []
        details: dict[str, Any] = {}

        async def count(sel: str) -> int:
            try:
                return int(await _maybe_await(page.locator(sel).count()))
            except Exception:
                return 0

        # Turnstile
        turnstile_sels = [
            "iframe[src*='challenges.cloudflare.com']",
            "iframe[src*='turnstile']",
            "input[name='cf-turnstile-response']",
            "[class*='cf-turnstile']",
        ]
        turnstile_hits = [s for s in turnstile_sels if await count(s)]
        if turnstile_hits:
            signals += [f"turnstile:{s}" for s in turnstile_hits]
            return DetectionResult(CaptchaType.TURNSTILE, 0.99, signals, {"matches": turnstile_hits})

        # hCaptcha
        hcaptcha_sels = [
            "iframe[src*='hcaptcha.com']",
            "textarea[name='h-captcha-response']",
            "[class*='h-captcha']",
            "[data-hcaptcha-widget-id]",
        ]
        hcaptcha_hits = [s for s in hcaptcha_sels if await count(s)]
        if hcaptcha_hits:
            signals += [f"hcaptcha:{s}" for s in hcaptcha_hits]
            return DetectionResult(CaptchaType.HCAPTCHA, 0.99, signals, {"matches": hcaptcha_hits})

        # reCAPTCHA
        recaptcha_sels = [
            "iframe[src*='google.com/recaptcha']",
            "iframe[src*='recaptcha.net']",
            "textarea[name='g-recaptcha-response']",
            ".g-recaptcha",
            "[data-sitekey]",
        ]
        recaptcha_hits = [s for s in recaptcha_sels if await count(s)]
        if recaptcha_hits:
            # distinguish v2/v3-ish (best-effort)
            v3 = await count("script[src*='recaptcha/api.js?render=']")
            ctype = CaptchaType.RECAPTCHA_V2  # we handle v2 flows; v3 token wait still useful
            signals += [f"recaptcha:{s}" for s in recaptcha_hits]
            if v3:
                signals.append("recaptcha:v3_script_signal")
            return DetectionResult(ctype, 0.95, signals, {"matches": recaptcha_hits, "v3_signal": bool(v3)})

        # Slider (explicit selectors or common heuristics)
        slider_hits = []
        if self.config.slider_background_selector and await count(self.config.slider_background_selector):
            slider_hits.append(f"config:{self.config.slider_background_selector}")
        if self.config.slider_piece_selector and await count(self.config.slider_piece_selector):
            slider_hits.append(f"config:{self.config.slider_piece_selector}")
        for s in ["[class*='slider'][class*='captcha']", "[id*='slider'][id*='captcha']", ".geetest_slider_button", ".sliderContainer"]:
            if await count(s):
                slider_hits.append(s)
        if slider_hits:
            signals += [f"slider:{s}" for s in slider_hits]
            return DetectionResult(CaptchaType.SLIDER, 0.85 if len(slider_hits) > 1 else 0.6, signals, {"matches": slider_hits})

        # Image captcha (only confident when selectors provided)
        if self.config.image_selector and self.config.input_selector:
            img_ok = await count(self.config.image_selector)
            inp_ok = await count(self.config.input_selector)
            if img_ok and inp_ok:
                signals.append(f"image:config_selector:{self.config.image_selector}")
                signals.append(f"image:config_selector:{self.config.input_selector}")
                return DetectionResult(CaptchaType.IMAGE, 0.9, signals, {"image_selector": self.config.image_selector})

        # Generic fallback: look for common captcha keywords
        for s in ["img[src*='captcha']", "input[name*='captcha']", "[id*='captcha']", "[class*='captcha']"]:
            if await count(s):
                signals.append(f"generic:{s}")
        if signals:
            return DetectionResult(CaptchaType.UNKNOWN, 0.3, signals, {"note": "captcha-like elements found but type unclear"})

        return DetectionResult(CaptchaType.UNKNOWN, 0.0, [], {"note": "no known captcha signals found"})

    # ---------------------------- planning ----------------------------
    def plan(self, captcha_type: CaptchaType, cfg: SolverConfig) -> list[dict[str, Any]]:
        """Return ordered solving strategies (primary + alternatives) for a captcha type."""
        plans: dict[CaptchaType, list[dict[str, Any]]] = {
            CaptchaType.RECAPTCHA_V2: [
                {"method": "existing_token", "description": "Check if a valid token is already present.", "requires": []},
                {"method": "recaptcha_audio", "description": "GoogleRecaptchaBypass-style audio flow: open audio challenge, download audio, transcribe (SpeechRecognition/ffmpeg), submit.", "requires": ["speech_recognition", "ffmpeg (system, for mp3)"]},
                {"method": "recaptcha_checkbox_passive", "description": "Click checkbox and wait for passive/low-risk pass (no challenge).", "requires": []},
                {"method": "manual_or_token_service", "description": "Fallback: use a stealth browser profile, Buster extension, or a token service (2Captcha/CapSolver/etc.).", "requires": ["human/3rd-party"]},
            ],
            CaptchaType.HCAPTCHA: [
                {"method": "existing_token", "description": "Check if a valid token is already present.", "requires": []},
                {"method": "hcaptcha_checkbox", "description": "Click hCaptcha checkbox and wait for passive pass.", "requires": []},
                {"method": "hcaptcha_challenger", "description": "Use hcaptcha-challenger (AgentV) to solve image/grid hCaptcha challenges on the Playwright page.", "requires": ["hcaptcha-challenger[playwright]", "GEMINI_API_KEY"]},
                {"method": "manual_or_token_service", "description": "Fallback: stealth browser or token service.", "requires": ["human/3rd-party"]},
            ],
            CaptchaType.TURNSTILE: [
                {"method": "existing_token", "description": "Check if a token is already present.", "requires": []},
                {"method": "turnstile_widget_click", "description": "Click Turnstile widget and wait for cf-turnstile-response token.", "requires": []},
                {"method": "cloudflare_bypass_server", "description": "Use CloudflareBypassForScraping server (/cookies or /turnstile) to obtain clearance/token via its browser pool.", "requires": ["CloudflareBypassForScraping server running", "requests"]},
                {"method": "stealth_or_unblocker", "description": "Fallback: stealth browser (Patchright/Camoufox) or browser/unblocker API for managed challenges.", "requires": ["stealth-browser"]},
            ],
            CaptchaType.IMAGE: [
                {"method": "image_ocr_ddddocr", "description": "Screenshot/fetch captcha image and OCR with ddddocr, then fill input.", "requires": ["ddddocr", "image_selector", "input_selector"]},
                {"method": "image_ocr_manual", "description": "Fallback: manual input or custom OCR model.", "requires": ["human/custom-model"]},
            ],
            CaptchaType.SLIDER: [
                {"method": "slider_puzzle_solver", "description": "Use vsmutok/Puzzle-Captcha-Solver style edge-detection + template matching to detect offset, then drag.", "requires": ["opencv-python", "numpy", "slider selectors"]},
                {"method": "slider_ddddocr", "description": "Detect slider gap with ddddocr slide_match and drag handle with human-like motion.", "requires": ["ddddocr", "slider selectors"]},
                {"method": "slider_opencv", "description": "Detect gap with OpenCV template/edge matching and drag handle.", "requires": ["cv2", "numpy", "slider selectors"]},
                {"method": "manual_or_service", "description": "Fallback: token/solver service for complex sliders.", "requires": ["human/3rd-party"]},
            ],
            CaptchaType.UNKNOWN: [
                {"method": "existing_token", "description": "Check for any known captcha token field.", "requires": []},
                {"method": "manual_identification", "description": "No supported captcha detected. Provide captcha_type and selectors.", "requires": ["user input"]},
            ],
        }
        plan = list(plans.get(captcha_type, plans[CaptchaType.UNKNOWN]))

        # Respect preference: move audio to front/back for recaptcha
        if captcha_type == CaptchaType.RECAPTCHA_V2 and not cfg.prefer_audio_for_recaptcha:
            plan = [p for p in plan if p["method"] != "recaptcha_audio"] + [p for p in plan if p["method"] == "recaptcha_audio"]

        # Filter by enabled_methods if provided
        if cfg.enabled_methods:
            allowed = set(cfg.enabled_methods)
            plan = [p for p in plan if p["method"] in allowed] or plan

        return plan

    # ---------------------------- solve orchestration ----------------------------
    async def solve(self, page: Any, *, captcha_type: CaptchaType | str | None = None, **overrides: Any) -> SolveResult:
        cfg = self._merged_config(overrides)
        attempts: list[dict[str, Any]] = []

        detection = await self.detect(page)
        ctype = CaptchaType(captcha_type) if isinstance(captcha_type, str) else (captcha_type or detection.captcha_type)
        plan = self.plan(ctype, cfg)
        alternatives = [p["method"] for p in plan]

        # Always try existing token first (cheap win)
        for step in plan:
            method = step["method"]
            if method == "manual_or_token_service" or method == "stealth_or_unblocker" or method == "manual_or_service" or method == "image_ocr_manual" or method == "manual_identification":
                # non-executable fallbacks; record as planned alternative
                continue
            try:
                result = await self._run_method(method, page, cfg, ctype)
            except Exception as e:  # noqa: BLE001
                result = SolveResult(ok=False, captcha_type=ctype, error=f"{type(e).__name__}: {e}")

            attempts.append({
                "method": method,
                "ok": result.ok,
                "error": result.error,
                "details": result.details,
            })
            if result.ok:
                result.attempts = attempts
                result.alternatives = [m for m in alternatives if m not in {a["method"] for a in attempts}]
                result.details = {**result.details, "detection": detection.__dict__, "plan": alternatives}
                result.captcha_type = ctype
                return result

        # nothing worked
        return SolveResult(
            ok=False,
            captcha_type=ctype,
            error=(attempts[-1]["error"] if attempts else None) or "No applicable solving method succeeded.",
            details={"detection": detection.__dict__, "plan": alternatives},
            attempts=attempts,
            alternatives=[m for m in alternatives if m not in {a["method"] for a in attempts}],
        )

    def _merged_config(self, overrides: dict[str, Any]) -> SolverConfig:
        cfg = SolverConfig(**self.config.__dict__)
        for k, v in overrides.items():
            if hasattr(cfg, k):
                setattr(cfg, k, v)
        return cfg

    async def _run_method(self, method: str, page: Any, cfg: SolverConfig, ctype: CaptchaType) -> SolveResult:
        if method == "existing_token":
            token = await self._extract_any_token(page)
            if token:
                return SolveResult(ok=True, captcha_type=ctype, token=token, details={"method": method})
            return SolveResult(ok=False, captcha_type=ctype, error="No existing token found", details={"method": method})

        if method == "turnstile_widget_click":
            return await self._solve_turnstile_click(page, cfg)
        if method == "hcaptcha_checkbox":
            return await self._solve_hcaptcha_checkbox(page, cfg)
        if method == "hcaptcha_challenger":
            return await self._solve_hcaptcha_challenger(page, cfg)
        if method == "cloudflare_bypass_server":
            return await self._solve_cloudflare_bypass_server(page, cfg)
        if method == "recaptcha_audio":
            return await self._solve_recaptcha_v2_audio(page, cfg)
        if method == "recaptcha_checkbox_passive":
            return await self._solve_recaptcha_checkbox_passive(page, cfg)
        if method == "image_ocr_ddddocr":
            return await self._solve_image(page, cfg)
        if method == "slider_puzzle_solver":
            return await self._solve_slider(page, cfg, prefer="puzzle_solver")
        if method == "slider_ddddocr":
            return await self._solve_slider(page, cfg, prefer="ddddocr")
        if method == "slider_opencv":
            return await self._solve_slider(page, cfg, prefer="opencv")

        return SolveResult(ok=False, captcha_type=ctype, error=f"Unknown/unhandled method: {method}", details={"method": method})

    # ---------------------------- token helpers ----------------------------
    async def _extract_any_token(self, page: Any) -> Optional[str]:
        for name in ("g-recaptcha-response", "h-captcha-response", "cf-turnstile-response"):
            loc = page.locator(f"textarea[name='{name}'], input[name='{name}']")
            try:
                count = await _maybe_await(loc.count())
            except Exception:
                count = 0
            if count:
                try:
                    val = await _maybe_await(loc.first.input_value())
                except Exception:
                    try:
                        val = await _maybe_await(loc.first.get_attribute("value"))
                    except Exception:
                        val = None
                if val:
                    return val
        for expr in (
            "() => { try { return window.grecaptcha && grecaptcha.getResponse ? grecaptcha.getResponse() : '' } catch(e){ return '' } }",
            "() => { try { return window.hcaptcha && hcaptcha.getResponse ? hcaptcha.getResponse() : '' } catch(e){ return '' } }",
            "() => { try { const el = document.querySelector('input[name=cf-turnstile-response]'); return el ? el.value : '' } catch(e){ return '' } }",
            "() => { try { return window.turnstile && window.turnstile.getResponse ? window.turnstile.getResponse() : '' } catch(e){ return '' } }",
        ):
            try:
                val = await _maybe_await(page.evaluate(expr))
                if val:
                    return val
            except Exception:
                pass
        return None

    async def _wait_for_token(self, page: Any, timeout_ms: int, poll_ms: int) -> Optional[str]:
        deadline = asyncio.get_event_loop().time() + (timeout_ms / 1000)
        while asyncio.get_event_loop().time() < deadline:
            token = await self._extract_any_token(page)
            if token:
                return token
            await _maybe_await(page.wait_for_timeout(poll_ms))
        return None

    # ---------------------------- Turnstile ----------------------------
    async def _solve_turnstile_click(self, page: Any, cfg: SolverConfig) -> SolveResult:
        clicked = False
        for sel in [
            "iframe[src*='challenges.cloudflare.com'][src*='turnstile']",
            "iframe[src*='turnstile']",
            "iframe[src*='challenges.cloudflare.com']",
        ]:
            try:
                if not await _maybe_await(page.locator(sel).count()):
                    continue
                frame = page.frame_locator(sel).first
                for target in ["input[type='checkbox']", "body", "#challenge-stage", ".ctp-checkbox-label", "label"]:
                    try:
                        loc = frame.locator(target)
                        if await _maybe_await(loc.count()):
                            await _maybe_await(loc.first.click(timeout=2000))
                            clicked = True
                            break
                    except Exception:
                        continue
            except Exception:
                continue
            if clicked:
                break

        token = await self._wait_for_token(page, cfg.timeout_ms, cfg.poll_interval_ms)
        if token:
            return SolveResult(ok=True, captcha_type=CaptchaType.TURNSTILE, token=token,
                               details={"method": "turnstile_widget_click", "clicked": clicked})
        return SolveResult(ok=False, captcha_type=CaptchaType.TURNSTILE,
                           error="Turnstile token not found after widget click.",
                           details={"method": "turnstile_widget_click", "clicked": clicked})

    # ---------------------------- hCaptcha ----------------------------
    async def _solve_hcaptcha_checkbox(self, page: Any, cfg: SolverConfig) -> SolveResult:
        clicked = False
        try:
            frames = page.frames
            for f in frames:
                url = getattr(f, 'url', '') or ''
                if 'hcaptcha.com' in url and ('checkbox' in url or 'anchor' in url):
                    try:
                        cb = f.locator('#checkbox, [role=checkbox], .check')
                        if await _maybe_await(cb.count()):
                            await _maybe_await(cb.first.click(timeout=2000))
                            clicked = True
                            break
                    except Exception:
                        continue
            if not clicked:
                fl = page.frame_locator("iframe[src*='hcaptcha.com'][src*='checkbox'], iframe[src*='hcaptcha.com']")
                if await _maybe_await(fl.locator('#checkbox').count()):
                    await _maybe_await(fl.locator('#checkbox').first.click(timeout=2000))
                    clicked = True
        except Exception:
            pass

        token = await self._wait_for_token(page, cfg.timeout_ms, cfg.poll_interval_ms)
        if token:
            return SolveResult(ok=True, captcha_type=CaptchaType.HCAPTCHA, token=token,
                               details={"method": "hcaptcha_checkbox", "clicked": clicked})
        return SolveResult(ok=False, captcha_type=CaptchaType.HCAPTCHA,
                           error="hCaptcha token not found after checkbox click (image challenge may be required).",
                           details={"method": "hcaptcha_checkbox", "clicked": clicked})

    async def _solve_hcaptcha_challenger(self, page: Any, cfg: SolverConfig) -> SolveResult:
        """Solve hCaptcha using QIN2DIM/hcaptcha-challenger (AgentV, Playwright).

        Requires: pip install 'hcaptcha-challenger[playwright]' and a GEMINI_API_KEY
        (hcaptcha-challenger uses a multimodal LLM for challenge classification/solving).
        """
        if not _has("hcaptcha_challenger"):
            return SolveResult(ok=False, captcha_type=CaptchaType.HCAPTCHA,
                               error="hcaptcha-challenger not installed.",
                               details={"method": "hcaptcha_challenger", "install": "pip install 'hcaptcha-challenger[playwright]'"})
        if not (os.getenv("GEMINI_API_KEY") or cfg.gemini_api_key):
            return SolveResult(ok=False, captcha_type=CaptchaType.HCAPTCHA,
                               error="hcaptcha-challenger is installed but GEMINI_API_KEY is not set.",
                               details={"method": "hcaptcha_challenger", "installed": True,
                                        "hint": "Set GEMINI_API_KEY env var (required by hcaptcha-challenger AgentV)."})

        try:
            from hcaptcha_challenger import AgentV, AgentConfig  # type: ignore
        except Exception as e:
            return SolveResult(ok=False, captcha_type=CaptchaType.HCAPTCHA,
                               error=f"hcaptcha-challenger import failed: {e}",
                               details={"method": "hcaptcha_challenger"})

        try:
            # click checkbox first to open challenge if present
            try:
                await self._solve_hcaptcha_checkbox(page, SolverConfig(timeout_ms=5000, poll_interval_ms=cfg.poll_interval_ms))
            except Exception:
                pass

            config_kwargs = {}
            if cfg.gemini_api_key:
                config_kwargs["GEMINI_API_KEY"] = cfg.gemini_api_key
            agent_config = AgentConfig(**config_kwargs)
            agent = AgentV(page=page, agent_config=agent_config)
            signal = await _maybe_await(agent.wait_for_challenge())
            # signal may be enum/str
            signal_name = getattr(signal, 'name', str(signal))
            token = await self._wait_for_token(page, min(cfg.timeout_ms, 15000), cfg.poll_interval_ms)
            if token:
                return SolveResult(ok=True, captcha_type=CaptchaType.HCAPTCHA, token=token,
                                   details={"method": "hcaptcha_challenger", "signal": signal_name})
            # sometimes success signal but token not yet exposed
            ok_signals = {"SUCCESS", "CHALLENGE_SUCCESS", "PASSED"}
            if str(signal_name).upper() in ok_signals:
                token = await self._wait_for_token(page, cfg.timeout_ms, cfg.poll_interval_ms)
                if token:
                    return SolveResult(ok=True, captcha_type=CaptchaType.HCAPTCHA, token=token,
                                       details={"method": "hcaptcha_challenger", "signal": signal_name})
            return SolveResult(ok=False, captcha_type=CaptchaType.HCAPTCHA,
                               error=f"hcaptcha-challenger finished with signal {signal_name} but no token found.",
                               details={"method": "hcaptcha_challenger", "signal": signal_name})
        except Exception as e:
            return SolveResult(ok=False, captcha_type=CaptchaType.HCAPTCHA,
                               error=f"hcaptcha-challenger failed: {e}",
                               details={"method": "hcaptcha_challenger"})

    # ---------------------------- reCAPTCHA v2 ----------------------------
    async def _solve_recaptcha_checkbox_passive(self, page: Any, cfg: SolverConfig) -> SolveResult:
        clicked = False
        try:
            anchor = page.frame_locator("iframe[src*='recaptcha'][src*='anchor']")
            if await _maybe_await(anchor.locator('#recaptcha-anchor').count()):
                await _maybe_await(anchor.locator('#recaptcha-anchor').click(timeout=3000))
                clicked = True
        except Exception:
            pass
        token = await self._wait_for_token(page, min(cfg.timeout_ms, 10000), cfg.poll_interval_ms)
        if token:
            return SolveResult(ok=True, captcha_type=CaptchaType.RECAPTCHA_V2, token=token,
                               details={"method": "recaptcha_checkbox_passive", "clicked": clicked})
        return SolveResult(ok=False, captcha_type=CaptchaType.RECAPTCHA_V2,
                           error="Passive checkbox did not yield a token (challenge likely required).",
                           details={"method": "recaptcha_checkbox_passive", "clicked": clicked})

    async def _solve_recaptcha_v2_audio(self, page: Any, cfg: SolverConfig) -> SolveResult:
        """GoogleRecaptchaBypass-style audio solver (adapter).

        Uses the same flow as sarperavci/GoogleRecaptchaBypass: open audio challenge,
        download mp3, transcribe via SpeechRecognition (pydub/ffmpeg), submit.
        """
        result = await _grb_solve_recaptcha_audio(page, timeout_ms=cfg.timeout_ms, poll_ms=cfg.poll_interval_ms)
        # normalize method name for our plan
        if result.details is None:
            result.details = {}
        result.details.setdefault("method", "recaptcha_audio")
        result.details.setdefault("adapter", "GoogleRecaptchaBypass")
        return result

    def _transcribe_audio(self, audio_bytes: bytes, sr_module) -> Optional[str]:
        tmp_dir = tempfile.mkdtemp(prefix="pw-captcha-")
        mp3_path = os.path.join(tmp_dir, "audio.mp3")
        wav_path = os.path.join(tmp_dir, "audio.wav")
        with open(mp3_path, "wb") as f:
            f.write(audio_bytes)

        source_path = mp3_path
        if _has("pydub"):
            try:
                from pydub import AudioSegment  # type: ignore
                seg = AudioSegment.from_file(mp3_path)
                seg = seg.normalize()
                seg.export(wav_path, format="wav")
                source_path = wav_path
            except Exception:
                source_path = mp3_path

        recognizer = sr_module.Recognizer()
        with sr_module.AudioFile(source_path) as source:
            audio = recognizer.record(source)
        try:
            return recognizer.recognize_google(audio)
        except Exception:
            try:
                return recognizer.recognize_sphinx(audio)
            except Exception:
                return None

    # ---------------------------- image captcha ----------------------------
    async def _solve_image(self, page: Any, cfg: SolverConfig) -> SolveResult:
        if not cfg.image_selector or not cfg.input_selector:
            return SolveResult(ok=False, captcha_type=CaptchaType.IMAGE,
                               error="image_selector and input_selector are required for image captchas.",
                               details={"method": "image_ocr_ddddocr"})
        if not _has("ddddocr"):
            return SolveResult(ok=False, captcha_type=CaptchaType.IMAGE,
                               error="ddddocr not installed. Install with: pip install playwright-captcha-solver[image]",
                               details={"method": "image_ocr_ddddocr"})

        import ddddocr  # type: ignore

        img = page.locator(cfg.image_selector).first
        src = await _maybe_await(img.get_attribute("src"))
        if src and src.startswith("data:image"):
            _, b64 = src.split(",", 1)
            image_bytes = base64.b64decode(b64)
        elif src:
            arr = await _maybe_await(page.evaluate(
                """async (url) => {
                    const r = await fetch(url);
                    const b = await r.arrayBuffer();
                    return Array.from(new Uint8Array(b));
                }""",
                src,
            ))
            image_bytes = bytes(arr)
        else:
            image_bytes = await _maybe_await(img.screenshot())

        ocr = ddddocr.DdddOcr(show_ad=False)
        text = ocr.classification(image_bytes)
        if not text:
            return SolveResult(ok=False, captcha_type=CaptchaType.IMAGE, error="ddddocr returned empty text.",
                               details={"method": "image_ocr_ddddocr"})

        await _maybe_await(page.locator(cfg.input_selector).fill(text))
        if cfg.submit_selector:
            await _maybe_await(page.locator(cfg.submit_selector).click())
        return SolveResult(ok=True, captcha_type=CaptchaType.IMAGE, token=text,
                           details={"method": "image_ocr_ddddocr", "text": text})

    # ---------------------------- slider captcha ----------------------------
    async def _solve_cloudflare_bypass_server(self, page: Any, cfg: SolverConfig) -> SolveResult:
        """Use sarperavci/CloudflareBypassForScraping server if configured.

        This project runs a real browser pool (DrissionPage) and exposes /cookies and /turnstile.
        We integrate by calling its HTTP API and applying returned cookies/token to the Playwright context.
        """
        base = (cfg.cloudflare_bypass_url or os.getenv("CLOUDFLARE_BYPASS_URL") or "").rstrip("/")
        if not base:
            return SolveResult(ok=False, captcha_type=CaptchaType.TURNSTILE,
                               error="CloudflareBypassForScraping server URL not configured (set cloudflare_bypass_url or CLOUDFLARE_BYPASS_URL).",
                               details={"method": "cloudflare_bypass_server"})
        if not _has("requests"):
            return SolveResult(ok=False, captcha_type=CaptchaType.TURNSTILE,
                               error="requests not installed (required for CloudflareBypassForScraping adapter).",
                               details={"method": "cloudflare_bypass_server"})

        import requests  # type: ignore

        target_url = getattr(page, 'url', None) or ""
        headers = {}
        if cfg.cloudflare_bypass_auth_token or os.getenv("CLOUDFLARE_BYPASS_AUTH_TOKEN"):
            headers["x-auth-token"] = cfg.cloudflare_bypass_auth_token or os.getenv("CLOUDFLARE_BYPASS_AUTH_TOKEN")

        # Try /turnstile first (gives token), then /cookies.
        try:
            resp = requests.get(f"{base}/turnstile", params={"url": target_url, **({"proxy": cfg.proxy} if cfg.proxy else {})},
                                headers=headers, timeout=60)
            if resp.ok:
                data = resp.json()
                token = data.get("token") or data.get("cf_clearance") or data.get("turnstile_token")
                if token:
                    try:
                        await _maybe_await(page.evaluate("""(token) => {
                            const el = document.querySelector('input[name="cf-turnstile-response"], textarea[name="cf-turnstile-response"]');
                            if (el) { el.value = token; el.dispatchEvent(new Event('change', {bubbles:true})); }
                        }""", token))
                    except Exception:
                        pass
                    return SolveResult(ok=True, captcha_type=CaptchaType.TURNSTILE, token=token,
                                       details={"method": "cloudflare_bypass_server", "endpoint": "/turnstile", "server": base})
        except Exception:
            pass

        try:
            resp = requests.get(f"{base}/cookies", params={"url": target_url, **({"proxy": cfg.proxy} if cfg.proxy else {})},
                                headers=headers, timeout=120)
            if not resp.ok:
                return SolveResult(ok=False, captcha_type=CaptchaType.TURNSTILE,
                                   error=f"CloudflareBypassForScraping /cookies failed: HTTP {resp.status_code} {resp.text[:200]}",
                                   details={"method": "cloudflare_bypass_server", "server": base})
            data = resp.json()
            cookies = data.get("cookies") or {}
            user_agent = data.get("user_agent")
            if cookies:
                try:
                    context = page.context
                    cookie_list = []
                    for name, value in cookies.items():
                        cookie_list.append({"name": name, "value": value, "url": target_url})
                    if cookie_list:
                        await _maybe_await(context.add_cookies(cookie_list))
                except Exception:
                    pass
                try:
                    await _maybe_await(page.reload(wait_until="domcontentloaded"))
                    await _maybe_await(page.wait_for_timeout(1000))
                except Exception:
                    pass
                token = await self._extract_any_token(page)
                return SolveResult(ok=bool(token) or True, captcha_type=CaptchaType.TURNSTILE, token=token,
                                   details={"method": "cloudflare_bypass_server", "endpoint": "/cookies", "server": base,
                                            "cookies_set": list(cookies.keys()), "user_agent": user_agent})
            return SolveResult(ok=False, captcha_type=CaptchaType.TURNSTILE,
                               error="CloudflareBypassForScraping returned no cookies/token.",
                               details={"method": "cloudflare_bypass_server", "server": base, "response": data})
        except Exception as e:
            return SolveResult(ok=False, captcha_type=CaptchaType.TURNSTILE,
                               error=f"CloudflareBypassForScraping request failed: {e}",
                               details={"method": "cloudflare_bypass_server", "server": base})

    async def _solve_slider(self, page: Any, cfg: SolverConfig, prefer: str = "puzzle_solver") -> SolveResult:
        if not (cfg.slider_background_selector and cfg.slider_piece_selector and cfg.slider_handle_selector):
            return SolveResult(ok=False, captcha_type=CaptchaType.SLIDER,
                               error="slider_background_selector, slider_piece_selector, and slider_handle_selector are required.",
                               details={"method": f"slider_{prefer}"})

        has_ddddocr = _has("ddddocr")
        has_cv = _has("cv2") and _has("numpy")
        if prefer == "ddddocr" and not has_ddddocr:
            return SolveResult(ok=False, captcha_type=CaptchaType.SLIDER, error="ddddocr not installed.",
                               details={"method": "slider_ddddocr"})
        if prefer in ("opencv", "puzzle_solver") and not has_cv:
            return SolveResult(ok=False, captcha_type=CaptchaType.SLIDER, error="opencv-python/numpy not installed.",
                               details={"method": f"slider_{prefer}"})
        if not has_ddddocr and not has_cv:
            return SolveResult(ok=False, captcha_type=CaptchaType.SLIDER,
                               error="Install slider deps: pip install playwright-captcha-solver[slider]",
                               details={"method": f"slider_{prefer}"})

        bg = page.locator(cfg.slider_background_selector).first
        piece = page.locator(cfg.slider_piece_selector).first
        handle = page.locator(cfg.slider_handle_selector).first

        bg_bytes = await _screenshot_or_fetch(bg, page)
        piece_bytes = await _screenshot_or_fetch(piece, page)

        distance = self._detect_slider_distance(bg_bytes, piece_bytes, prefer=prefer)
        if distance is None:
            return SolveResult(ok=False, captcha_type=CaptchaType.SLIDER, error="Could not detect slider distance.",
                               details={"method": f"slider_{prefer}"})

        box = await _maybe_await(handle.bounding_box())
        if not box:
            return SolveResult(ok=False, captcha_type=CaptchaType.SLIDER, error="Slider handle has no bounding box.",
                               details={"method": f"slider_{prefer}", "distance": distance})

        start_x = box["x"] + box["width"] / 2
        start_y = box["y"] + box["height"] / 2
        target_x = start_x + distance

        await _maybe_await(page.mouse.move(start_x, start_y))
        await _maybe_await(page.mouse.down())
        steps = 30 if cfg.human_like else 5
        for i in range(steps):
            t = (i + 1) / steps
            eased = 1 - (1 - t) * (1 - t)
            x = start_x + (target_x - start_x) * eased
            y = start_y + (1 if i % 2 == 0 else -1) * (0.6 if cfg.human_like else 0)
            await _maybe_await(page.mouse.move(x, y))
            await _maybe_await(page.wait_for_timeout(10 if cfg.human_like else 0))
        await _maybe_await(page.mouse.up())

        return SolveResult(ok=True, captcha_type=CaptchaType.SLIDER,
                           details={"method": f"slider_{prefer}", "distance": distance})

    def _detect_slider_distance(self, bg_bytes: bytes, piece_bytes: bytes, prefer: str = "ddddocr") -> Optional[int]:
        def try_puzzle_solver() -> Optional[int]:
            # vsmutok/Puzzle-Captcha-Solver style (OpenCV edge + template match)
            try:
                return _puzzle_solver_distance(bg_bytes, piece_bytes)
            except Exception:
                return None

        def try_ddddocr() -> Optional[int]:
            if not _has("ddddocr"):
                return None
            try:
                import ddddocr  # type: ignore
                det = ddddocr.DdddOcr(det=False, ocr=False, show_ad=False)
                res = det.slide_match(piece_bytes, bg_bytes, simple_target=True)
                target = res.get("target") if isinstance(res, dict) else None
                if target and len(target) >= 1:
                    return int(target[0])
            except Exception:
                return None
            return None

        def try_opencv() -> Optional[int]:
            if not (_has("cv2") and _has("numpy")):
                return None
            try:
                import cv2  # type: ignore
                import numpy as np  # type: ignore
                bg = cv2.imdecode(np.frombuffer(bg_bytes, np.uint8), cv2.IMREAD_COLOR)
                piece = cv2.imdecode(np.frombuffer(piece_bytes, np.uint8), cv2.IMREAD_COLOR)
                if bg is None or piece is None:
                    return None
                bg_gray = cv2.cvtColor(bg, cv2.COLOR_BGR2GRAY)
                piece_gray = cv2.cvtColor(piece, cv2.COLOR_BGR2GRAY)
                bg_edge = cv2.Canny(bg_gray, 100, 200)
                piece_edge = cv2.Canny(piece_gray, 100, 200)
                res = cv2.matchTemplate(bg_edge, piece_edge, cv2.TM_CCOEFF_NORMED)
                _, _, _, max_loc = cv2.minMaxLoc(res)
                return int(max_loc[0])
            except Exception:
                return None

        if prefer == "opencv":
            return try_opencv() or try_puzzle_solver() or try_ddddocr()
        if prefer == "puzzle_solver":
            return try_puzzle_solver() or try_ddddocr() or try_opencv()
        return try_ddddocr() or try_puzzle_solver() or try_opencv()


async def _screenshot_or_fetch(locator: Any, page: Any) -> bytes:
    try:
        return await _maybe_await(locator.screenshot())
    except Exception:
        src = await _maybe_await(locator.get_attribute("src"))
        if src:
            arr = await _maybe_await(page.evaluate(
                """async (url) => { const r = await fetch(url); const b = await r.arrayBuffer(); return Array.from(new Uint8Array(b)); }""",
                src,
            ))
            return bytes(arr)
        raise


# ---------------------------- convenience API ----------------------------

async def solve_captcha(page: Any, **kwargs: Any) -> SolveResult:
    """One-call: detect captcha -> plan alternatives -> try until solved.

    Examples:
        result = await solve_captcha(page)
        result = await solve_captcha(page, captcha_type="image", image_selector="#img", input_selector="#code")
        print(result.attempts)      # what was tried
        print(result.alternatives)  # remaining/planned fallbacks
    """
    solver = CaptchaSolver()
    return await solver.solve(page, **kwargs)


def solve_captcha_sync(page: Any, **kwargs: Any) -> SolveResult:
    """Sync wrapper for Playwright's sync API."""
    return asyncio.get_event_loop().run_until_complete(solve_captcha(page, **kwargs))

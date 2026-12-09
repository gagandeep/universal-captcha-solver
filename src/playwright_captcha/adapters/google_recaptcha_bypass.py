"""Adapter inspired by sarperavci/GoogleRecaptchaBypass (audio challenge flow).

The original project uses DrissionPage + pydub + speech_recognition.
We keep the same core idea (solve the reCAPTCHA audio challenge via
speech-to-text) but implement it for Playwright pages and return a token.
"""
from __future__ import annotations

import os
import tempfile
from typing import Any, Optional

from ..types import CaptchaType, SolveResult


async def _maybe_await(value):
    import asyncio
    if asyncio.iscoroutine(value):
        return await value
    return value


def _has(module: str) -> bool:
    import importlib.util
    return importlib.util.find_spec(module) is not None


def transcribe_audio(audio_bytes: bytes) -> Optional[str]:
    """Transcribe mp3/wav audio bytes to text (GoogleRecaptchaBypass-style)."""
    try:
        import speech_recognition as sr  # type: ignore
    except Exception:
        return None

    tmp_dir = tempfile.mkdtemp(prefix="pw-recaptcha-")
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

    recognizer = sr.Recognizer()
    with sr.AudioFile(source_path) as source:
        audio = recognizer.record(source)
    try:
        return recognizer.recognize_google(audio)
    except Exception:
        try:
            return recognizer.recognize_sphinx(audio)
        except Exception:
            return None


async def solve_recaptcha_v2_audio(page: Any, timeout_ms: int = 30000, poll_ms: int = 500) -> SolveResult:
    """Solve reCAPTCHA v2 by clicking the audio challenge and transcribing it.

    Flow mirrors GoogleRecaptchaBypass:
      1) click anchor checkbox
      2) open audio challenge
      3) download audio
      4) speech-to-text
      5) submit and wait for g-recaptcha-response token
    """
    if not _has("speech_recognition"):
        return SolveResult(ok=False, captcha_type=CaptchaType.RECAPTCHA_V2,
                           error="SpeechRecognition not installed.",
                           details={"solver": "GoogleRecaptchaBypass-adapter"})

    # click anchor
    try:
        anchor = page.frame_locator("iframe[src*='recaptcha'][src*='anchor']")
        try:
            await _maybe_await(anchor.locator('#recaptcha-anchor').click(timeout=5000, force=True))
        except Exception:
            await _maybe_await(anchor.locator('#recaptcha-anchor').dispatch_event('click'))
    except Exception:
        # JS/frame fallback
        clicked = False
        for f in page.frames:
            url = getattr(f, 'url', '') or ''
            if 'recaptcha' in url and 'anchor' in url:
                try:
                    await _maybe_await(f.locator('#recaptcha-anchor').first.click(timeout=3000, force=True))
                    clicked = True
                    break
                except Exception:
                    try:
                        await _maybe_await(f.evaluate("() => document.querySelector('#recaptcha-anchor')?.click()"))
                        clicked = True
                        break
                    except Exception:
                        pass
        if not clicked:
            return SolveResult(ok=False, captcha_type=CaptchaType.RECAPTCHA_V2,
                               error="Could not click reCAPTCHA anchor.",
                               details={"solver": "GoogleRecaptchaBypass-adapter"})

    await _maybe_await(page.wait_for_timeout(1500))

    # open audio challenge
    try:
        challenge = page.frame_locator("iframe[src*='recaptcha'][src*='bframe'], iframe[title*='recaptcha challenge']")
        audio_btn = challenge.locator('#recaptcha-audio-button')
        if not await _maybe_await(audio_btn.count()):
            audio_btn = challenge.locator('button.rc-button-audio, button[aria-labelledby*="audio"]')
        if await _maybe_await(audio_btn.count()):
            try:
                await _maybe_await(audio_btn.first.click(timeout=5000))
            except Exception:
                await _maybe_await(audio_btn.first.click(timeout=5000, force=True))
        else:
            return SolveResult(ok=False, captcha_type=CaptchaType.RECAPTCHA_V2,
                               error="Audio challenge button not found.",
                               details={"solver": "GoogleRecaptchaBypass-adapter"})
    except Exception as e:
        return SolveResult(ok=False, captcha_type=CaptchaType.RECAPTCHA_V2,
                           error=f"Could not open audio challenge: {e}",
                           details={"solver": "GoogleRecaptchaBypass-adapter"})

    await _maybe_await(page.wait_for_timeout(1000))

    last_transcript = None
    for round_num in range(3):
        challenge = page.frame_locator("iframe[src*='recaptcha'][src*='bframe'], iframe[title*='recaptcha challenge']")
        source = challenge.locator('#audio-source')
        if not await _maybe_await(source.count()):
            # blocked / error
            err = challenge.locator('.rc-doscaptcha-body-text')
            if await _maybe_await(err.count()):
                msg = await _maybe_await(err.first.inner_text())
                return SolveResult(ok=False, captcha_type=CaptchaType.RECAPTCHA_V2,
                                   error=f"reCAPTCHA audio blocked: {msg.strip()}",
                                   details={"solver": "GoogleRecaptchaBypass-adapter", "round": round_num})
            return SolveResult(ok=False, captcha_type=CaptchaType.RECAPTCHA_V2,
                               error="Audio source not found.",
                               details={"solver": "GoogleRecaptchaBypass-adapter", "round": round_num})

        src = await _maybe_await(source.get_attribute('src'))
        if not src:
            return SolveResult(ok=False, captcha_type=CaptchaType.RECAPTCHA_V2,
                               error="Audio source URL empty.",
                               details={"solver": "GoogleRecaptchaBypass-adapter", "round": round_num})

        # download (prefer Playwright request API)
        audio_bytes = None
        try:
            req = getattr(page, 'request', None) or getattr(getattr(page, 'context', None), 'request', None)
            if req is not None:
                resp = await _maybe_await(req.get(src))
                if resp and await _maybe_await(resp.ok):
                    audio_bytes = await _maybe_await(resp.body())
        except Exception:
            audio_bytes = None
        if not audio_bytes:
            arr = await _maybe_await(page.evaluate(
                """async (url) => { const r = await fetch(url); const b = await r.arrayBuffer(); return Array.from(new Uint8Array(b)); }""",
                src,
            ))
            audio_bytes = bytes(arr)

        text = transcribe_audio(audio_bytes)
        last_transcript = text
        if not text:
            return SolveResult(ok=False, captcha_type=CaptchaType.RECAPTCHA_V2,
                               error="Audio transcription returned empty result.",
                               details={"solver": "GoogleRecaptchaBypass-adapter", "round": round_num})

        await _maybe_await(challenge.locator('#audio-response').fill(text))
        await _maybe_await(challenge.locator('#recaptcha-verify-button').click(timeout=5000))
        await _maybe_await(page.wait_for_timeout(1500))

        # token?
        token = await _extract_recaptcha_token(page, timeout_ms=min(timeout_ms, 8000), poll_ms=poll_ms)
        if token:
            return SolveResult(ok=True, captcha_type=CaptchaType.RECAPTCHA_V2, token=token,
                               details={"solver": "GoogleRecaptchaBypass-adapter", "transcript": text, "round": round_num + 1})

        await _maybe_await(page.wait_for_timeout(1000))

    return SolveResult(ok=False, captcha_type=CaptchaType.RECAPTCHA_V2,
                       error="Audio submitted but token not issued after retries.",
                       details={"solver": "GoogleRecaptchaBypass-adapter", "transcript": last_transcript, "rounds": 3})


async def _extract_recaptcha_token(page: Any, timeout_ms: int, poll_ms: int) -> Optional[str]:
    import asyncio
    deadline = asyncio.get_event_loop().time() + (timeout_ms / 1000)
    while asyncio.get_event_loop().time() < deadline:
        # textarea
        try:
            loc = page.locator("textarea[name='g-recaptcha-response']")
            if await _maybe_await(loc.count()):
                val = await _maybe_await(loc.first.input_value())
                if val:
                    return val
        except Exception:
            pass
        # JS
        try:
            val = await _maybe_await(page.evaluate("() => { try { return window.grecaptcha && grecaptcha.getResponse ? grecaptcha.getResponse() : '' } catch(e){ return '' } }"))
            if val:
                return val
        except Exception:
            pass
        await _maybe_await(page.wait_for_timeout(poll_ms))
    return None

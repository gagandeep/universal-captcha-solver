# Universal Captcha Solver

A Playwright-based one-call captcha solver (detect -> plan alternatives -> solve).

- **PyPI:** https://pypi.org/project/universal-captcha-solver/
- **GitHub:** https://github.com/gagandeep/universal-captcha-solver

A small Python package that adds a **one-call captcha solving** helper for [Playwright](https://playwright.dev/python/).

It **identifies the captcha type**, builds an ordered plan of solving strategies (with alternatives like audio), then tries them until one succeeds. It composes well-known open-source tools (see the [FuckCaptcha solver list](https://github.com/vsmutok/FuckCaptcha/blob/main/docs/solvers.md)) instead of reimplementing everything:

- **Playwright** (browser control)
- **ddddocr** (image OCR / slider matching) — optional
- **OpenCV** (slider gap detection fallback) — optional
- **SpeechRecognition + pydub/ffmpeg** (reCAPTCHA v2 audio transcription) — optional
- **hcaptcha-challenger** (hCaptcha image challenges via AgentV) — optional (needs `GEMINI_API_KEY`)
- **GoogleRecaptchaBypass-style audio flow** (adapter, same approach as sarperavci/GoogleRecaptchaBypass)
- **CloudflareBypassForScraping server** (adapter for `/cookies` / `/turnstile`) — optional
- **Puzzle-Captcha-Solver style** slider matcher (adapter based on vsmutok/Puzzle-Captcha-Solver) — optional
- **playwright-stealth / Camoufox** (optional stealth hardening)

> **Important / responsible use**
> - Use this only on systems you own or are explicitly authorized to test.
> - Captcha bypass is inherently best-effort. Success depends on captcha type, site risk rules, browser fingerprint, and IP reputation.
> - For hard bot-management products (DataDome/PerimeterX/Kasada/Akamai/strict Cloudflare), a clean stealth browser + residential IP (or an unblocker/browser API) is often required in addition to solving.

## Install

### From PyPI (recommended)

```bash
pip install universal-captcha-solver
# install playwright browser
python -m playwright install chromium
```

With extras:

```bash
pip install "universal-captcha-solver[all]"        # common deps
pip install "universal-captcha-solver[recaptcha]"  # reCAPTCHA audio
pip install "universal-captcha-solver[slider]"     # slider/puzzle
pip install "universal-captcha-solver[image]"      # image OCR
pip install "universal-captcha-solver[hcaptcha]"   # hcaptcha-challenger
```

For reCAPTCHA audio solving you also need `ffmpeg` installed on your system.

### From GitHub (source)

```bash
git clone https://github.com/gagandeep/universal-captcha-solver.git
cd universal-captcha-solver
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[all]"
python -m playwright install chromium
```

## One-call usage (detect -> plan -> solve)

```python
import asyncio
from playwright.async_api import async_playwright
from playwright_captcha import solve_captcha

async def main():
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=False)
        page = await browser.new_page()
        await page.goto("https://example.com/with-captcha")

        # One call: detects captcha, tries planned strategies (with alternatives).
        result = await solve_captcha(page)

        print(result.ok)           # solved?
        print(result.captcha_type) # detected type
        print(result.token)        # token / answer (when available)
        print(result.attempts)     # what was tried, in order
        print(result.alternatives) # remaining fallbacks
        print(result.error)        # last error if not solved
        await browser.close()

asyncio.run(main())
```

## How it works

`solve_captcha(page)` does three things:

1. **Detect** the captcha type from page signals (iframes/scripts/response fields/selectors) and returns a confidence + signals.
2. **Plan** an ordered strategy list per type (primary + alternatives).
3. **Execute** strategies until one succeeds, recording each attempt.

### Default plans / alternatives

| Detected type | Strategies tried (in order) | Alternatives / fallbacks |
| --- | --- | --- |
| reCAPTCHA v2 | existing token → **audio challenge** (SpeechRecognition + ffmpeg, multi-round) → passive checkbox click | stealth profile, Buster/Whisper flows, token service (2Captcha/CapSolver) |
| hCaptcha | existing token → checkbox click (passive) → `hcaptcha-challenger` integration point | stealth browser, token service |
| Cloudflare Turnstile | existing token → widget click/wait for token | stealth browser (Patchright/Camoufox), unblocker/browser API for managed challenges |
| Image/text captcha | `ddddocr` OCR -> fill input (+submit) | custom OCR model / manual |
| Slider/puzzle | `ddddocr` slide match -> human-like drag; fallback OpenCV edge/template match | PuzzleSolver, solver service |
| Unknown | existing token scan | provide `captcha_type` + selectors |

> reCAPTCHA audio is preferred by default (`prefer_audio_for_recaptcha=True`) because it is a real open-source solving path (not just passive luck). Set it to `False` to try passive checkbox first.

## Detect + plan only (no solving)

```python
from playwright_captcha import CaptchaSolver

solver = CaptchaSolver()
detection = await solver.detect(page)
plan = solver.plan(detection.captcha_type, solver.config)

print(detection.captcha_type, detection.confidence, detection.signals)
for step in plan:
    print(step["method"], "-", step["description"])
```

## Target a specific captcha type

```python
# Image/text captcha (provide selectors)
result = await solve_captcha(
    page,
    captcha_type="image",
    image_selector="img.captcha",
    input_selector="input[name='captcha']",
    submit_selector="button[type='submit']",
)

# Slider captcha (provide selectors)
result = await solve_captcha(
    page,
    captcha_type="slider",
    slider_background_selector=".captcha-bg",
    slider_piece_selector=".captcha-piece",
    slider_handle_selector=".slider-handle",
)

# reCAPTCHA v2 (audio-first by default)
result = await solve_captcha(page, captcha_type="recaptcha_v2")

# Turnstile
result = await solve_captcha(page, captcha_type="turnstile")
```

## Reusable solver / config

```python
from playwright_captcha import CaptchaSolver, SolverConfig

solver = CaptchaSolver(SolverConfig(
    timeout_ms=45000,
    human_like=True,
    prefer_audio_for_recaptcha=True,  # try audio before passive checkbox
    # enabled_methods=["existing_token", "recaptcha_audio"],  # restrict plan
))

detection = await solver.detect(page)  # identify
result = await solver.solve(page)      # detect + plan + try alternatives
```

## Recommended open-source stack (from the reference list)

Depending on the target, combine this package with:

| Need | Project |
| --- | --- |
| Stealth Playwright | [Patchright](https://github.com/Kaliiiiiiiiii-Vinyzu/patchright-python) / [playwright-stealth](https://github.com/AtuboDad/playwright_stealth) |
| Anti-detect Firefox | [Camoufox](https://github.com/daijro/camoufox) |
| Turnstile automation | [DrissionPage](https://github.com/g1879/DrissionPage) (different driver) |
| hCaptcha image challenges | [hcaptcha-challenger](https://github.com/QIN2DIM/hcaptcha-challenger) |
| reCAPTCHA audio | [Buster](https://github.com/dessant/buster) / Whisper-based flows |
| Slider/gesture captchas | [PuzzleSolver](https://github.com/vsmutok/Puzzle-Captcha-Solver) |
| OCR | [ddddocr](https://github.com/sml2h3/ddddocr), [EasyOCR](https://github.com/JaidedAI/EasyOCR) |

## API

- `solve_captcha(page, captcha_type=None, **kwargs) -> SolveResult` (async, one-call)
- `solve_captcha_sync(page, **kwargs) -> SolveResult` (sync Playwright)
- `CaptchaSolver(config).detect(page) -> DetectionResult`
- `CaptchaSolver(config).plan(captcha_type, config) -> list[dict]`
- `CaptchaSolver(config).solve(page, captcha_type=None, **kwargs) -> SolveResult`
- `SolveResult`: `ok`, `captcha_type`, `token`, `details`, `attempts`, `alternatives`, `error`
- `DetectionResult`: `captcha_type`, `confidence`, `signals`, `details`

## Notes / limitations

- **reCAPTCHA/hCaptcha image grids** are not fully solved locally by this lightweight package; the one-call API handles token/checkbox/audio/passive cases and exposes hCaptcha challenger as a planned alternative. For grid challenges, plug in `hcaptcha-challenger` or a token provider.
- **Turnstile managed/interactive** challenges may require a real-looking fingerprint and good IP.
- Tokens are short-lived and tied to the browser session/IP — submit them in the same context.
- This project does not include or promote bypassing access controls on third-party systems without permission.

## How to use

See the full step-by-step guide: [`docs/HOW_TO_USE.md`](docs/HOW_TO_USE.md).

Quick start (PyPI):

```bash
pip install "universal-captcha-solver[all]"
python -m playwright install chromium
# for reCAPTCHA audio: install ffmpeg (brew install ffmpeg)
```

Or from source:

```bash
git clone https://github.com/gagandeep/universal-captcha-solver.git
cd universal-captcha-solver
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[all]"
python -m playwright install chromium
```

```python
import asyncio
from playwright.async_api import async_playwright
from playwright_captcha import solve_captcha

async def main():
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=False)
        page = await browser.new_page()
        await page.goto("https://example.com")
        result = await solve_captcha(page)  # detect -> plan -> solve
        print(result.ok, result.captcha_type, result.attempts)
        await browser.close()

asyncio.run(main())
```

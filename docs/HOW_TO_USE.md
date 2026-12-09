# How to Use — Universal Captcha Solver

This guide shows how to use `universal-captcha-solver` with Playwright to **detect** a captcha, **plan alternatives** (including audio), and **solve** it with one call.

> **Use only on systems you own or are explicitly authorized to test.** Captcha solving is best-effort and depends on captcha type, browser fingerprint, and IP/risk reputation.

## 1. Install

### Option A: Install from PyPI (recommended)

```bash
pip install universal-captcha-solver

# Playwright browser (needed for Playwright/Chromium runs)
python -m playwright install chromium
```

With extras:

```bash
pip install "universal-captcha-solver[all]"           # common deps
pip install "universal-captcha-solver[image]"         # ddddocr + Pillow (text/image captchas)
pip install "universal-captcha-solver[slider]"        # ddddocr + OpenCV + numpy (slider captchas)
pip install "universal-captcha-solver[recaptcha]"     # SpeechRecognition + pydub (reCAPTCHA audio)
pip install "universal-captcha-solver[hcaptcha]"      # hcaptcha-challenger[playwright] (hCaptcha AgentV)
pip install "universal-captcha-solver[cloudflare]"    # requests (CloudflareBypassForScraping server adapter)
pip install "universal-captcha-solver[puzzle_solver]" # OpenCV + numpy (Puzzle-Captcha-Solver style slider)
pip install "universal-captcha-solver[stealth]"       # playwright-stealth
```

### Option B: Install from GitHub (source / development)

```bash
git clone https://github.com/gagandeep/universal-captcha-solver.git
cd universal-captcha-solver

python3 -m venv .venv
source .venv/bin/activate

# install the package (pick extras you need)
pip install -e ".[all]"

# Playwright browser
python -m playwright install chromium
```

System dependency (for reCAPTCHA audio): install `ffmpeg` and make sure it is on `PATH`.
```bash
# macOS
brew install ffmpeg
# Ubuntu/Debian
sudo apt-get install ffmpeg
```

## 2. One-call solve (auto-detect)

```python
import asyncio
from playwright.async_api import async_playwright
from playwright_captcha import solve_captcha

async def main():
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=False)
        context = await browser.new_context()
        page = await context.new_page()

        await page.goto("https://example.com/page-with-captcha")

        # One call: detect captcha type -> plan strategies -> try until solved
        result = await solve_captcha(page)

        print("ok:", result.ok)
        print("type:", result.captcha_type)          # e.g. CaptchaType.RECAPTCHA_V2
        print("token:", (result.token or "")[:60])    # token/answer when available
        print("attempts:", result.attempts)           # what was tried
        print("alternatives:", result.alternatives)   # remaining planned fallbacks
        print("error:", result.error)

        await browser.close()

asyncio.run(main())
```

### What the one call does
1. **Detects** the captcha type from page signals (iframes, scripts, response fields, selectors).
2. **Plans** an ordered list of solving strategies (primary + alternatives) for that type.
3. **Executes** strategies in order until one succeeds, and returns a structured `SolveResult`.

## 3. Read the result

`SolveResult` fields:
- `ok` (`bool`): solved or not.
- `captcha_type`: detected/used `CaptchaType`.
- `token`: captcha token/answer (e.g. `g-recaptcha-response`, Turnstile token, OCR text). Treat as sensitive/short-lived.
- `attempts`: list of `{method, ok, error, details}` for each tried strategy.
- `alternatives`: methods still available as fallbacks.
- `details`: extra info (detection, plan, transcript/distance etc.).
- `error`: last error when not solved.

```python
result = await solve_captcha(page)
if result.ok:
    # token is present in the page response field for token captchas;
    # you can also read it from result.token.
    print("Solved with:", result.attempts[-1]["method"])
else:
    print("Failed:", result.error)
    for a in result.attempts:
        print("-", a["method"], "=>", a["ok"], a["error"])
```

## 4. Detect and plan only (no solving)

```python
import asyncio
from playwright.async_api import async_playwright
from playwright_captcha import CaptchaSolver

async def main():
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=False)
        page = await browser.new_page()
        await page.goto("https://example.com")

        solver = CaptchaSolver()
        detection = await solver.detect(page)
        plan = solver.plan(detection.captcha_type, solver.config)

        print("type:", detection.captcha_type)
        print("confidence:", detection.confidence)
        print("signals:", detection.signals)
        for step in plan:
            print("-", step["method"], ":", step["description"])
            print("  requires:", step["requires"])

        await browser.close()

asyncio.run(main())
```

## 5. Per-captcha recipes

### reCAPTCHA v2 (audio-first, GoogleRecaptchaBypass-style)
Default plan: `existing_token` -> `recaptcha_audio` -> `recaptcha_checkbox_passive`.

```python
result = await solve_captcha(page, captcha_type="recaptcha_v2")
```

Notes:
- Needs `SpeechRecognition`, `pydub`, and system `ffmpeg`.
- The solver opens the audio challenge, downloads audio, transcribes it, submits it (retries a few rounds), then waits for `g-recaptcha-response`.
- Real reCAPTCHA may block audio/passive attempts based on IP/fingerprint/risk. A realistic browser profile (e.g. Camoufox) can help.

To prefer passive checkbox first:
```python
from playwright_captcha import CaptchaSolver, SolverConfig
solver = CaptchaSolver(SolverConfig(prefer_audio_for_recaptcha=False))
result = await solver.solve(page, captcha_type="recaptcha_v2")
```

To run only the audio solver (no fallbacks):
```python
solver = CaptchaSolver(SolverConfig(enabled_methods=["existing_token", "recaptcha_audio"]))
result = await solver.solve(page, captcha_type="recaptcha_v2")
```

### hCaptcha (checkbox + hcaptcha-challenger)
Default plan: `existing_token` -> `hcaptcha_checkbox` -> `hcaptcha_challenger`.

```python
from playwright_captcha import CaptchaSolver, SolverConfig

# hcaptcha-challenger AgentV uses a multimodal model (Gemini) for challenges
solver = CaptchaSolver(SolverConfig(gemini_api_key="YOUR_GEMINI_API_KEY"))
# or set env: export GEMINI_API_KEY=...

result = await solver.solve(page, captcha_type="hcaptcha")
print(result.ok, result.attempts)
```

Notes:
- Install: `pip install -e ".[hcaptcha]"` (or `pip install 'hcaptcha-challenger[playwright]'`).
- `hcaptcha_challenger` step requires `GEMINI_API_KEY` (used by hcaptcha-challenger's AgentV).
- Simple checkbox/passive challenges may solve without the AgentV image-challenge step.

### Cloudflare Turnstile (widget click + CloudflareBypassForScraping adapter)
Default plan: `existing_token` -> `turnstile_widget_click` -> `cloudflare_bypass_server`.

Direct widget click (default):
```python
result = await solve_captcha(page, captcha_type="turnstile")
```

Via CloudflareBypassForScraping server (runs its own browser pool; exposes `/cookies` and `/turnstile`):
```bash
# run the server separately (see CloudflareBypassForScraping docs)
docker run -p 8000:8000 ghcr.io/sarperavci/cloudflarebypassforscraping:latest
```
```python
from playwright_captcha import CaptchaSolver, SolverConfig

solver = CaptchaSolver(SolverConfig(
    cloudflare_bypass_url="http://localhost:8000",
    # cloudflare_bypass_auth_token="...",  # if your server requires it
    # proxy="http://user:pass@host:port",
))
result = await solver.solve(page, captcha_type="turnstile")
```

The adapter calls the server API, applies returned cookies/token to the Playwright context, reloads the page, and returns the token/result.

### Image/text captcha (ddddocr)
Requires selectors so the solver knows which image to read and where to type the answer.

```python
result = await solve_captcha(
    page,
    captcha_type="image",
    image_selector="img.captcha",        # captcha image element
    input_selector="input[name='captcha']",
    submit_selector="button[type='submit']",  # optional
)
print(result.ok, result.token)  # token == OCR text
```

### Slider/puzzle captcha (Puzzle-Captcha-Solver style + fallbacks)
Default plan: `slider_puzzle_solver` -> `slider_ddddocr` -> `slider_opencv`.

```python
result = await solve_captcha(
    page,
    captcha_type="slider",
    slider_background_selector=".captcha-bg",   # background image
    slider_piece_selector=".captcha-piece",     # puzzle piece image
    slider_handle_selector=".slider-handle",    # draggable handle
)
print(result.ok, result.details)  # includes detected distance
```

Notes:
- Needs `opencv-python`/`numpy` (and optionally `ddddocr`).
- The Puzzle-Captcha-Solver adapter uses edge detection + template matching (based on `vsmutok/Puzzle-Captcha-Solver`).
- Selectors are site-specific; inspect the target page to pick the right ones.

## 6. Use a stealth browser (Camoufox example)

Some captchas (e.g. reCAPTCHA) are risk-scored. A more realistic browser fingerprint can improve pass rates.

```python
import asyncio
from camoufox.async_api import AsyncCamoufox
from playwright_captcha import solve_captcha

async def main():
    async with AsyncCamoufox(headless=False, humanize=True) as browser:
        context = await browser.new_context()
        page = await context.new_page()
        await page.goto("https://example.com/page-with-captcha")

        result = await solve_captcha(page)  # same one-call API
        print(result.ok, result.captcha_type, result.attempts)

asyncio.run(main())
```

Camoufox setup:
```bash
pip install camoufox
python -m camoufox fetch
```

You can also use Patchright/playwright-stealth or your own Playwright-compatible browser context; the solver works on the Playwright `page` object.

## 7. Configuration reference

```python
from playwright_captcha import CaptchaSolver, SolverConfig

solver = CaptchaSolver(SolverConfig(
    timeout_ms=30000,                 # max wait per solve/token wait
    poll_interval_ms=500,             # token polling interval
    prefer_audio_for_recaptcha=True,  # try audio before passive checkbox
    human_like=True,                  # human-like slider drag
    enabled_methods=None,             # e.g. ["existing_token", "recaptcha_audio"]

    # image captcha
    image_selector=None,
    input_selector=None,
    submit_selector=None,

    # slider captcha
    slider_background_selector=None,
    slider_piece_selector=None,
    slider_handle_selector=None,

    # integrations
    gemini_api_key=None,              # or env GEMINI_API_KEY (hcaptcha-challenger)
    cloudflare_bypass_url=None,       # or env CLOUDFLARE_BYPASS_URL
    cloudflare_bypass_auth_token=None,# or env CLOUDFLARE_BYPASS_AUTH_TOKEN
    proxy=None,
))

result = await solver.solve(page)  # or solve(page, captcha_type="recaptcha_v2")
```

## 8. Sync Playwright API

```python
from playwright.sync_api import sync_playwright
from playwright_captcha import solve_captcha_sync

with sync_playwright() as p:
    browser = p.chromium.launch(headless=False)
    page = browser.new_page()
    page.goto("https://example.com")
    result = solve_captcha_sync(page)
    print(result.ok, result.captcha_type)
    browser.close()
```

## 9. Troubleshooting

- **`recaptcha_audio` fails with "blocked" / "automated queries"**: reCAPTCHA risk-scored your IP/fingerprint. Try a realistic browser (Camoufox), a clean/residential IP, slower/human-like behavior, or a manual/token fallback.
- **No token after checkbox click**: challenge likely requires image/audio interaction; check `result.attempts` and use the planned alternative (audio for reCAPTCHA, hcaptcha-challenger for hCaptcha).
- **Slider not solved**: confirm the 3 selectors point to the real background/piece/handle elements; ensure `opencv-python`/`ddddocr` is installed.
- **`hcaptcha_challenger` says GEMINI_API_KEY missing**: export `GEMINI_API_KEY` or pass `gemini_api_key=...`.
- **Cloudflare Turnstile still unsolved**: widget click only works for non-interactive/passive challenges; for managed challenges use a stealth browser or the CloudflareBypassForScraping server adapter.
- **Import/dependency errors**: install the matching extra (`.[recaptcha]`, `.[slider]`, `.[hcaptcha]`, etc.).

## 10. Supported methods (current)

| Captcha type | Methods (planned/executed) | Backing project/tech |
|---|---|---|
| reCAPTCHA v2 | `existing_token`, `recaptcha_audio`, `recaptcha_checkbox_passive` | GoogleRecaptchaBypass-style flow, SpeechRecognition, pydub/ffmpeg |
| hCaptcha | `existing_token`, `hcaptcha_checkbox`, `hcaptcha_challenger` | Playwright click + `QIN2DIM/hcaptcha-challenger` AgentV |
| Turnstile | `existing_token`, `turnstile_widget_click`, `cloudflare_bypass_server` | Playwright + `sarperavci/CloudflareBypassForScraping` server API |
| Image/text | `image_ocr_ddddocr` | `ddddocr` |
| Slider | `slider_puzzle_solver`, `slider_ddddocr`, `slider_opencv` | `vsmutok/Puzzle-Captcha-Solver`-style + ddddocr + OpenCV |

## Responsible use

- Only automate captchas on properties you own or have explicit permission to test.
- Do not use this to bypass access controls or spam third-party services.
- Tokens are session/IP-bound and short-lived; use them in the same browser context.

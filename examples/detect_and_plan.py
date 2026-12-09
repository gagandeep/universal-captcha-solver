"""Detect captcha type and show the planned solving alternatives (no solving)."""

import asyncio
from playwright.async_api import async_playwright
from playwright_captcha import CaptchaSolver


async def main() -> None:
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=False)
        page = await browser.new_page()
        await page.goto("https://example.com")  # replace with an authorized test page

        solver = CaptchaSolver()
        detection = await solver.detect(page)
        plan = solver.plan(detection.captcha_type, solver.config)

        print("detected:", detection.captcha_type, "confidence:", detection.confidence)
        print("signals:", detection.signals)
        print("plan (in order):")
        for step in plan:
            print(f" - {step['method']}: {step['description']} (requires: {step['requires']})")

        await browser.close()


if __name__ == "__main__":
    asyncio.run(main())

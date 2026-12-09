"""Minimal one-call example.

Run:
  pip install -e .
  python -m playwright install chromium
  python examples/one_call.py
"""

import asyncio
from playwright.async_api import async_playwright
from playwright_captcha import solve_captcha


async def main() -> None:
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=False)
        context = await browser.new_context()
        page = await context.new_page()

        # Replace with a page you own / are authorized to test.
        await page.goto("https://example.com")

        result = await solve_captcha(page)
        print("ok:", result.ok)
        print("type:", result.captcha_type)
        print("token:", (result.token or "")[:40])
        print("details:", result.details)
        print("error:", result.error)

        await browser.close()


if __name__ == "__main__":
    asyncio.run(main())

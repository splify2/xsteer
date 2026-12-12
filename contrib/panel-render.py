"""Измерение первой отрисовки синтетической панели без сетевых запросов."""

from pathlib import Path
from statistics import mean, median
import sys

from playwright.sync_api import sync_playwright


def main():
    source = Path(sys.argv[1]).resolve(strict=True).as_uri()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True, args=[
            "--disable-background-networking", "--disable-component-update",
        ])
        context = browser.new_context(offline=True, viewport={"width": 1440, "height": 900})
        samples = []
        for _ in range(10):
            page = context.new_page()
            page.goto(source, wait_until="load")
            page.wait_for_function(
                "() => performance.getEntriesByName('first-contentful-paint').length > 0",
                timeout=5000,
            )
            fcp = page.evaluate("performance.getEntriesByName('first-contentful-paint')[0].startTime")
            assert page.locator('#nodes tr').count() == 257
            assert page.locator('.device').count() == 50
            assert 'Всего 65536' in page.locator('body').inner_text()
            samples.append(fcp)
            page.close()
        print(f"Chromium {browser.version}, 1440×900, 10 загрузок локального HTML")
        print(f"FCP, мс {samples}, среднее {mean(samples):.2f}, медиана {median(samples):.2f}")
        browser.close()


if __name__ == "__main__":
    main()

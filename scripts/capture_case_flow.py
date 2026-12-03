"""Capture an active triage session (case workflow screenshots).

Usage:
    python cli.py web --port 5055
    python scripts/capture_case_flow.py --base-url http://127.0.0.1:5055

Requires selenium and a local Chrome/Edge. The script triages the loaded case,
adds an analyst note, moves the case to "In review", then captures the triage
board and the timeline. Analyst state is stored in localStorage, so this does not
touch the scan database.
"""

from __future__ import annotations

import argparse
import pathlib
import time

from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.support.ui import WebDriverWait


def build_driver(width: int, height: int, scale: float, browser: str):
    opts = Options()
    opts.add_argument("--headless=new")
    opts.add_argument(f"--window-size={width},{height}")
    opts.add_argument("--hide-scrollbars")
    opts.add_argument(f"--force-device-scale-factor={scale}")
    opts.add_argument("--disable-gpu")
    opts.add_argument("--no-sandbox")
    if browser == "edge":
        from selenium.webdriver.edge.options import Options as EdgeOptions
        edge = EdgeOptions()
        for arg in opts.arguments:
            edge.add_argument(arg)
        return webdriver.Edge(options=edge)
    return webdriver.Chrome(options=opts)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", default="http://127.0.0.1:5055")
    ap.add_argument("--out", default="screenshots")
    ap.add_argument("--width", type=int, default=1600)
    ap.add_argument("--height", type=int, default=1000)
    ap.add_argument("--scale", type=float, default=1.5)
    ap.add_argument("--browser", choices=["chrome", "edge"], default="chrome")
    args = ap.parse_args()

    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    driver = build_driver(args.width, args.height, args.scale, args.browser)
    try:
        driver.get(args.base_url)
        WebDriverWait(driver, 30).until(
            lambda d: "Connecting" not in d.find_element("id", "hdrStatus").text
        )
        time.sleep(3)

        driver.execute_script(
            "document.querySelector('.disp-btn[data-disp=\"follow\"]')?.click()"
        )
        time.sleep(1.0)

        driver.execute_script(
            """
            const input = document.getElementById('noteInput');
            if (!input) return;
            input.value = 'CAA and MTA-STS are the two gaps worth closing first; PTR looks shared, confirm with the hosting provider.';
            document.querySelector('.note-add')?.click();
            """
        )
        time.sleep(1.2)

        driver.execute_script(
            """
            const btn = [...document.querySelectorAll('.status-btn')].find(b => b.textContent.trim() === 'In review');
            if (btn) btn.click();
            """
        )
        time.sleep(1.2)
        driver.save_screenshot(str(out / "10-case-triage.png"))
        print(f"  wrote {out / '10-case-triage.png'}")

        driver.execute_script("switchSubTab('timeline')")
        time.sleep(1.3)
        driver.save_screenshot(str(out / "11-case-timeline.png"))
        print(f"  wrote {out / '11-case-timeline.png'}")

        rows = driver.execute_script("return document.querySelectorAll('.tl-row').length")
        print(f"  timeline rows: {rows}")
    finally:
        driver.quit()


if __name__ == "__main__":
    main()

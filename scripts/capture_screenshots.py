"""Capture dashboard screenshots for the docs/ folder.

Usage:
    python cli.py web --port 5055        # in one terminal
    python scripts/capture_screenshots.py --base-url http://127.0.0.1:5055

Writes PNGs to screenshots/. Requires selenium and a local Chrome/Edge.
"""

from __future__ import annotations

import argparse
import pathlib
import tempfile
import time

from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.edge.options import Options as EdgeOptions
from selenium.webdriver.support.ui import WebDriverWait


def build_driver(width: int, height: int, scale: float, browser: str) -> webdriver.Chrome:
    opts = EdgeOptions() if browser == "edge" else Options()
    profile = tempfile.mkdtemp(prefix="intelcore-shot-")
    opts.add_argument(f"--user-data-dir={profile}")
    opts.add_argument("--headless=new")
    opts.add_argument(f"--window-size={width},{height}")
    opts.add_argument("--hide-scrollbars")
    opts.add_argument(f"--force-device-scale-factor={scale}")
    opts.add_argument("--disable-gpu")
    opts.add_argument("--disable-dev-shm-usage")
    opts.add_argument("--no-sandbox")
    opts.add_argument("--no-first-run")
    opts.add_argument("--no-default-browser-check")
    driver = webdriver.Edge(options=opts) if browser == "edge" else webdriver.Chrome(options=opts)
    driver.set_window_size(width, height)
    return driver


def wait_ready(driver, base_url: str, timeout: int = 30) -> None:
    driver.get(base_url)
    WebDriverWait(driver, timeout).until(
        lambda d: "Connecting" not in (d.find_element("id", "hdrStatus").text or "Connecting")
    )
    time.sleep(1.5)


def capture(
    driver,
    out: pathlib.Path,
    module: str | None = None,
    wait_gone: str | None = None,
    timeout: int = 120,
) -> None:
    if module:
        driver.execute_script(f"switchModule('{module}')")
        time.sleep(1.5)
    if wait_gone:
        WebDriverWait(driver, timeout).until(
            lambda d: wait_gone not in d.find_element("tag name", "body").text
        )
        time.sleep(0.8)
    driver.save_screenshot(str(out))
    print(f"  wrote {out} ({out.stat().st_size // 1024} KB)")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", default="http://127.0.0.1:5055")
    ap.add_argument("--out", default="screenshots")
    ap.add_argument("--width", type=int, default=1600)
    ap.add_argument("--height", type=int, default=1000)
    ap.add_argument("--scale", type=float, default=1.5)
    ap.add_argument("--browser", choices=["chrome", "edge"], default="edge")
    args = ap.parse_args()

    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    driver = build_driver(args.width, args.height, args.scale, args.browser)
    try:
        wait_ready(driver, args.base_url)
        capture(driver, out / "01-workbench.png")
        driver.execute_script(
            "document.querySelector('.mode-btn[data-sub=\"graph\"]')?.click()"
        )
        time.sleep(1.4)
        capture(driver, out / "06-graph.png")
        driver.execute_script(
            "document.querySelector('.mode-btn[data-sub=\"dossier\"]')?.click()"
        )
        time.sleep(0.6)
        capture(driver, out / "02-module-library.png", "quick")
        capture(driver, out / "03-sources.png", "sources", wait_gone="Checking backend")
        capture(driver, out / "04-history.png", "history")

        driver.execute_script("switchModule('workbench')")
        time.sleep(0.8)
        for sub, name in (("surface", "08-surface.png"), ("timeline", "09-timeline.png")):
            driver.execute_script(f"document.querySelector('.mode-btn[data-sub=\"{sub}\"]')?.click()")
            time.sleep(1.2)
            capture(driver, out / name)
        driver.execute_script("document.querySelector('.mode-btn[data-sub=\"triage\"]')?.click()")
        time.sleep(0.8)

        driver.find_element("tag name", "body").send_keys(Keys.CONTROL, "k")
        time.sleep(1.0)
        capture(driver, out / "07-palette.png")
        driver.find_element("tag name", "body").send_keys(Keys.ESCAPE)
        time.sleep(0.6)

        # Light theme uses the same token set, inverted for paper-grey surfaces.
        driver.execute_script("switchModule('workbench')")
        driver.execute_script("toggleTheme && toggleTheme()")
        time.sleep(1.2)
        capture(driver, out / "05-workbench-light.png")
    finally:
        driver.quit()


if __name__ == "__main__":
    main()

"""Opt-in smoke test. Run with a fresh AIDF wheel, Playwright, Chromium and WebKit.

From outside the source tree in an isolated virtual environment, run

    python -m pip install /path/to/aidf-*.whl playwright
    python -m playwright install chromium webkit
    python -I /path/to/tests/check_browser.py -v

To use cached executables instead of the browser install step, set
AIDF_TEST_CHROMIUM_EXECUTABLE and AIDF_TEST_WEBKIT_EXECUTABLE.
Only the bundled Atlas example and a temporary empty library are used.
"""

import functools
import http.server
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from playwright.sync_api import expect, sync_playwright

from aidf import cli


class ViewerSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (cli.EXAMPLES_DIR / "atlas_report_2026.aidf.pdf").is_file():
            raise AssertionError("Missing packaged Atlas fixture")
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        library = patch.object(cli, "DOCS_DIR", Path(tmp.name))
        library.start()
        cls.addClassCleanup(library.stop)
        handler = functools.partial(cli._AIDFHandler, directory=str(cli.VIEWER_DIR))
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        cls.addClassCleanup(server.server_close)
        cls.addClassCleanup(worker.join)
        cls.addClassCleanup(server.shutdown)
        cls.origin = f"http://127.0.0.1:{server.server_port}"

    def check_viewer(self, engine):
        errors = []
        with sync_playwright() as runtime:
            executable = os.getenv("AIDF_TEST_" + engine.upper() + "_EXECUTABLE")
            browser = getattr(runtime, engine).launch(headless=True, executable_path=executable)
            try:
                print(f"{engine} {browser.version} using {cli.VIEWER_DIR}", flush=True)
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                page.on("pageerror", lambda error: errors.append(str(error)))

                def local_only(route):
                    if route.request.url.startswith(self.origin + "/"):
                        return route.continue_()
                    errors.append(f"Unexpected request to {route.request.url}")
                    return route.abort()

                page.route("**/*", local_only)
                page.goto(self.origin + "/")
                expect(page.locator(".hero-title")).to_contain_text("Signed layers intact", timeout=30000)
                expect(page.locator("#demoSelect")).to_have_value("atlas_report_2026.aidf.pdf")
                expect(page.locator(".hero-desc")).to_contain_text("Signer identity is unverified")
                page.get_by_role("tab", name="Trust").click()
                trust = page.locator("#tabContent")
                for label in ("ECDSA P-256 signature — Passed", "SLH-DSA signature — Passed",
                              "Signed edit history — Intact", "Signer label (unverified)"):
                    expect(trust).to_contain_text(label)
                page.get_by_role("tab", name="Ask").click()
                page.locator("#queryInput").fill("operating margin")
                page.locator("#runQueryBtn").click()
                expect(page.locator(".result-card.is-best")).to_contain_text("margin", ignore_case=True)
                page.locator("#queryInput").fill("banana dinosaur spaceship")
                page.locator("#queryInput").press("Enter")
                expect(page.locator("#tabContent")).to_contain_text("No strong matches found")
                self.assertEqual(errors, [])
            except Exception:
                print(f"Browser errors: {errors}", flush=True)
                raise
            finally:
                browser.close()

    def test_chromium(self):
        self.check_viewer("chromium")

    def test_webkit(self):
        self.check_viewer("webkit")


if __name__ == "__main__":
    unittest.main()

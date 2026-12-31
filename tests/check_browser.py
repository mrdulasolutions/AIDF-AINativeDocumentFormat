"""Opt-in smoke test. Run with a fresh AIDF wheel, Playwright, Chromium and WebKit.

From outside the source tree in an isolated virtual environment, run

    python -m pip install /path/to/aidf-*.whl playwright
    python -m playwright install chromium webkit
    python -I /path/to/tests/check_browser.py -v

To use cached executables instead of the browser install step, set
AIDF_TEST_CHROMIUM_EXECUTABLE and AIDF_TEST_WEBKIT_EXECUTABLE.
Only the bundled Atlas example, synthetic page metadata and an empty library are used.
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


def check_page_navigation(page):
    """Exercise both directions of the physical versus data page count mismatch."""
    page.evaluate("""() => {
        const node = {id: "reference", type: "paragraph", text: "Third source page",
                      page: 0, source_page: 3, bbox: [45, 515, 500, 550]};
        state.layers = {
            manifest: {title: "Synthetic", preserved_original_layout: true,
                       pages: Array(3).fill({width: 420, height: 595}),
                       data_pages: [{width: 612, height: 792}]},
            semantic: {nodes: [node]},
        };
        state.currentPage = 2;
        state.viewMode = "native";
        state.verification = {claimsReport: {failed: 0, passed: 0, total: 0, skipped: 0}};
        state.searchResults = [{...node, node_ids: [node.id], highlights: [], score: 5}];
        renderAskTab(document.getElementById("tabContent"));
    }""")
    result = page.locator(".result-card.is-best")
    expect(result).to_contain_text("Source page 3")
    result.click()
    indicator = page.locator("#pageIndicator")
    expect(indicator).to_have_text("Data page 1 of 1")
    expect(page.locator("#nextPage")).to_be_disabled()
    expect(page.locator("#pageStage")).to_have_css("width", "612px")
    expect(page.locator(".pdf-node.selected")).to_contain_text("Third source page")
    summary = page.evaluate("documentPageLabel(state.layers.manifest, state.layers.semantic)")
    if summary != "3 PDF pages":
        raise AssertionError(summary)
    locations = page.evaluate("""() => {
        const {document: doc, ask} = syncLiveAiReport();
        return [doc.pages, doc.data_pages, ask.results[0].source_page, ask.results[0].page];
    }""")
    if locations != [3, 1, 3, 1]:
        raise AssertionError(locations)
    page.evaluate("""() => {
        const m = state.layers.manifest;
        m.pages.length = 1;
        m.data_pages.push({width: 640, height: 830});
        renderCurrentPage();
    }""")
    page.locator("#nextPage").click()
    expect(indicator).to_have_text("Data page 2 of 2")
    expect(page.locator("#pageStage")).to_have_css("width", "640px")
    # An older wrapper has only the data-page array and no physical count.
    page.evaluate("delete state.layers.manifest.data_pages; renderCurrentPage()")
    expect(indicator).to_have_text("Data page 1 of 1")
    expect(page.locator("#pageStage")).to_have_css("width", "420px")
    if page.evaluate("documentPageLabel(state.layers.manifest, state.layers.semantic)") != "1 data page":
        raise AssertionError("Legacy wrapper without a physical count must label the data view")
    if page.evaluate("documentPageLabel(state.layers.manifest, {extraction: {page_count: 4}})") != "4 PDF pages":
        raise AssertionError("Legacy layout extraction must keep the original page count")
    page.evaluate("state.layers.manifest.preserved_original_layout = false; renderCurrentPage()")
    expect(indicator).to_have_text("Page 1 of 1")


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
                check_page_navigation(page)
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

from __future__ import annotations

import unittest
from pathlib import Path


PROJECT = Path(__file__).resolve().parents[1]


class FrontendContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.html = (PROJECT / "frontend/index.html").read_text(encoding="utf-8")
        cls.css = (PROJECT / "frontend/styles.css").read_text(encoding="utf-8")
        cls.js = (PROJECT / "frontend/app.js").read_text(encoding="utf-8")

    def test_assets_are_local_and_csp_compatible(self) -> None:
        self.assertNotIn("http://", self.html)
        self.assertNotIn("https://", self.html)
        self.assertNotIn(" style=", self.html)
        self.assertNotRegex(self.html, r"on(?:click|change|input)=")
        self.assertIn('src="./app.js"', self.html)
        self.assertIn('href="./styles.css"', self.html)

    def test_mutating_api_uses_csrf(self) -> None:
        self.assertIn("X-DiskSense-CSRF", self.js)
        self.assertIn("csrf_token", self.js)

    def test_ai_contract_uses_server_side_directory_id(self) -> None:
        self.assertIn("directory_id: directoryId(item)", self.js)
        self.assertIn("consent: true", self.js)
        ai_call = self.js.split('api("/api/ai/explain"', 1)[1].split("});", 1)[0]
        self.assertNotIn("path: item.path", ai_call)
        self.assertNotIn("force:", ai_call)

    def test_default_scan_scope_comes_from_config(self) -> None:
        self.assertIn("config.default_drives", self.js)
        self.assertIn("state.scanDrives.add(drives[0].drive)", self.js)

    def test_preview_separates_release_and_quarantine_growth(self) -> None:
        self.assertIn("source_release_bytes", self.js)
        self.assertIn("quarantine_growth_bytes", self.js)
        self.assertIn("permanent_release_bytes", self.js)
        self.assertIn("真实隔离执行默认关闭", self.js)

    def test_large_directory_list_is_debounced_and_bounded(self) -> None:
        self.assertIn("directoryVisibleLimit: 240", self.js)
        self.assertIn("window.setTimeout(renderDirectories, 120)", self.js)
        self.assertIn("document.createDocumentFragment()", self.js)
        self.assertIn("继续显示", self.js)


if __name__ == "__main__":
    unittest.main()

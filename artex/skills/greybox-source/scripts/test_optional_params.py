#!/usr/bin/env python3
"""Tests for routes with optional parameters in extract_source_surface.py."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "extract_source_surface.py"

FILES = {
    "web.php": """<?php
Route::get('/users/{id?}', [UserController::class, 'show']);
Route::get('/files/{dir?}/{name}', [FileController::class, 'get']);
Route::get('/search?q=PRIVATE_FIXTURE', [SearchController::class, 'find']);
""",
    "routes.js": """router.get('/three/:a?/:b?/:c?', getThree);
router.get('/tab/:id?view=PRIVATE_FIXTURE', getTab);
router.get('/archive/urn:note?/PRIVATE_FIXTURE', getArchive);
""",
}


class OptionalParamsTest(unittest.TestCase):
    def test_routes(self):
        with tempfile.TemporaryDirectory() as root:
            for name, text in FILES.items():
                (Path(root) / name).write_text(text, encoding="utf-8")
            out = subprocess.run(
                [sys.executable, str(SCRIPT), root],
                capture_output=True, text=True, check=True,
            ).stdout
        routes = sorted((r["method"], r["path"], *r.get("params", [])) for r in json.loads(out)["routes"])
        self.assertEqual(routes, sorted([
            ("GET", "/users/{id}", "id"),
            ("GET", "/files/{dir}/{name}", "dir", "name"),
            ("GET", "/search"),
            ("GET", "/three/:a/:b/:c", "a", "b", "c"),
            ("GET", "/tab/:id", "id"),
            ("GET", "/archive/urn:note"),
        ]))
        # The value of a query string is not part of the output.
        self.assertNotIn("PRIVATE_FIXTURE", out)


if __name__ == "__main__":
    unittest.main()

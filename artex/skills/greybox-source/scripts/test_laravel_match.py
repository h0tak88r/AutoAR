#!/usr/bin/env python3
"""Tests for Laravel Route::match in extract_source_surface.py."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "extract_source_surface.py"

FILES = {
    "web.php": """<?php
Route::match(['get', 'POST'], '/orders/{id}', [OrderController::class, 'edit']);
Route::match(array('put'), '/old/{id}', [OldController::class, 'update']);
Route::match('delete', '/single/{id}', [SingleController::class, 'drop']);
Route::match(['get', /* 'post', */ 'put'], '/comment', [NoteController::class, 'edit']);
Route::match(['delete' => 'patch', '/*x' => 'put'], '/keyed', [KeyController::class, 'edit']);
Route::match([Verb::GET], '/constant', [ConstController::class, 'show']);
Route::match(['get'], '/search?q=PRIVATE_FIXTURE', [SearchController::class, 'find']);
Route::get('/plain', [PlainController::class, 'show']);
""",
}


class LaravelMatchTest(unittest.TestCase):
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
            ("GET", "/orders/{id}", "id"),
            ("POST", "/orders/{id}", "id"),
            ("PUT", "/old/{id}", "id"),
            ("DELETE", "/single/{id}", "id"),
            ("GET", "/comment"),
            ("PUT", "/comment"),
            ("PATCH", "/keyed"),
            ("PUT", "/keyed"),
            ("ANY", "/constant"),
            ("GET", "/search"),
            ("GET", "/plain"),
        ]))
        # The value of a query string is not part of the output.
        self.assertNotIn("PRIVATE_FIXTURE", out)


if __name__ == "__main__":
    unittest.main()

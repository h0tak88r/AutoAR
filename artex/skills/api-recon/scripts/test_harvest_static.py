import ntpath
import unittest

from harvest_static import WINDOWS_RESERVED, local_js_name


class LocalJsNameTests(unittest.TestCase):
    def assertNamed(self, url, expected):
        """Check the readable part of the name, before the "-<hash>.js" suffix."""
        self.assertRegex(local_js_name(url), r"-[0-9a-f]{12}\.js$")
        self.assertEqual(local_js_name(url).rsplit("-", 1)[0], expected)

    def test_name_keeps_the_url_path(self):
        self.assertNamed("https://t.example/app.js", "app")
        self.assertNamed("https://t.example/assets/index-3f2a.js", "assets_index-3f2a")
        self.assertNamed("https://t.example/js/app.js?v=2", "js_app")

    def test_same_url_always_gets_the_same_name(self):
        url = "https://t.example/shop/main.js"
        self.assertEqual(local_js_name(url), local_js_name(url))

    def test_distinct_urls_get_distinct_names(self):
        pairs = [
            ("https://t.example/shop/main.js", "https://t.example/admin/main.js"),
            ("https://t.example/next/main.js", "https://t.example/_next/main.js"),
            ("https://t.example/shop/main.js", "https://t.example/shop_main.js"),
            ("https://t.example/js/main.js", "https://cdn.example/js/main.js"),
            ("https://t.example/main.js?v=1", "https://t.example/main.js?v=2"),
            ("https://t.example/CON.js", "https://t.example/_CON.js"),
            ("https://t.example/Main.js", "https://t.example/main.js"),
        ]
        for a, b in pairs:
            with self.subTest(a=a, b=b):
                # lower(): Windows and macOS filenames are case-insensitive
                self.assertNotEqual(local_js_name(a).lower(), local_js_name(b).lower())

    def test_untrusted_path_stays_a_single_filename(self):
        for path in ("../../evil.js", "..\\..\\evil.js", "C:evil.js", "C:\\evil.js"):
            with self.subTest(path=path):
                name = local_js_name(f"https://t.example/{path}")
                # ntpath splits on "/", "\\" and drive letters
                self.assertEqual(ntpath.basename(name), name)

    def test_long_path_fits_in_a_filename(self):
        self.assertLessEqual(len(local_js_name("https://t.example/" + "a/" * 300 + "m.js")), 255)

    def test_non_js_is_skipped(self):
        self.assertIsNone(local_js_name("https://t.example/style.css"))
        self.assertIsNone(local_js_name("https://t.example/app.js/"))
        self.assertIsNone(local_js_name("https://t.example/"))

    def test_reserved_names_are_prefixed(self):
        for name in sorted(WINDOWS_RESERVED):
            for stem in (name, name.lower(), f"{name}.chunk", f"{name} "):
                with self.subTest(stem=stem):
                    self.assertNamed(f"https://t.example/{stem}.js", "_" + stem)

    def test_names_that_only_start_like_a_device_are_kept(self):
        for stem in ("console", "nullable", "com10", "auxiliary", "lpt"):
            with self.subTest(stem=stem):
                self.assertNamed(f"https://t.example/{stem}.js", stem)


if __name__ == "__main__":
    unittest.main()

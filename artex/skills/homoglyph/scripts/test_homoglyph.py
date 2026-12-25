import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import homoglyph  # noqa: E402


class TestHomoglyphGenerator(unittest.TestCase):
    def test_known_cyrillic_confusable_and_metadata(self):
        out = homoglyph.generate_vectors("admin", policy="cyrillic", max_variants=10)
        self.assertTrue(out["generated_test_data"])
        self.assertEqual(out["original"], "admin")
        self.assertEqual(out["policy"], "cyrillic")
        variants = out["variants"]
        self.assertGreaterEqual(len(variants), 2)
        first = variants[0]
        self.assertEqual(first["variant"], "\u0430dmin")
        self.assertEqual(first["codepoints"][0], "U+0430")
        self.assertIn("Cyrillic", first["scripts"])
        self.assertIn("Latin", first["scripts"])
        self.assertEqual(first["mappings"][0]["from"], "a")
        self.assertEqual(first["mappings"][0]["to"], "\u0430")

    def test_deterministic_output(self):
        a = homoglyph.generate_vectors("example.com", policy="mixed", max_variants=8)
        b = homoglyph.generate_vectors("example.com", policy="mixed", max_variants=8)
        self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True))

    def test_policies_supported(self):
        for pol in ("cyrillic", "greek", "fullwidth", "mixed"):
            out = homoglyph.generate_vectors("admin", policy=pol, max_variants=5)
            self.assertGreater(len(out["variants"]), 0, pol)

    def test_invalid_inputs_rejected(self):
        with self.assertRaises(ValueError):
            homoglyph.generate_vectors("")
        with self.assertRaises(ValueError):
            homoglyph.generate_vectors("a" * (homoglyph.MAX_INPUT_LEN + 1))
        with self.assertRaises(ValueError):
            homoglyph.generate_vectors("bad\ninput")
        with self.assertRaises(ValueError):
            homoglyph.generate_vectors("bad\u0085c1")
        with self.assertRaises(ValueError):
            homoglyph.generate_vectors("bad\u009bc1")
        with self.assertRaises(ValueError):
            homoglyph.generate_vectors("admin", policy="unknown")
        with self.assertRaises(ValueError):
            homoglyph.generate_vectors("admin", max_variants=0)
        with self.assertRaises(ValueError):
            homoglyph.generate_vectors("admin", max_variants=homoglyph.MAX_VARIANTS + 1)

    def test_output_bounded_by_max_variants(self):
        out = homoglyph.generate_vectors("abcdefghijklmnop", policy="fullwidth", max_variants=3)
        self.assertEqual(len(out["variants"]), 3)


if __name__ == "__main__":
    unittest.main()

import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import electron_fuses as ef  # noqa: E402


def build_wire(states: str, version: int = 1) -> bytes:
    raw = states.encode("ascii")
    return ef.SENTINEL + bytes([version, len(raw)]) + raw


def build_asar(header_obj: dict, body: bytes = b"") -> bytes:
    hj = json.dumps(header_obj, separators=(",", ":")).encode("utf-8")
    pad = (4 - (len(hj) % 4)) % 4
    hdr_obj_size = 4 + len(hj)
    hdr_buf_size = hdr_obj_size + 4 + pad
    preamble = struct.pack("<IIII", 4, hdr_buf_size, hdr_obj_size, len(hj))
    return preamble + hj + (b"\x00" * pad) + body


class TestElectronFuses(unittest.TestCase):
    def test_decode_wire_states_and_names(self):
        wire = build_wire("01001100r")
        res = ef.decode_wire(wire[len(ef.SENTINEL) :])
        self.assertIsNotNone(res)
        self.assertTrue(res["all_states_known"])
        self.assertEqual(res["wire_version"], 1)
        self.assertEqual(res["wire_length"], 9)
        self.assertEqual(res["by_name"]["RunAsNode"], "DISABLED")
        self.assertEqual(res["by_name"]["EnableCookieEncryption"], "ENABLED")
        self.assertEqual(
            res["by_name"]["EnableEmbeddedAsarIntegrityValidation"], "ENABLED"
        )
        self.assertEqual(res["by_name"]["OnlyLoadAppFromAsar"], "ENABLED")
        self.assertEqual(res["by_name"]["WasmTrapHandlers"], "REMOVED")

    def test_decode_wire_rejects_bad_version_and_truncation(self):
        self.assertIsNone(ef.decode_wire(b"\x02\x040000"))
        self.assertIsNone(ef.decode_wire(b"\x01\x080000"))
        self.assertIsNone(ef.decode_wire(b"\x01\x41" + b"0" * 65))
        self.assertIsNone(ef.decode_wire(b"\x01"))

    def test_version_prefers_ua_and_rejects_prerelease(self):
        buf = b"noise Electron/1.0.0 pad Chrome/136.0.7103.48 Electron/40.8.5 tail"
        ver, from_ua = ef.detect_electron_version(buf)
        self.assertEqual(ver, "40.8.5")
        self.assertTrue(from_ua)

        pre = b"Chrome/136.0.7103.48 Electron/41.2.1-beta.1 tail"
        ver2, from_ua2 = ef.detect_electron_version(pre)
        self.assertEqual(ver2, "")
        self.assertFalse(from_ua2)

    def test_version_crossing_chunk_boundary(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "splitver.bin")
            prefix = b"\xcf\xfa\xed\xfe" + build_wire("01001100")
            pad_len = 128 - (len(prefix) + len(b"Chrome/136.0.0.0 Electron/39.8.7"))
            data = prefix + b"\x00" * pad_len + b"Chrome/136.0.0.0 Electron/39.8.70 end"
            with open(p, "wb") as fh:
                fh.write(data)
            rep = ef.scan_binary(p, chunk_size=128)
            self.assertEqual(rep["electron_version"], "39.8.70")
            self.assertTrue(rep["version_from_ua"])

    def test_scan_binary_handles_chunk_boundary_sentinel(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "sample.bin")
            wire = build_wire("10110001")
            data = b"\x7fELF" + b"\x00" * 50 + wire + b" Chrome/130.0.0.0 Electron/39.8.7 "
            with open(p, "wb") as fh:
                fh.write(data)
            rep = ef.scan_binary(p, chunk_size=64)
            self.assertTrue(rep["found"])
            self.assertEqual(rep["format"], "elf")
            self.assertEqual(rep["by_name"]["RunAsNode"], "ENABLED")
            self.assertEqual(rep["electron_version"], "39.8.7")

    def test_invalid_state_decoy_does_not_mask_real_wire_and_retained_when_alone(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "decoy_states.bin")
            bad_ver = ef.SENTINEL + b"\x02\x04junk"
            bad_states = ef.SENTINEL + b"\x01\x08xxxxxxxx"
            real = build_wire("01001100")
            with open(p, "wb") as fh:
                fh.write(b"\x7fELF" + bad_ver + bad_states + b"\x00" * 16 + real)
            rep = ef.scan_binary(p)
            self.assertTrue(rep["found"])
            self.assertTrue(rep["all_states_known"])
            self.assertEqual(rep["by_name"]["EnableCookieEncryption"], "ENABLED")

            p2 = os.path.join(td, "only_bad_states.bin")
            with open(p2, "wb") as fh:
                fh.write(b"\x7fELF" + bad_states)
            rep2 = ef.scan_binary(p2)
            self.assertTrue(rep2["found"])
            self.assertFalse(rep2["all_states_known"])
            checks = ef.evaluate_checks([rep2], [])
            self.assertTrue(any(c["id"] == "fuse.wire_unknown_states" for c in checks))

    def test_cve_2026_70597_boundaries_and_no_wire_check(self):
        self.assertTrue(ef.is_cve_2026_70597_affected("39.8.7", "macho"))
        self.assertFalse(ef.is_cve_2026_70597_affected("39.8.8", "macho"))
        self.assertTrue(ef.is_cve_2026_70597_affected("40.8.5", "macho"))
        self.assertFalse(ef.is_cve_2026_70597_affected("40.9.0", "macho"))
        self.assertTrue(ef.is_cve_2026_70597_affected("41.2.0", "macho"))
        self.assertFalse(ef.is_cve_2026_70597_affected("41.2.1", "macho"))
        self.assertFalse(ef.is_cve_2026_70597_affected("42.0.0", "macho"))
        self.assertIsNone(ef.is_cve_2026_70597_affected("39.8.7", "elf"))

        checks = ef.evaluate_checks(
            [
                {
                    "path": "Demo.app/Electron Framework",
                    "format": "macho",
                    "found": False,
                    "electron_version": "40.8.5",
                }
            ],
            [],
        )
        ids = {c["id"] for c in checks}
        self.assertIn("runtime.CVE-2026-70597", ids)
        self.assertIn("fuse.wire", ids)

    def test_inspect_asar_valid_symlink_sibling_and_bounds(self):
        with tempfile.TemporaryDirectory() as td:
            res_dir = os.path.join(td, "resources")
            os.makedirs(res_dir)
            real_app = os.path.join(td, "real_app")
            os.makedirs(real_app)
            os.symlink(real_app, os.path.join(res_dir, "app"))

            pkg = json.dumps(
                {"name": "demo", "version": "1.2.3", "main": "dist/main.js"}
            ).encode("utf-8")
            header = {"files": {"package.json": {"offset": "0", "size": len(pkg)}}}
            asar_path = os.path.join(res_dir, "app.asar")
            with open(asar_path, "wb") as fh:
                fh.write(build_asar(header, pkg))
            rep = ef.inspect_asar(asar_path)
            self.assertTrue(rep["valid_header"])
            self.assertEqual(rep["app_name"], "demo")
            self.assertTrue(rep["unpacked_sibling_dir"])
            self.assertTrue(rep["unpacked_sibling_is_symlink"])

    def test_inspect_asar_rejects_overlap_recursion_and_overflow(self):
        with tempfile.TemporaryDirectory() as td:
            overlap = os.path.join(td, "overlap.asar")
            with open(overlap, "wb") as fh:
                fh.write(struct.pack("<IIII", 4, 16, 16, 12) + b'{"files":{}}' + b"\x00" * 16)
            self.assertFalse(ef.inspect_asar(overlap)["valid_header"])

            from unittest import mock

            nested = {"files": {}}
            cur = nested
            for _ in range(ef.MAX_ASAR_DEPTH + 5):
                nxt = {"files": {}}
                cur["files"]["d"] = nxt
                cur = nxt
            deep = os.path.join(td, "deep.asar")
            with open(deep, "wb") as fh:
                fh.write(build_asar(nested))
            self.assertFalse(ef.inspect_asar(deep)["valid_header"])

            with mock.patch("electron_fuses.json.loads", side_effect=RecursionError("max depth")):
                rec = ef.inspect_asar(deep)
            self.assertFalse(rec["valid_header"])
            self.assertIn("max depth", rec.get("error", ""))

            # Plain ValueError (e.g. >4300-digit integer conversion limit) must not abort the run.
            big_int_json = b'{"files":{"package.json":{"offset":"0","size":1}}}'
            bi_obj = 4 + len(big_int_json)
            big_int = os.path.join(td, "bigint.asar")
            with open(big_int, "wb") as fh:
                fh.write(struct.pack("<IIII", 4, bi_obj + 4, bi_obj, len(big_int_json)) + big_int_json)
            with mock.patch("electron_fuses.json.loads", side_effect=ValueError("int string limit")):
                bi_rep = ef.inspect_asar(big_int)
            self.assertFalse(bi_rep["valid_header"])
            self.assertIn("invalid ASAR header JSON", bi_rep.get("error", ""))

            ov_json = b'{"files":{"package.json":{"offset":"0","size":1e309}}}'
            ov_obj = 4 + len(ov_json)
            ov = os.path.join(td, "overflow.asar")
            with open(ov, "wb") as fh:
                fh.write(struct.pack("<IIII", 4, ov_obj + 4, ov_obj, len(ov_json)) + ov_json)
            ov_rep = ef.inspect_asar(ov)
            self.assertTrue(ov_rep["valid_header"])
            self.assertEqual(ov_rep["app_name"], "")

    def test_sibling_warning_preserved_when_asar_invalid(self):
        with tempfile.TemporaryDirectory() as td:
            res_dir = os.path.join(td, "resources")
            os.makedirs(os.path.join(res_dir, "app"))
            bad = os.path.join(res_dir, "app.asar")
            with open(bad, "wb") as fh:
                fh.write(b"not-an-asar")
            rep = ef.inspect_asar(bad)
            checks = ef.evaluate_checks([], [rep])
            ids = {c["id"] for c in checks}
            self.assertIn("asar.unpacked_sibling_app_dir", ids)
            self.assertIn("asar.header", ids)

    def test_fifo_framework_path_skipped(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("mkfifo unavailable")
        with tempfile.TemporaryDirectory() as td:
            fw = os.path.join(
                td,
                "Fifo.app",
                "Contents",
                "Frameworks",
                "Electron Framework.framework",
                "Electron Framework",
            )
            os.makedirs(os.path.dirname(fw))
            os.mkfifo(fw)
            self.assertFalse(ef._is_candidate_binary(fw, 0))
            bins, _ = ef.discover_targets(td)
            self.assertEqual(bins, [])

    def test_multiple_app_bundles_all_scanned(self):
        with tempfile.TemporaryDirectory() as td:
            for name, ver in (("One.app", "40.8.5"), ("Two.app", "41.2.1")):
                fw = os.path.join(
                    td,
                    name,
                    "Contents",
                    "Frameworks",
                    "Electron Framework.framework",
                    "Electron Framework",
                )
                os.makedirs(os.path.dirname(fw))
                with open(fw, "wb") as fh:
                    fh.write(
                        b"\xcf\xfa\xed\xfe"
                        + build_wire("10111001")
                        + f" Chrome/136.0.0.0 Electron/{ver} ".encode("ascii")
                    )
            rep = ef.scan_target(td)
            self.assertEqual(len(rep["binaries"]), 2)
            vers = {b["electron_version"] for b in rep["binaries"]}
            self.assertEqual(vers, {"40.8.5", "41.2.1"})

    def test_cli_json_output_and_max_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "demo.bin")
            with open(p, "wb") as fh:
                fh.write(
                    b"\xcf\xfa\xed\xfe"
                    + build_wire("01001100")
                    + b" Chrome/136.0.0.0 Electron/41.2.1 "
                )
            out = subprocess.check_output(
                [
                    sys.executable,
                    os.path.join(os.path.dirname(__file__), "electron_fuses.py"),
                    p,
                    "--pretty",
                ],
                text=True,
            )
            doc = json.loads(out)
            self.assertTrue(doc["offline_static_analysis"])
            self.assertTrue(
                any(
                    c["id"] == "runtime.CVE-2026-70597" and c["status"] == "INFO"
                    for c in doc["checks"]
                )
            )
            with self.assertRaises(ValueError):
                ef.scan_binary(p, max_bytes=16)

    def test_unreadable_asar_preserves_binary_report_and_uses_regular_open(self):
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            bin_path = os.path.join(td, "MyApp.exe")
            with open(bin_path, "wb") as fh:
                fh.write(b"MZ" + build_wire("01001100") + b"\x00" * (1024 * 1024))
            asar_path = os.path.join(td, "app.asar")
            with open(asar_path, "wb") as fh:
                fh.write(b"\x00" * 16)
            real_open = ef._open_regular_file

            def fake_open(path):
                if path.endswith("app.asar"):
                    raise ValueError("cannot open file: permission denied")
                return real_open(path)

            with mock.patch.object(ef, "_open_regular_file", side_effect=fake_open):
                rep = ef.scan_target(td)
            self.assertEqual(len(rep["binaries"]), 1)
            self.assertTrue(rep["binaries"][0]["found"])
            self.assertEqual(len(rep["asars"]), 1)
            self.assertFalse(rep["asars"][0]["valid_header"])
            self.assertIn("permission denied", rep["asars"][0]["error"])


    def test_discovery_cap_reports_truncated_and_omitted_binaries(self):
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            for name in ("app1.exe", "app2.exe", "app3.exe"):
                with open(os.path.join(td, name), "wb") as fh:
                    fh.write(b"MZ" + build_wire("01001100") + b"\x00" * (1024 * 1024))
            # Non-candidate text file must not inflate omitted_binaries.
            with open(os.path.join(td, "notes.txt"), "w", encoding="utf-8") as fh:
                fh.write("hello")

            with mock.patch.object(ef, "MAX_DISCOVERED_BINARIES", 1):
                rep = ef.scan_target(td)

            self.assertEqual(len(rep["binaries"]), 1)
            self.assertEqual(
                rep["discovery"],
                {
                    "truncated": True,
                    "omitted_binaries": 2,
                    "max_discovered_binaries": 1,
                },
            )
            self.assertTrue(
                any(
                    c["id"] == "discovery.truncated" and c["status"] == "WARN"
                    for c in rep["checks"]
                )
            )

            full = ef.scan_target(td)
            self.assertFalse(full["discovery"]["truncated"])
            self.assertEqual(full["discovery"]["omitted_binaries"], 0)


if __name__ == "__main__":
    unittest.main()
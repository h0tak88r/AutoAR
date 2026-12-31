import io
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


    @staticmethod
    def _build_pe64(signed: bool = False, cert_type: int = 0x0002, truncate_cert: bool = False) -> bytes:
        buf = bytearray(512)
        buf[0:2] = b"MZ"
        struct.pack_into("<I", buf, 0x3C, 0x40)
        buf[0x40:0x44] = b"PE\x00\x00"
        struct.pack_into("<H", buf, 0x40 + 20, 240)
        opt = 0x40 + 24
        struct.pack_into("<H", buf, opt, 0x020B)  # PE32+
        struct.pack_into("<I", buf, opt + 108, 16)
        if signed:
            cert_off = 512
            cert_payload = b"\x30\x82\x00\x08" + b"\x00" * 12
            cert_hdr = struct.pack("<IHH", 8 + len(cert_payload), 0x0200, cert_type)
            cert_entry = cert_hdr + cert_payload
            if truncate_cert:
                struct.pack_into("<II", buf, opt + 112 + 4 * 8, cert_off, len(cert_entry) + 64)
            else:
                struct.pack_into("<II", buf, opt + 112 + 4 * 8, cert_off, len(cert_entry))
                buf.extend(cert_entry)
        return bytes(buf)

    @staticmethod
    def _build_macho64(
        signed: bool = False,
        flags: int = 0,
        ident: str = "com.example.app",
        team: str = "TEAM123456",
        entitlements_xml: bytes | None = None,
    ) -> bytes:
        # Build optional SuperBlob
        sb = b""
        if signed:
            ident_b = ident.encode("utf-8") + b"\x00"
            team_b = team.encode("utf-8") + b"\x00"
            ident_off = 52
            team_off = ident_off + len(ident_b)
            cd_len = team_off + len(team_b)
            cd_hdr = struct.pack(">IIIIIIIIIIIII", 0xFADE0C02, cd_len, 0x20400, flags, cd_len, ident_off, 0, 0, 0, 0, 0, 0, team_off)
            cd_blob = cd_hdr + ident_b + team_b
            blobs = [(0, cd_blob)]
            if entitlements_xml is not None:
                blobs.append((5, struct.pack(">II", 0xFADE7171, 8 + len(entitlements_xml)) + entitlements_xml))
            idx_len = 12 + len(blobs) * 8
            rel = idx_len
            idx = bytearray()
            body = bytearray()
            for btype, bdata in blobs:
                idx.extend(struct.pack(">II", btype, rel))
                body.extend(bdata)
                rel += len(bdata)
            sb = struct.pack(">III", 0xFADE0CC0, idx_len + len(body), len(blobs)) + bytes(idx) + bytes(body)

        ncmds = 1 if signed else 0
        sizeofcmds = 16 if signed else 0
        hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, ncmds, sizeofcmds, 0, 0)
        pad_to = 64
        lc = struct.pack("<IIII", 0x1D, 16, pad_to, len(sb)) if signed else b""
        base = hdr + lc
        base += b"\x00" * (pad_to - len(base))
        return base + sb

    @staticmethod
    def _build_fat64(slices: list[bytes]) -> bytes:
        hdr_len = 8 + len(slices) * 32
        off = hdr_len
        table = bytearray()
        body = bytearray()
        for s in slices:
            table.extend(struct.pack(">IIQQII", 0x01000007, 0, off, len(s), 0, 0))
            body.extend(s)
            off += len(s)
        return struct.pack(">II", 0xCAFEBABF, len(slices)) + bytes(table) + bytes(body)

    def test_pe_signature_signed_unsigned_and_truncated(self):
        with tempfile.TemporaryDirectory() as td:
            u = os.path.join(td, "unsigned.exe")
            s = os.path.join(td, "signed.exe")
            tr = os.path.join(td, "trunc.exe")
            for p, data in (
                (u, self._build_pe64(signed=False)),
                (s, self._build_pe64(signed=True)),
                (tr, self._build_pe64(signed=True, truncate_cert=True)),
            ):
                with open(p, "wb") as fh:
                    fh.write(data)
            ru = ef.scan_binary(u)
            rs = ef.scan_binary(s)
            rt = ef.scan_binary(tr)
            self.assertFalse(ru["signing"]["signed"])
            self.assertTrue(rs["signing"]["signed"])
            self.assertTrue(rs["signing"]["has_authenticode"])
            self.assertEqual(rs["signing"]["signature_count"], 1)
            self.assertIsNone(rt["signing"]["signed"])
            self.assertIn("error", rt["signing"])
            checks = ef.evaluate_checks([ru, rs, rt], [])
            self.assertEqual([c["id"] for c in checks if c["target"] == u], ["signing.unsigned"])
            self.assertEqual([c["id"] for c in checks if c["target"] == s], [])
            self.assertEqual([c["id"] for c in checks if c["target"] == tr], ["signing.parse_error"])

    def test_macho_fat64_entitlements_and_helper_weaker(self):
        ent_xml = (
            b'<?xml version="1.0" encoding="UTF-8"?>'
            b'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
            b'"http://www.apple.com/DTDs/PropertyList-1.0.dtd">'
            b'<plist version="1.0"><dict>'
            b'<key>com.apple.security.cs.allow-dyld-environment-variables</key><true/>'
            b'</dict></plist>'
        )
        main_bin = self._build_macho64(signed=True, flags=0x10000)
        weak_helper = self._build_macho64(signed=True, flags=0x10000, entitlements_xml=ent_xml)
        adhoc_bin = self._build_macho64(signed=True, flags=0x0002)
        unsigned_bin = self._build_macho64(signed=False)
        mixed_fat64 = self._build_fat64([main_bin, adhoc_bin])

        with tempfile.TemporaryDirectory() as td:
            app = os.path.join(td, "Demo.app")
            main_p = os.path.join(app, "Contents", "MacOS", "Demo")
            fw_p = os.path.join(app, "Contents", "Frameworks", "Electron Framework.framework", "Electron Framework")
            hlp_p = os.path.join(app, "Contents", "Frameworks", "Demo Helper.app", "Contents", "MacOS", "Demo Helper")
            plist_p = os.path.join(app, "Contents", "Info.plist")
            plist_xml = (
                b'<?xml version="1.0" encoding="UTF-8"?>'
                b'<plist version="1.0"><dict>'
                b'<key>CFBundleExecutable</key><string>Demo</string>'
                b'</dict></plist>'
            )
            for p, data in ((main_p, main_bin), (fw_p, main_bin), (hlp_p, weak_helper), (plist_p, plist_xml)):
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "wb") as fh:
                    fh.write(data)
            rep = ef.scan_target(app)
            self.assertEqual(len(rep["bundle_signing"]), 1)
            self.assertTrue(rep["bundle_signing"][0]["main_signing"]["hardened_runtime"])
            self.assertEqual(rep["bundle_signing"][0]["main_signing"]["team_id"], "TEAM123456")
            ids = {c["id"] for c in rep["checks"]}
            self.assertIn("signing.helper_weaker", ids)

            # Fat64 with one ad-hoc slice must report adhoc=True and hardened_runtime=False
            fp = os.path.join(td, "mixed_fat64")
            up = os.path.join(td, "unsigned_macho")
            with open(fp, "wb") as fh:
                fh.write(mixed_fat64)
            with open(up, "wb") as fh:
                fh.write(unsigned_bin)
            rf = ef.scan_binary(fp)
            ru = ef.scan_binary(up)
            self.assertEqual(rf["signing"]["slice_count"], 2)
            self.assertTrue(rf["signing"]["adhoc"])
            self.assertFalse(rf["signing"]["hardened_runtime"])
            self.assertFalse(ru["signing"]["signed"])

    def test_corrupt_signing_headers_never_raise(self):
        with tempfile.TemporaryDirectory() as td:
            for idx, data in enumerate((b"MZ\x00\x00", b"\xcf\xfa\xed\xfe\x01", b"\xca\xfe\xba\xbf\x00\x00\x00\x99")):
                p = os.path.join(td, f"bad{idx}")
                with open(p, "wb") as fh:
                    fh.write(data)
                rep = ef.scan_binary(p)
                self.assertIn("signing", rep)

    def test_pe_non_pkcs7_cert_entry_warns_unsigned(self):
        raw = bytearray(self._build_pe64(signed=True))
        pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
        cert_off = struct.unpack_from("<I", raw, pe_off + 24 + 112 + 4 * 8)[0]
        struct.pack_into("<H", raw, cert_off + 6, 1)  # WIN_CERT_TYPE_X509 != PKCS#7
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "non_pkcs7.exe")
            with open(p, "wb") as fh:
                fh.write(raw)
            rep = ef.scan_binary(p)
            self.assertIs(rep["signing"]["signed"], False)
            self.assertIs(rep["signing"]["has_authenticode"], False)
            self.assertEqual(rep["signing"]["signature_count"], 1)
            checks = ef.evaluate_checks([rep], [])
            self.assertEqual([c["id"] for c in checks], ["signing.unsigned"])
            self.assertIn("no PKCS#7", checks[0]["detail"])

    def test_macho_empty_superblob_and_partial_fat64_slice_error(self):
        # Empty SuperBlob (length=0, count=0) must not be marked signed.
        bad_sb = struct.pack(">III", ef.CSMAGIC_EMBEDDED_SIGNATURE, 0, 0)
        hdr = struct.pack(">IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 1, 16, 0, 0)
        lc = struct.pack(">IIII", ef.LC_CODE_SIGNATURE, 16, 48, len(bad_sb))
        empty_sb_bin = hdr + lc + bad_sb
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "empty_sb")
            with open(p, "wb") as fh:
                fh.write(empty_sb_bin)
            rep = ef.scan_binary(p)
            self.assertIsNone(rep["signing"]["signed"])
            self.assertIn("error", rep["signing"])
            self.assertEqual([c["id"] for c in ef.evaluate_checks([rep], [])], ["signing.parse_error"])

            # FAT64 with one valid CS_ADHOC slice + one slice with invalid cmdsize.
            adhoc = self._build_macho64(signed=True, flags=0x0002)
            bad_slice = struct.pack(">IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 1, 4, 0, 0) + struct.pack(">II", ef.LC_CODE_SIGNATURE, 4)
            mixed = self._build_fat64([adhoc, bad_slice])
            mp = os.path.join(td, "mixed_bad")
            with open(mp, "wb") as fh:
                fh.write(mixed)
            mrep = ef.scan_binary(mp)
            self.assertIsNone(mrep["signing"]["signed"])
            self.assertTrue(mrep["signing"]["adhoc"])
            self.assertIn("error", mrep["signing"])
            ids = {c["id"] for c in ef.evaluate_checks([mrep], [])}
            self.assertIn("signing.parse_error", ids)
            self.assertIn("signing.adhoc", ids)

            # Reversed FAT64 magic must not be classified as Mach-O.
            rev = os.path.join(td, "rev_fat64")
            with open(rev, "wb") as fh:
                fh.write(b"\xbf\xba\xfe\xca\x00\x00\x00\x01" + b"\x00" * 32)
            rrep = ef.scan_binary(rev)
            self.assertEqual(rrep["format"], "unknown")

    def test_bundle_cfbundleexecutable_symlink_guard_and_listdir_error(self):
        from unittest import mock
        main_bin = self._build_macho64(signed=True, flags=0x10000)
        helper_bin = self._build_macho64(signed=True, flags=0x0002)
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as ext_td:
            ext_bin = os.path.join(ext_td, "Outside")
            with open(ext_bin, "wb") as fh:
                fh.write(helper_bin)

            app = os.path.join(td, "Demo.app")
            macos = os.path.join(app, "Contents", "MacOS")
            os.makedirs(macos, exist_ok=True)
            with open(os.path.join(macos, "AAA.txt"), "wb") as fh:
                fh.write(b"not a macho")
            with open(os.path.join(macos, "Demo"), "wb") as fh:
                fh.write(main_bin)
            fw_p = os.path.join(app, "Contents", "Frameworks", "Electron Framework.framework", "Electron Framework")
            os.makedirs(os.path.dirname(fw_p), exist_ok=True)
            with open(fw_p, "wb") as fh:
                fh.write(main_bin)
            with open(os.path.join(app, "Contents", "Info.plist"), "wb") as fh:
                fh.write(
                    b'<?xml version="1.0" encoding="UTF-8"?>'
                    b'<plist version="1.0"><dict>'
                    b'<key>CFBundleExecutable</key><string>Demo</string>'
                    b'</dict></plist>'
                )
            hlp_dir = os.path.join(app, "Contents", "Frameworks", "Demo Helper.app")
            os.makedirs(hlp_dir, exist_ok=True)
            # Symlink intermediate Contents dir to an outside directory.
            ext_contents = os.path.join(ext_td, "Contents")
            os.makedirs(os.path.join(ext_contents, "MacOS"), exist_ok=True)
            with open(os.path.join(ext_contents, "MacOS", "Evil"), "wb") as fh:
                fh.write(helper_bin)
            try:
                os.symlink(ext_contents, os.path.join(hlp_dir, "Contents"))
                symlink_created = True
            except (OSError, NotImplementedError):
                symlink_created = False

            rep = ef.scan_target(app)
            self.assertEqual(len(rep["bundle_signing"]), 1)
            self.assertTrue(rep["bundle_signing"][0]["main_path"].endswith("Demo"))
            if symlink_created:
                self.assertEqual(rep["bundle_signing"][0]["helpers"], [])

            # PermissionError in os.listdir must not crash scan_target.
            real_listdir = os.listdir
            def deny_frameworks(path):
                if path.endswith(os.path.join("Contents", "Frameworks")):
                    raise PermissionError("denied")
                return real_listdir(path)
            with mock.patch.object(ef.os, "listdir", side_effect=deny_frameworks):
                rep2 = ef.scan_target(app)
            self.assertEqual(len(rep2["binaries"]), 1)
            self.assertEqual(len(rep2["bundle_signing"]), 1)
            self.assertEqual(rep2["bundle_signing"][0]["helpers"], [])


    def test_signing_review_edge_cases(self):
        # NUL in bundle executable name must be rejected cleanly without ValueError
        self.assertIsNone(ef._safe_bundle_dir("/tmp", "bad\x00dir"))
        self.assertIsNone(ef._safe_bundle_file("/tmp", "/tmp", "bad\x00exe"))

        # Fat64: ad-hoc+runtime slice paired with signed-without-runtime slice emits BOTH warnings
        adhoc_rt = self._build_macho64(signed=True, flags=0x10002)
        signed_no_rt = self._build_macho64(signed=True, flags=0x0000)
        mixed = self._build_fat64([adhoc_rt, signed_no_rt])
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "mixed_rt")
            with open(p, "wb") as fh:
                fh.write(mixed)
            rep = ef.scan_binary(p)
            ids = {c["id"] for c in ef.evaluate_checks([rep], [])}
            self.assertIn("signing.adhoc", ids)
            self.assertIn("signing.no_hardened_runtime", ids)

        # Helper parse error and omitted-helper truncation emit WARN checks
        checks = ef.evaluate_checks(
            [],
            [],
            [
                {
                    "bundle": "/Demo.app",
                    "main_path": "/Demo.app/Contents/MacOS/Demo",
                    "main_signing": {"format": "macho", "signed": True, "hardened_runtime": True},
                    "helpers": [
                        {
                            "path": "/Demo.app/Contents/Frameworks/H.app/Contents/MacOS/H",
                            "signing": {"format": "macho", "signed": None, "error": "truncated"},
                        }
                    ],
                    "helpers_omitted": 2,
                }
            ],
        )
        cids = {c["id"] for c in checks}
        self.assertIn("signing.parse_error", cids)
        self.assertIn("signing.helpers_truncated", cids)

    def test_truncated_macho_load_commands_report_parse_error(self) -> None:
        # 32-byte 64-bit Mach-O header claiming ncmds=1 with no load commands.
        hdr = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 16, 0, 0)
        sig = ef._parse_macho_signature(io.BytesIO(hdr), len(hdr))
        self.assertIsNone(sig["signed"])
        self.assertIn("truncated", sig.get("error", "").lower())

if __name__ == "__main__":
    unittest.main()

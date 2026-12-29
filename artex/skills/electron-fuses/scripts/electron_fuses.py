#!/usr/bin/env python3
"""Offline, read-only Electron V1 fuse wire and ASAR header checker."""

from __future__ import annotations

import argparse
import json
import math
import os
import plistlib
import re
import stat
import struct
import sys
from typing import Any

SENTINEL = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"

FUSE_V1_NAMES = (
    "RunAsNode",
    "EnableCookieEncryption",
    "EnableNodeOptionsEnvironmentVariable",
    "EnableNodeCliInspectArguments",
    "EnableEmbeddedAsarIntegrityValidation",
    "OnlyLoadAppFromAsar",
    "LoadBrowserProcessSpecificV8Snapshot",
    "GrantFileProtocolExtraPrivileges",
    "WasmTrapHandlers",
)

STATE_MAP = {
    ord("0"): "DISABLED",
    ord("1"): "ENABLED",
    ord("r"): "REMOVED",
    ord("i"): "INHERIT",
}

MAX_WIRE_SLOTS = 64
MAX_WIRE_BYTES = 2 + MAX_WIRE_SLOTS
CHUNK_SIZE = 4 * 1024 * 1024
CHUNK_OVERLAP = 128
DEFAULT_MAX_BYTES = 1024 * 1024 * 1024  # 1 GiB
MAX_ASAR_HEADER_BYTES = 64 * 1024 * 1024
MAX_ASAR_DEPTH = 64
MAX_ASAR_ENTRIES = 50_000
MAX_PACKAGE_JSON_BYTES = 1024 * 1024
MAX_DISCOVERED_BINARIES = 32
MAX_WALK_DEPTH = 6
MIN_BIN_FALLBACK_BYTES = 20 * 1024 * 1024

RE_ELECTRON_UA = re.compile(
    rb"Chrome/\d{1,3}\.\d+\.\d+\.\d+\s+Electron/(\d{1,3}\.\d{1,3}\.\d{1,3})(?![0-9A-Za-z.\-+])"
)
RE_ELECTRON_VER = re.compile(
    rb"Electron/(\d{1,3}\.\d{1,3}\.\d{1,3})(?![0-9A-Za-z.\-+])"
)

CVE_2026_70597_FIXED = {
    39: (39, 8, 8),
    40: (40, 9, 0),
    41: (41, 2, 1),
}

SKIP_DIR_NAMES = frozenset(
    {".git", "node_modules", "__pycache__", "locales", "swiftshader"}
)

# Mach-O / Apple code-signing constants
MACHO_MAGIC_32_BE = 0xFEEDFACE
MACHO_MAGIC_32_LE = 0xCEFAEDFE
MACHO_MAGIC_64_BE = 0xFEEDFACF
MACHO_MAGIC_64_LE = 0xCFFAEDFE
MACHO_FAT_MAGIC_BE = 0xCAFEBABE
MACHO_FAT_MAGIC_64_BE = 0xCAFEBABF
LC_CODE_SIGNATURE = 0x1D
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
CS_ADHOC = 0x0002
CS_RUNTIME = 0x10000
MAX_FAT_SLICES = 16
MAX_LOAD_COMMANDS = 4096
MAX_SUPERBLOB_SLOTS = 64
MAX_ENTITLEMENTS_BYTES = 1024 * 1024
MAX_PE_CERTS = 64
MAX_BUNDLE_SIGN_BINARIES = 32
WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x0002

INJECTION_ENTITLEMENTS = (
    "com.apple.security.cs.allow-jit",
    "com.apple.security.cs.allow-unsigned-executable-memory",
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.cs.allow-dyld-environment-variables",
    "com.apple.security.get-task-allow",
)


def parse_semver(version: str) -> tuple[int, int, int] | None:
    parts = version.split(".")
    if len(parts) != 3:
        return None
    try:
        maj, minor, patch = (int(p) for p in parts)
    except ValueError:
        return None
    if maj < 1 or minor < 0 or patch < 0:
        return None
    return (maj, minor, patch)


def detect_electron_version(buf: bytes, *, is_eof: bool = True) -> tuple[str, bool]:
    """Return (version, from_ua). Defers matches touching an unfinished chunk boundary."""
    for m in RE_ELECTRON_UA.finditer(buf):
        if not is_eof and m.end() == len(buf):
            continue
        ver = m.group(1).decode("ascii", errors="ignore")
        if parse_semver(ver) is not None:
            return ver, True
    for m in RE_ELECTRON_VER.finditer(buf):
        if not is_eof and m.end() == len(buf):
            continue
        ver = m.group(1).decode("ascii", errors="ignore")
        if parse_semver(ver) is not None:
            return ver, False
    return "", False


def decode_wire(after: bytes) -> dict[str, Any] | None:
    if len(after) < 2:
        return None
    wire_version = after[0]
    wire_len = after[1]
    if wire_version != 1 or wire_len <= 0 or wire_len > MAX_WIRE_SLOTS:
        return None
    if len(after) < 2 + wire_len:
        return None
    fuses: list[dict[str, Any]] = []
    by_name: dict[str, str] = {}
    all_known = True
    for idx in range(wire_len):
        raw = after[2 + idx]
        state = STATE_MAP.get(raw, "UNKNOWN")
        if state == "UNKNOWN":
            all_known = False
        name = FUSE_V1_NAMES[idx] if idx < len(FUSE_V1_NAMES) else f"Fuse_{idx}"
        fuses.append(
            {
                "index": idx,
                "name": name,
                "raw": chr(raw) if 32 <= raw < 127 else f"0x{raw:02x}",
                "state": state,
            }
        )
        by_name[name] = state
    return {
        "wire_version": wire_version,
        "wire_length": wire_len,
        "fuses": fuses,
        "by_name": by_name,
        "all_states_known": all_known,
    }


def _detect_binary_format(head: bytes, path: str) -> str:
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head.startswith(b"MZ"):
        return "pe"
    if head[:4] in (
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\xbe\xba\xfe\xca",
        b"\xca\xfe\xba\xbf",
    ):
        return "macho"
    norm = path.replace("\\", "/")
    if norm.endswith(
        ".app/Contents/Frameworks/Electron Framework.framework/Electron Framework"
    ):
        return "macho"
    return "unknown"


def _open_regular_file(path: str) -> tuple[Any, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ValueError(f"cannot open file {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"target is not a regular file: {path}")
        fh = os.fdopen(fd, "rb")
    except Exception:
        os.close(fd)
        raise
    return fh, st


def _read_at(fh: Any, offset: int, length: int, file_size: int) -> bytes | None:
    if offset < 0 or length < 0 or offset > file_size or length > file_size - offset:
        return None
    fh.seek(offset)
    data = fh.read(length)
    if len(data) != length:
        return None
    return data


def _read_cstr(buf: bytes, offset: int) -> str:
    if offset <= 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset)
    if end < 0:
        end = len(buf)
    return buf[offset:min(end, offset + 256)].decode("utf-8", errors="replace")


def _parse_pe_signature(fh: Any, file_size: int) -> dict[str, Any]:
    out: dict[str, Any] = {
        "format": "pe",
        "signed": False,
        "signature_count": 0,
        "has_authenticode": False,
    }
    dos = _read_at(fh, 0, 0x40, file_size)
    if dos is None or dos[:2] != b"MZ":
        out["signed"] = None
        out["error"] = "invalid DOS header"
        return out
    pe_off = struct.unpack_from("<I", dos, 0x3C)[0]
    coff = _read_at(fh, pe_off, 24, file_size)
    if coff is None or coff[:4] != b"PE\x00\x00":
        out["signed"] = None
        out["error"] = "invalid PE header"
        return out
    opt_size = struct.unpack_from("<H", coff, 20)[0]
    opt_off = pe_off + 24
    opt_head = _read_at(fh, opt_off, min(opt_size, 160), file_size)
    if opt_head is None or len(opt_head) < 2:
        out["signed"] = None
        out["error"] = "truncated PE optional header"
        return out
    opt_magic = struct.unpack_from("<H", opt_head, 0)[0]
    if opt_magic == 0x010B:  # PE32
        rva_count_off, sec_dir_off = 92, 96 + 4 * 8
    elif opt_magic == 0x020B:  # PE32+
        rva_count_off, sec_dir_off = 108, 112 + 4 * 8
    else:
        out["signed"] = None
        out["error"] = f"unknown PE optional magic 0x{opt_magic:04x}"
        return out
    if len(opt_head) < sec_dir_off + 8:
        return out
    num_rva = struct.unpack_from("<I", opt_head, rva_count_off)[0]
    if num_rva <= 4:
        return out
    cert_off, cert_size = struct.unpack_from("<II", opt_head, sec_dir_off)
    if cert_off == 0 or cert_size == 0:
        return out
    if cert_off > file_size or cert_size > file_size - cert_off:
        out["signed"] = None
        out["error"] = "PE security directory extends past EOF"
        return out

    pos = cert_off
    end = cert_off + cert_size
    count = 0
    has_pkcs7 = False
    while pos + 8 <= end and count < MAX_PE_CERTS:
        hdr = _read_at(fh, pos, 8, file_size)
        if hdr is None:
            out["error"] = "truncated WIN_CERTIFICATE entry"
            break
        dw_len, _w_rev, w_type = struct.unpack("<IHH", hdr)
        if dw_len < 8 or dw_len > end - pos:
            out["error"] = "invalid WIN_CERTIFICATE length"
            break
        count += 1
        if w_type == WIN_CERT_TYPE_PKCS_SIGNED_DATA:
            has_pkcs7 = True
        step = (dw_len + 7) & ~7
        if step == 0 or pos + step > end:
            break
        pos += step

    out["signed"] = None if ("error" in out and not has_pkcs7) else has_pkcs7
    out["signature_count"] = count
    out["has_authenticode"] = has_pkcs7
    return out


def _parse_macho_superblob(fh: Any, sig_off: int, sig_size: int, file_size: int) -> dict[str, Any]:
    info: dict[str, Any] = {
        "signed": None,
        "adhoc": False,
        "hardened_runtime": False,
        "signing_id": "",
        "team_id": "",
        "injection_entitlements": [],
    }
    sb_hdr = _read_at(fh, sig_off, 12, file_size)
    if sb_hdr is None:
        info["error"] = "truncated LC_CODE_SIGNATURE SuperBlob"
        return info
    magic, length, count = struct.unpack(">III", sb_hdr)
    if (
        magic != CSMAGIC_EMBEDDED_SIGNATURE
        or length < 12
        or length > sig_size
        or count > MAX_SUPERBLOB_SLOTS
        or 12 + count * 8 > length
    ):
        info["error"] = "invalid LC_CODE_SIGNATURE SuperBlob"
        return info
    idx_bytes = _read_at(fh, sig_off + 12, count * 8, file_size)
    if idx_bytes is None:
        info["error"] = "truncated SuperBlob index"
        return info

    found_cd = False
    ents: set[str] = set()
    for i in range(count):
        _blob_type, blob_rel = struct.unpack_from(">II", idx_bytes, i * 8)
        if blob_rel >= length:
            continue
        blob_off = sig_off + blob_rel
        bh = _read_at(fh, blob_off, 8, file_size)
        if bh is None:
            continue
        b_magic, b_len = struct.unpack(">II", bh)
        if b_len < 8 or blob_rel + b_len > length:
            continue
        if b_magic == CSMAGIC_CODEDIRECTORY and b_len >= 40:
            cd = _read_at(fh, blob_off, min(b_len, 4096), file_size)
            if cd is None:
                continue
            found_cd = True
            version, flags, _hash_off, ident_off = struct.unpack_from(">IIII", cd, 8)
            if flags & CS_ADHOC:
                info["adhoc"] = True
            if flags & CS_RUNTIME:
                info["hardened_runtime"] = True
            if not info["signing_id"]:
                info["signing_id"] = _read_cstr(cd, ident_off)
            if version >= 0x20200 and len(cd) >= 52 and not info["team_id"]:
                team_off = struct.unpack_from(">I", cd, 48)[0]
                info["team_id"] = _read_cstr(cd, team_off)
        elif b_magic == CSMAGIC_EMBEDDED_ENTITLEMENTS and 8 < b_len <= MAX_ENTITLEMENTS_BYTES:
            xml_bytes = _read_at(fh, blob_off + 8, b_len - 8, file_size)
            if xml_bytes is None:
                continue
            stripped = xml_bytes.lstrip()
            if not (stripped.startswith(b"<?xml") or stripped.startswith(b"<plist")):
                continue
            if b"<!ENTITY" in stripped.upper():
                continue
            try:
                parsed = plistlib.loads(xml_bytes, fmt=plistlib.FMT_XML)
            except Exception:
                continue
            if isinstance(parsed, dict):
                for key in INJECTION_ENTITLEMENTS:
                    if parsed.get(key) is True:
                        ents.add(key)
    info["injection_entitlements"] = sorted(ents)
    if found_cd:
        info["signed"] = True
    else:
        info["signed"] = None
        info["error"] = "LC_CODE_SIGNATURE SuperBlob contains no usable CodeDirectory"
    return info


def _parse_macho_slice(fh: Any, slice_off: int, slice_size: int, file_size: int) -> dict[str, Any]:
    hdr = _read_at(fh, slice_off, 28, file_size)
    if hdr is None:
        return {"signed": None, "error": "truncated Mach-O header"}
    magic_be = struct.unpack_from(">I", hdr, 0)[0]
    if magic_be in (MACHO_MAGIC_32_BE, MACHO_MAGIC_64_BE):
        endian = ">"
        is_64 = magic_be == MACHO_MAGIC_64_BE
    elif magic_be in (MACHO_MAGIC_32_LE, MACHO_MAGIC_64_LE):
        endian = "<"
        is_64 = magic_be == MACHO_MAGIC_64_LE
    else:
        return {"signed": None, "error": f"unknown Mach-O slice magic 0x{magic_be:08x}"}
    hdr_size = 32 if is_64 else 28
    if slice_size < hdr_size:
        return {"signed": None, "error": "Mach-O header extends past slice"}
    ncmds = struct.unpack_from(f"{endian}I", hdr, 16)[0]
    if ncmds > MAX_LOAD_COMMANDS:
        return {"signed": None, "error": "Mach-O load command count exceeds cap"}
    pos = slice_off + hdr_size
    limit = slice_off + slice_size
    for _ in range(ncmds):
        if pos + 8 > limit:
            return {"signed": None, "error": "truncated Mach-O load command"}
        lc = _read_at(fh, pos, 8, file_size)
        if lc is None:
            return {"signed": None, "error": "truncated Mach-O load command"}
        cmd, cmdsize = struct.unpack(f"{endian}II", lc)
        if cmdsize < 8 or pos + cmdsize > limit:
            return {"signed": None, "error": "invalid Mach-O load command size"}
        if cmd == LC_CODE_SIGNATURE and cmdsize >= 16:
            ld = _read_at(fh, pos + 8, 8, file_size)
            if ld is None:
                return {"signed": None, "error": "truncated LC_CODE_SIGNATURE"}
            dataoff, datasize = struct.unpack(f"{endian}II", ld)
            if dataoff > slice_size or datasize > slice_size - dataoff:
                return {"signed": None, "error": "LC_CODE_SIGNATURE extends past slice"}
            return _parse_macho_superblob(fh, slice_off + dataoff, datasize, file_size)
        pos += cmdsize
    return {
        "signed": False,
        "adhoc": False,
        "hardened_runtime": False,
        "signing_id": "",
        "team_id": "",
        "injection_entitlements": [],
    }


def _parse_macho_signature(fh: Any, file_size: int) -> dict[str, Any]:
    head = _read_at(fh, 0, 8, file_size)
    if head is None:
        return {"format": "macho", "signed": None, "error": "truncated Mach-O header"}
    magic_be = struct.unpack_from(">I", head, 0)[0]
    slices: list[tuple[int, int]] = []
    if magic_be in (MACHO_FAT_MAGIC_BE, MACHO_FAT_MAGIC_64_BE):
        is_fat64 = magic_be == MACHO_FAT_MAGIC_64_BE
        nfat = struct.unpack_from(">I", head, 4)[0]
        if nfat == 0 or nfat > MAX_FAT_SLICES:
            return {"format": "macho", "signed": None, "error": f"invalid fat slice count {nfat}"}
        entry_sz = 32 if is_fat64 else 20
        table = _read_at(fh, 8, nfat * entry_sz, file_size)
        if table is None:
            return {"format": "macho", "signed": None, "error": "truncated fat header table"}
        for i in range(nfat):
            base = i * entry_sz
            if is_fat64:
                off, sz = struct.unpack_from(">QQ", table, base + 8)
            else:
                off, sz = struct.unpack_from(">II", table, base + 8)
            if off > file_size or sz > file_size - off:
                return {"format": "macho", "signed": None, "error": "fat slice extends past EOF"}
            slices.append((off, sz))
    else:
        slices.append((0, file_size))

    slice_results = [_parse_macho_slice(fh, off, sz, file_size) for off, sz in slices]
    signed_vals = [r.get("signed") for r in slice_results]
    if any(v is None for v in signed_vals):
        agg_signed: bool | None = None
    elif all(v is True for v in signed_vals):
        agg_signed = True
    else:
        agg_signed = False
    any_adhoc = any(r.get("adhoc") is True for r in slice_results)
    all_hardened = agg_signed is True and all(r.get("hardened_runtime") is True for r in slice_results)
    ents = sorted({e for r in slice_results for e in r.get("injection_entitlements", [])})
    signing_id = next((r.get("signing_id", "") for r in slice_results if r.get("signing_id")), "")
    team_id = next((r.get("team_id", "") for r in slice_results if r.get("team_id")), "")
    res: dict[str, Any] = {
        "format": "macho",
        "signed": agg_signed,
        "adhoc": any_adhoc,
        "hardened_runtime": all_hardened,
        "slice_count": len(slice_results),
        "signing_id": signing_id,
        "team_id": team_id,
        "injection_entitlements": ents,
    }
    first_err = next((r.get("error") for r in slice_results if r.get("error")), None)
    if first_err:
        res["error"] = first_err
    return res


def inspect_binary_signature(fh: Any, file_size: int, bin_format: str) -> dict[str, Any]:
    """Inspect PE Authenticode or Mach-O LC_CODE_SIGNATURE headers without verifying trust chains."""
    if bin_format == "pe":
        return _parse_pe_signature(fh, file_size)
    if bin_format == "macho":
        return _parse_macho_signature(fh, file_size)
    return {"format": bin_format, "signed": None}


def inspect_signature_path(path: str) -> dict[str, Any]:
    fh, st = _open_regular_file(path)
    try:
        head = fh.read(8)
        bin_format = _detect_binary_format(head, path)
        return inspect_binary_signature(fh, st.st_size, bin_format)
    finally:
        fh.close()


def _is_within_root(root_real: str, candidate: str) -> bool:
    try:
        return os.path.commonpath([root_real, os.path.realpath(candidate)]) == root_real
    except ValueError:
        return False


def _safe_bundle_dir(root_real: str, *parts: str) -> str | None:
    cur = root_real
    for part in parts:
        if not part or "\x00" in part or part in (".", "..") or os.sep in part or (os.altsep and os.altsep in part):
            return None
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except OSError:
            return None
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return None
    return cur if _is_within_root(root_real, cur) else None


def _safe_bundle_file(root_real: str, parent: str, name: str) -> str | None:
    if not name or "\x00" in name or name in (".", "..") or os.sep in name or (os.altsep and os.altsep in name):
        return None
    fp = os.path.join(parent, name)
    try:
        st = os.lstat(fp)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return None
    return fp if _is_within_root(root_real, fp) else None


def _read_bundle_executable(root_real: str, macos_dir: str) -> str | None:
    contents_dir = _safe_bundle_dir(root_real, "Contents")
    if contents_dir is None:
        return None
    plist_path = _safe_bundle_file(root_real, contents_dir, "Info.plist")
    if plist_path is None:
        return None
    try:
        fh, st = _open_regular_file(plist_path)
        try:
            if st.st_size > 1 << 20:
                return None
            raw = fh.read(1 << 20)
        finally:
            fh.close()
    except (OSError, ValueError):
        return None
    if not raw.startswith(b"bplist") and b"<!ENTITY" in raw.upper():
        return None
    try:
        info = plistlib.loads(raw)
    except Exception:
        return None
    if not isinstance(info, dict):
        return None
    exe_name = info.get("CFBundleExecutable")
    if not isinstance(exe_name, str):
        return None
    exe_name = exe_name.strip()
    fp = _safe_bundle_file(root_real, macos_dir, exe_name)
    if fp is None:
        return None
    try:
        fh, _ = _open_regular_file(fp)
        try:
            head = fh.read(8)
        finally:
            fh.close()
    except (OSError, ValueError):
        return None
    return fp if _detect_binary_format(head, fp) == "macho" else None


def _discover_bundle_signing_targets(app_root: str) -> tuple[list[str], list[str], int]:
    """Return (main_executables, helper_executables) inside a macOS .app bundle."""
    mains: list[str] = []
    helpers: list[str] = []
    helpers_omitted = 0
    root_real = os.path.realpath(app_root)
    macos_dir = _safe_bundle_dir(root_real, "Contents", "MacOS")
    if macos_dir is not None:
        main_exe = _read_bundle_executable(root_real, macos_dir)
        if main_exe is not None:
            mains.append(main_exe)

    fw_dir = _safe_bundle_dir(root_real, "Contents", "Frameworks")
    if fw_dir is not None:
        try:
            fw_entries = sorted(os.listdir(fw_dir))
        except OSError:
            fw_entries = []
        for entry in fw_entries:
            if not entry.endswith(".app"):
                continue
            h_macos = _safe_bundle_dir(root_real, "Contents", "Frameworks", entry, "Contents", "MacOS")
            if h_macos is None:
                continue
            try:
                helper_files = sorted(os.listdir(h_macos))
            except OSError:
                continue
            for fname in helper_files:
                fp = _safe_bundle_file(root_real, h_macos, fname)
                if fp is None:
                    continue
                if len(helpers) < MAX_BUNDLE_SIGN_BINARIES:
                    helpers.append(fp)
                else:
                    helpers_omitted += 1
    return mains, helpers, helpers_omitted


def scan_binary(
    path: str,
    *,
    chunk_size: int = CHUNK_SIZE,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> dict[str, Any]:
    fh_ctx, st = _open_regular_file(path)
    try:
        size = st.st_size
        if size > max_bytes:
            raise ValueError(f"binary exceeds max_bytes ({size} > {max_bytes}): {path}")

        found_valid = False
        offset = 0
        decoded: dict[str, Any] | None = None
        fallback_offset = 0
        fallback_decoded: dict[str, Any] | None = None
        electron_version = ""
        ver_from_ua = False
        bin_format = "unknown"
        base_offset = 0
        bytes_read = 0
        carry = b""

        def read_bounded(n: int) -> bytes:
            nonlocal bytes_read
            chunk_data = fh_ctx.read(n)
            bytes_read += len(chunk_data)
            if bytes_read > max_bytes:
                raise ValueError(
                    f"binary grew past max_bytes while reading ({bytes_read} > {max_bytes}): {path}"
                )
            return chunk_data

        pending = read_bounded(chunk_size)
        while pending:
            nxt = read_bounded(chunk_size)
            is_eof = len(nxt) == 0
            chunk = pending
            pending = nxt

            if base_offset == 0 and not carry:
                bin_format = _detect_binary_format(chunk[:8], path)
            window = carry + chunk
            window_start = base_offset - len(carry)

            if not found_valid:
                pos = 0
                while True:
                    idx = window.find(SENTINEL, pos)
                    if idx < 0:
                        break
                    start = idx + len(SENTINEL)
                    cand_slice = window[start : start + MAX_WIRE_BYTES]
                    cand = decode_wire(cand_slice)
                    if cand is not None:
                        if cand["all_states_known"]:
                            found_valid = True
                            offset = window_start + idx
                            decoded = cand
                            break
                        if fallback_decoded is None:
                            fallback_offset = window_start + idx
                            fallback_decoded = cand
                    pos = idx + 1

            if not ver_from_ua:
                ver, is_ua = detect_electron_version(window, is_eof=is_eof)
                if ver and (is_ua or not electron_version):
                    electron_version = ver
                    ver_from_ua = is_ua

            if found_valid and ver_from_ua:
                break

            base_offset += len(chunk)
            carry = window[-CHUNK_OVERLAP:] if len(window) > CHUNK_OVERLAP else window
        signing_info = inspect_binary_signature(fh_ctx, size, bin_format)
    finally:
        fh_ctx.close()

    final_decoded = decoded if found_valid else fallback_decoded
    final_offset = offset if found_valid else fallback_offset
    found = final_decoded is not None

    result: dict[str, Any] = {
        "path": path,
        "format": bin_format,
        "size_bytes": size,
        "found": found,
        "electron_version": electron_version,
        "version_from_ua": ver_from_ua,
        "signing": signing_info,
    }
    if found and final_decoded is not None:
        result["offset"] = final_offset
        result.update(final_decoded)
    return result


def is_cve_2026_70597_affected(version: str, bin_format: str) -> bool | None:
    if bin_format != "macho" or not version:
        return None
    parsed = parse_semver(version)
    if parsed is None:
        return None
    maj = parsed[0]
    if maj >= 42:
        return False
    if maj < 39:
        return True
    return parsed < CVE_2026_70597_FIXED[maj]


def _walk_asar_files(
    node: dict[str, Any],
    prefix: str,
    depth: int,
    counter: list[int],
    traversal_paths: list[str],
    sample_entries: list[str],
) -> dict[str, Any] | None:
    if depth > MAX_ASAR_DEPTH:
        raise ValueError(f"ASAR directory nesting exceeds {MAX_ASAR_DEPTH}")
    files = node.get("files")
    if not isinstance(files, dict):
        return None
    pkg_meta: dict[str, Any] | None = None
    for name, entry in files.items():
        counter[0] += 1
        if counter[0] > MAX_ASAR_ENTRIES:
            raise ValueError(f"ASAR entry count exceeds {MAX_ASAR_ENTRIES}")
        if not isinstance(name, str) or not isinstance(entry, dict):
            continue
        if name in ("..", ".") or "/" in name or "\\" in name or "\x00" in name:
            if len(traversal_paths) < 20:
                traversal_paths.append(f"{prefix}/{name}" if prefix else name)
            continue
        rel = f"{prefix}/{name}" if prefix else name
        if len(sample_entries) < 25:
            sample_entries.append(rel)
        if "files" in entry:
            sub = _walk_asar_files(
                entry, rel, depth + 1, counter, traversal_paths, sample_entries
            )
            if sub is not None and pkg_meta is None:
                pkg_meta = sub
        elif rel == "package.json" and "size" in entry and "offset" in entry:
            pkg_meta = entry
    return pkg_meta


def _safe_nonneg_int(val: Any) -> int | None:
    if isinstance(val, bool):
        return None
    if isinstance(val, float) and not math.isfinite(val):
        return None
    try:
        n = int(val) if isinstance(val, (int, float)) else int(str(val))
    except (TypeError, ValueError, OverflowError):
        return None
    return n if n >= 0 else None


def inspect_asar(path: str) -> dict[str, Any]:
    sibling_app = os.path.join(os.path.dirname(path), "app")
    out: dict[str, Any] = {
        "path": path,
        "size_bytes": 0,
        "valid_header": False,
        "entry_count": 0,
        "traversal_entries": [],
        "main_entry": "",
        "app_name": "",
        "app_version": "",
        "unpacked_sibling_dir": False,
        "unpacked_sibling_is_symlink": False,
    }
    if os.path.isdir(sibling_app):
        out["unpacked_sibling_dir"] = True
        out["unpacked_sibling_is_symlink"] = os.path.islink(sibling_app)

    try:
        fh_ctx, st = _open_regular_file(path)
    except (OSError, ValueError) as exc:
        out["error"] = str(exc)
        return out

    file_size = st.st_size
    out["size_bytes"] = file_size

    with fh_ctx as fh:
        if file_size < 16:
            out["error"] = "file smaller than ASAR pickle header (16 bytes)"
            return out

        preamble = fh.read(16)
        if len(preamble) != 16:
            out["error"] = "truncated ASAR pickle header"
            return out
        size_pickle_len, hdr_buf_size, hdr_obj_size, json_len = struct.unpack(
            "<IIII", preamble
        )
        if size_pickle_len != 4:
            out["error"] = f"unexpected size pickle length: {size_pickle_len}"
            return out
        if hdr_buf_size > MAX_ASAR_HEADER_BYTES or json_len > MAX_ASAR_HEADER_BYTES:
            out["error"] = f"ASAR header exceeds cap ({MAX_ASAR_HEADER_BYTES} bytes)"
            return out
        if (
            hdr_obj_size < 4
            or json_len > hdr_obj_size - 4
            or hdr_obj_size + 4 > hdr_buf_size
        ):
            out["error"] = "inconsistent ASAR pickle header sizes"
            return out
        data_offset = 8 + hdr_buf_size
        if data_offset > file_size:
            out["error"] = "ASAR header extends past end of file"
            return out

        raw_json = fh.read(json_len)
        if len(raw_json) != json_len:
            out["error"] = "truncated ASAR header JSON"
            return out

        try:
            header = json.loads(raw_json.decode("utf-8"))
        except (ValueError, RecursionError) as exc:
            out["error"] = f"invalid ASAR header JSON: {exc}"
            return out

        if not isinstance(header, dict):
            out["error"] = "ASAR header root is not an object"
            return out

        counter = [0]
        traversal_paths: list[str] = []
        sample_entries: list[str] = []
        try:
            pkg_meta = _walk_asar_files(
                header, "", 0, counter, traversal_paths, sample_entries
            )
        except ValueError as exc:
            out["error"] = str(exc)
            out["entry_count"] = counter[0]
            out["traversal_entries"] = traversal_paths
            return out

        out["valid_header"] = True
        out["entry_count"] = counter[0]
        out["traversal_entries"] = traversal_paths
        out["sample_entries"] = sample_entries

        if pkg_meta is not None and not pkg_meta.get("unpacked"):
            rel_off = _safe_nonneg_int(pkg_meta.get("offset"))
            pkg_size = _safe_nonneg_int(pkg_meta.get("size"))
            if (
                rel_off is not None
                and pkg_size is not None
                and pkg_size <= MAX_PACKAGE_JSON_BYTES
            ):
                abs_off = data_offset + rel_off
                if abs_off + pkg_size <= file_size:
                    fh.seek(abs_off)
                    pkg_bytes = fh.read(pkg_size)
                    try:
                        pkg = json.loads(pkg_bytes.decode("utf-8"))
                        if isinstance(pkg, dict):
                            for src, dst in (
                                ("main", "main_entry"),
                                ("name", "app_name"),
                                ("version", "app_version"),
                            ):
                                val = pkg.get(src)
                                if isinstance(val, str):
                                    out[dst] = val[:256]
                    except (ValueError, RecursionError):
                        pass

    return out


def _is_candidate_binary(path: str, size: int) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode):
        return False

    norm = path.replace("\\", "/")
    base = os.path.basename(norm)
    lower = base.lower()

    if norm.endswith(
        ".app/Contents/Frameworks/Electron Framework.framework/Electron Framework"
    ):
        return True
    if "helper" in lower and ".app/" in norm.lower():
        return False
    if lower.endswith(".exe"):
        return size >= 1024 * 1024 and not lower.startswith("unins")
    if lower.endswith(".bin") and size >= MIN_BIN_FALLBACK_BYTES:
        return True
    if "." in base and not base.startswith("com.") and not lower.endswith(".bin"):
        return False
    if size < 1024 * 1024:
        return False
    try:
        fh, _ = _open_regular_file(path)
    except (OSError, ValueError):
        return False
    try:
        head = fh.read(4)
    except OSError:
        return False
    finally:
        fh.close()
    return head.startswith(b"\x7fELF") or head.startswith(b"MZ") or head in (
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\xbe\xba\xfe\xca",
        b"\xca\xfe\xba\xbf",
    )


def _bundle_root(path: str) -> str | None:
    norm = os.path.normpath(path)
    parts = norm.split(os.sep)
    for idx, part in enumerate(parts):
        if part.endswith(".app"):
            return os.sep.join(parts[: idx + 1]) or os.sep
    return None


def discover_targets_with_meta(
    root: str,
) -> tuple[list[str], list[str], dict[str, Any]]:
    meta: dict[str, Any] = {
        "truncated": False,
        "omitted_binaries": 0,
        "max_discovered_binaries": MAX_DISCOVERED_BINARIES,
    }
    if os.path.isfile(root):
        if root.lower().endswith(".asar"):
            return [], [root], meta
        return [root], [], meta

    root_real = os.path.realpath(root)
    binaries: list[str] = []
    asars: list[str] = []
    omitted_binaries = 0

    for dirpath, dirnames, filenames in os.walk(root_real, followlinks=False):
        rel = os.path.relpath(dirpath, root_real)
        depth = 0 if rel == "." else len(rel.split(os.sep))
        if depth >= MAX_WALK_DEPTH:
            dirnames[:] = []
        else:
            dirnames[:] = sorted(
                d
                for d in dirnames
                if d not in SKIP_DIR_NAMES
                and not os.path.islink(os.path.join(dirpath, d))
            )

        for fname in sorted(filenames):
            fpath = os.path.join(dirpath, fname)
            if os.path.islink(fpath):
                continue
            real = os.path.realpath(fpath)
            if os.path.commonpath([root_real, real]) != root_real:
                continue
            if fname.lower() == "app.asar":
                asars.append(fpath)
                continue
            try:
                st = os.lstat(fpath)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if _is_candidate_binary(fpath, st.st_size):
                if len(binaries) >= MAX_DISCOVERED_BINARIES:
                    omitted_binaries += 1
                else:
                    binaries.append(fpath)

    frameworks = [
        b
        for b in binaries
        if b.replace("\\", "/").endswith(
            ".app/Contents/Frameworks/Electron Framework.framework/Electron Framework"
        )
    ]
    if frameworks:
        binaries = frameworks + [b for b in binaries if b not in frameworks]
    meta["omitted_binaries"] = omitted_binaries
    meta["truncated"] = omitted_binaries > 0
    return binaries, asars, meta


def discover_targets(root: str) -> tuple[list[str], list[str]]:
    binaries, asars, _ = discover_targets_with_meta(root)
    return binaries, asars


def _append_cve_check(checks: list[dict[str, str]], rep: dict[str, Any]) -> None:
    affected = is_cve_2026_70597_affected(
        rep.get("electron_version", ""), rep.get("format", "")
    )
    target = rep["path"]
    if affected is True:
        checks.append(
            {
                "id": "runtime.CVE-2026-70597",
                "status": "WARN",
                "target": target,
                "detail": (
                    f"Extracted macOS Electron string {rep['electron_version']} is below "
                    "patched 39.8.8 / 40.9.0 / 41.2.1 (CVE-2026-70597)."
                ),
            }
        )
    elif affected is False:
        checks.append(
            {
                "id": "runtime.CVE-2026-70597",
                "status": "INFO",
                "target": target,
                "detail": (
                    f"Extracted macOS Electron string {rep['electron_version']} meets or "
                    "exceeds CVE-2026-70597 patched thresholds; verify actual build metadata."
                ),
            }
        )


def _append_signing_checks(checks: list[dict[str, str]], target: str, sig: dict[str, Any]) -> None:
    fmt = sig.get("format")
    signed = sig.get("signed")
    err = sig.get("error")
    if fmt == "pe":
        if signed is None and err:
            checks.append(
                {
                    "id": "signing.parse_error",
                    "status": "WARN",
                    "target": target,
                    "detail": f"Could not parse PE security directory: {err}.",
                }
            )
        elif signed is False:
            detail = (
                "PE security directory contains no PKCS#7 Authenticode entry (header presence check only)."
                if sig.get("signature_count", 0) > 0
                else "PE executable has no Authenticode WIN_CERTIFICATE table (header presence check only)."
            )
            checks.append(
                {
                    "id": "signing.unsigned",
                    "status": "WARN",
                    "target": target,
                    "detail": detail,
                }
            )
    elif fmt == "macho":
        if signed is None and err:
            checks.append(
                {
                    "id": "signing.parse_error",
                    "status": "WARN",
                    "target": target,
                    "detail": f"Could not fully parse Mach-O LC_CODE_SIGNATURE: {err}.",
                }
            )
        elif signed is False:
            checks.append(
                {
                    "id": "signing.unsigned",
                    "status": "WARN",
                    "target": target,
                    "detail": "Mach-O binary lacks LC_CODE_SIGNATURE (header presence check only).",
                }
            )
            return
        if sig.get("adhoc"):
            checks.append(
                {
                    "id": "signing.adhoc",
                    "status": "WARN",
                    "target": target,
                    "detail": "Mach-O binary uses an ad-hoc code signature (CS_ADHOC).",
                }
            )
        if signed is True and not sig.get("hardened_runtime"):
            checks.append(
                {
                    "id": "signing.no_hardened_runtime",
                    "status": "WARN",
                    "target": target,
                    "detail": "Mach-O binary is signed without Hardened Runtime (CS_RUNTIME).",
                }
            )
        ents = sig.get("injection_entitlements") or []
        if ents:
            checks.append(
                {
                    "id": "signing.injection_entitlements",
                    "status": "WARN",
                    "target": target,
                    "detail": f"Mach-O entitlements weaken runtime protections: {', '.join(ents)}.",
                }
            )


def evaluate_checks(
    binary_reports: list[dict[str, Any]],
    asar_reports: list[dict[str, Any]],
    bundle_signing: list[dict[str, Any]] | None = None,
) -> list[dict[str, str]]:
    checks: list[dict[str, str]] = []
    for rep in binary_reports:
        target = rep["path"]
        _append_cve_check(checks, rep)
        if isinstance(rep.get("signing"), dict):
            _append_signing_checks(checks, target, rep["signing"])
        if not rep.get("found"):
            if rep.get("electron_version"):
                checks.append(
                    {
                        "id": "fuse.wire",
                        "status": "INFO",
                        "target": target,
                        "detail": "V1 fuse wire not decoded; fuse checks were not evaluated.",
                    }
                )
            continue

        by_name = rep.get("by_name", {})
        if not rep.get("all_states_known", True):
            checks.append(
                {
                    "id": "fuse.wire_unknown_states",
                    "status": "INFO",
                    "target": target,
                    "detail": "Decoded fuse wire contains unrecognized state bytes.",
                }
            )

        for fuse_name, sev, reason in (
            (
                "RunAsNode",
                "WARN",
                "ELECTRON_RUN_AS_NODE is enabled; disable unless required for an extension host.",
            ),
            (
                "EnableNodeOptionsEnvironmentVariable",
                "WARN",
                "NODE_OPTIONS injection via environment is enabled.",
            ),
            (
                "EnableNodeCliInspectArguments",
                "WARN",
                "--inspect / --inspect-brk debugging flags are enabled.",
            ),
            (
                "GrantFileProtocolExtraPrivileges",
                "INFO",
                "file:// pages receive extra privileges beyond browser defaults.",
            ),
        ):
            if by_name.get(fuse_name) == "ENABLED":
                checks.append(
                    {
                        "id": f"fuse.{fuse_name}",
                        "status": sev,
                        "target": target,
                        "detail": reason,
                    }
                )

        if by_name.get("EnableCookieEncryption") == "DISABLED":
            checks.append(
                {
                    "id": "fuse.EnableCookieEncryption",
                    "status": "INFO",
                    "target": target,
                    "detail": "OS keychain cookie encryption fuse is disabled.",
                }
            )

        asar_int = by_name.get("EnableEmbeddedAsarIntegrityValidation")
        only_asar = by_name.get("OnlyLoadAppFromAsar")
        if asar_int == "ENABLED" and only_asar != "ENABLED":
            checks.append(
                {
                    "id": "fuse.AsarIntegrityWithoutOnlyLoad",
                    "status": "WARN",
                    "target": target,
                    "detail": "EnableEmbeddedAsarIntegrityValidation is ENABLED while OnlyLoadAppFromAsar is not ENABLED.",
                }
            )
        elif asar_int != "ENABLED":
            checks.append(
                {
                    "id": "fuse.EnableEmbeddedAsarIntegrityValidation",
                    "status": "INFO",
                    "target": target,
                    "detail": "Embedded ASAR integrity validation is not enabled.",
                }
            )

    for arep in asar_reports:
        target = arep["path"]
        if arep.get("unpacked_sibling_dir"):
            sym_note = " (via symlink)" if arep.get("unpacked_sibling_is_symlink") else ""
            checks.append(
                {
                    "id": "asar.unpacked_sibling_app_dir",
                    "status": "WARN",
                    "target": target,
                    "detail": f"An unpacked sibling app/ directory sits beside app.asar{sym_note}.",
                }
            )
        if not arep.get("valid_header"):
            checks.append(
                {
                    "id": "asar.header",
                    "status": "WARN",
                    "target": target,
                    "detail": arep.get("error", "invalid ASAR header"),
                }
            )
            continue
        if arep.get("traversal_entries"):
            checks.append(
                {
                    "id": "asar.traversal_entries",
                    "status": "WARN",
                    "target": target,
                    "detail": (
                        f"Header contains {len(arep['traversal_entries'])} unexpected "
                        "path segment(s); review before extracting."
                    ),
                }
            )
    reported_signing = {os.path.realpath(r["path"]) for r in binary_reports if isinstance(r.get("signing"), dict)}
    for bs in bundle_signing or []:
        main_sig = bs.get("main_signing") or {}
        main_real = os.path.realpath(bs["main_path"])
        if main_sig and main_real not in reported_signing:
            _append_signing_checks(checks, bs["main_path"], main_sig)
        main_ents = set(main_sig.get("injection_entitlements") or [])
        omitted = int(bs.get("helpers_omitted") or 0)
        if omitted > 0:
            checks.append(
                {
                    "id": "signing.helpers_truncated",
                    "status": "WARN",
                    "target": bs.get("bundle", bs["main_path"]),
                    "detail": f"Helper code-signature inspection cap ({MAX_BUNDLE_SIGN_BINARIES}) omitted {omitted} executable(s).",
                }
            )
        for h in bs.get("helpers") or []:
            hs = h.get("signing") or {}
            hp = h["path"]
            if hs.get("signed") is None and hs.get("error"):
                checks.append(
                    {
                        "id": "signing.parse_error",
                        "status": "WARN",
                        "target": hp,
                        "detail": f"Could not inspect helper code signature: {hs['error']}.",
                    }
                )
            reasons: list[str] = []
            if hs.get("signed") is False and main_sig.get("signed") is True:
                reasons.append("unsigned")
            if hs.get("adhoc") is True and main_sig.get("adhoc") is not True:
                reasons.append("ad-hoc")
            if (
                hs.get("signed") is True
                and not hs.get("hardened_runtime")
                and main_sig.get("hardened_runtime") is True
            ):
                reasons.append("missing CS_RUNTIME")
            extra_ents = sorted(set(hs.get("injection_entitlements") or []) - main_ents)
            if extra_ents:
                reasons.append(f"extra entitlements ({', '.join(extra_ents)})")
            if reasons:
                checks.append(
                    {
                        "id": "signing.helper_weaker",
                        "status": "WARN",
                        "target": hp,
                        "detail": f"Nested helper .app has weaker signing posture than main executable: {'; '.join(reasons)}.",
                    }
                )
    return checks


def scan_target(target: str, *, max_bytes: int = DEFAULT_MAX_BYTES) -> dict[str, Any]:
    if not os.path.exists(target):
        raise FileNotFoundError(f"target not found: {target}")
    binaries, asars, discovery = discover_targets_with_meta(target)
    binary_reports: list[dict[str, Any]] = []
    seen_bundles: set[str] = set()
    for bpath in binaries:
        broot = _bundle_root(bpath)
        dedup_key = broot if broot is not None else os.path.dirname(os.path.normpath(bpath))
        if os.path.isdir(target) and dedup_key in seen_bundles:
            continue
        try:
            rep = scan_binary(bpath, max_bytes=max_bytes)
        except (OSError, ValueError) as exc:
            rep = {"path": bpath, "found": False, "error": str(exc)}
        binary_reports.append(rep)
        if os.path.isdir(target) and rep.get("found"):
            seen_bundles.add(dedup_key)

    asar_reports: list[dict[str, Any]] = []
    for apath in asars:
        try:
            asar_reports.append(inspect_asar(apath))
        except (OSError, ValueError) as exc:
            sibling_app = os.path.join(os.path.dirname(apath), "app")
            has_sibling = os.path.isdir(sibling_app)
            asar_reports.append(
                {
                    "path": apath,
                    "size_bytes": 0,
                    "valid_header": False,
                    "entry_count": 0,
                    "traversal_entries": [],
                    "main_entry": "",
                    "app_name": "",
                    "app_version": "",
                    "unpacked_sibling_dir": has_sibling,
                    "unpacked_sibling_is_symlink": has_sibling and os.path.islink(sibling_app),
                    "error": str(exc),
                }
            )
    bundle_signing: list[dict[str, Any]] = []
    seen_bundles: set[str] = set()
    bundle_candidates: list[str] = []
    if os.path.isdir(target):
        if os.path.realpath(target).endswith(".app"):
            bundle_candidates.append(target)
        for rep in binary_reports:
            broot = _bundle_root(rep["path"])
            if broot:
                bundle_candidates.append(broot)
    for broot in bundle_candidates:
        real_root = os.path.realpath(broot)
        if real_root in seen_bundles:
            continue
        seen_bundles.add(real_root)
        mains, helpers, helpers_omitted = _discover_bundle_signing_targets(real_root)
        if not mains:
            continue
        try:
            main_sig = inspect_signature_path(mains[0])
        except (OSError, ValueError):
            continue
        helper_entries: list[dict[str, Any]] = []
        for hp in helpers:
            try:
                hs = inspect_signature_path(hp)
            except (OSError, ValueError) as exc:
                hs = {"format": "unknown", "signed": None, "error": str(exc)}
            helper_entries.append({"path": hp, "signing": hs})
        bs_entry: dict[str, Any] = {
            "bundle": real_root,
            "main_path": mains[0],
            "main_signing": main_sig,
            "helpers": helper_entries,
        }
        if helpers_omitted:
            bs_entry["helpers_omitted"] = helpers_omitted
        bundle_signing.append(bs_entry)

    checks = evaluate_checks(binary_reports, asar_reports, bundle_signing)
    if discovery["truncated"]:
        checks.append(
            {
                "id": "discovery.truncated",
                "status": "WARN",
                "target": target,
                "detail": (
                    f"Discovery cap ({discovery['max_discovered_binaries']}) reached; "
                    f"{discovery['omitted_binaries']} candidate binary file(s) omitted."
                ),
            }
        )
    return {
        "offline_static_analysis": True,
        "target": target,
        "discovery": discovery,
        "binaries": binary_reports,
        "asars": asar_reports,
        "bundle_signing": bundle_signing,
        "checks": checks,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Inspect Electron V1 fuse wires and ASAR headers offline."
    )
    parser.add_argument("target", help="Electron binary, app.asar, or app directory")
    parser.add_argument("--pretty", action="store_true", help="Pretty-print JSON")
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=DEFAULT_MAX_BYTES,
        help="Maximum binary size to scan in bytes (default: 1 GiB; does not limit ASAR size)",
    )
    args = parser.parse_args(argv)
    if args.max_bytes <= 0:
        print("error: --max-bytes must be positive", file=sys.stderr)
        return 2
    try:
        report = scan_target(args.target, max_bytes=args.max_bytes)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    indent = 2 if args.pretty else None
    print(json.dumps(report, indent=indent, sort_keys=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Offline, read-only Electron V1 fuse wire and ASAR header checker."""

from __future__ import annotations

import argparse
import json
import math
import os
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


def evaluate_checks(
    binary_reports: list[dict[str, Any]], asar_reports: list[dict[str, Any]]
) -> list[dict[str, str]]:
    checks: list[dict[str, str]] = []
    for rep in binary_reports:
        target = rep["path"]
        _append_cve_check(checks, rep)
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
    checks = evaluate_checks(binary_reports, asar_reports)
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

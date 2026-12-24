#!/usr/bin/env python3
"""Deterministic homoglyph test-vector generator for authorized normalization testing."""

import argparse
import json
import sys
import unicodedata

MAX_INPUT_LEN = 256
MAX_VARIANTS = 20

CONFUSABLES = {
    "cyrillic": {
        "a": ("\u0430", "Cyrillic"),
        "c": ("\u0441", "Cyrillic"),
        "e": ("\u0435", "Cyrillic"),
        "i": ("\u0456", "Cyrillic"),
        "j": ("\u0458", "Cyrillic"),
        "o": ("\u043e", "Cyrillic"),
        "p": ("\u0440", "Cyrillic"),
        "s": ("\u0455", "Cyrillic"),
        "x": ("\u0445", "Cyrillic"),
        "y": ("\u0443", "Cyrillic"),
        "A": ("\u0410", "Cyrillic"),
        "B": ("\u0412", "Cyrillic"),
        "C": ("\u0421", "Cyrillic"),
        "E": ("\u0415", "Cyrillic"),
        "H": ("\u041d", "Cyrillic"),
        "I": ("\u0406", "Cyrillic"),
        "K": ("\u041a", "Cyrillic"),
        "M": ("\u041c", "Cyrillic"),
        "O": ("\u041e", "Cyrillic"),
        "P": ("\u0420", "Cyrillic"),
        "T": ("\u0422", "Cyrillic"),
        "X": ("\u0425", "Cyrillic"),
    },
    "greek": {
        "a": ("\u03b1", "Greek"),
        "i": ("\u03b9", "Greek"),
        "o": ("\u03bf", "Greek"),
        "v": ("\u03bd", "Greek"),
        "A": ("\u0391", "Greek"),
        "B": ("\u0392", "Greek"),
        "E": ("\u0395", "Greek"),
        "H": ("\u0397", "Greek"),
        "I": ("\u0399", "Greek"),
        "K": ("\u039a", "Greek"),
        "M": ("\u039c", "Greek"),
        "N": ("\u039d", "Greek"),
        "O": ("\u039f", "Greek"),
        "P": ("\u03a1", "Greek"),
        "T": ("\u03a4", "Greek"),
        "X": ("\u03a7", "Greek"),
        "Z": ("\u0396", "Greek"),
    },
    "fullwidth": {
        chr(c): (chr(c + 0xFEE0), "Fullwidth") for c in range(0x21, 0x7F)
    },
}

POLICIES = ("cyrillic", "greek", "fullwidth", "mixed")


def _cp(ch: str) -> str:
    return f"U+{ord(ch):04X}"


def _script_of(ch: str) -> str:
    if "\uFF01" <= ch <= "\uFF5E":
        return "Fullwidth"
    name = unicodedata.name(ch, "")
    if "CYRILLIC" in name:
        return "Cyrillic"
    if "GREEK" in name:
        return "Greek"
    if "LATIN" in name:
        return "Latin"
    if unicodedata.category(ch).startswith(("N", "P", "S", "Z")):
        return "Common"
    return "Other"


def _mapping_for_policy(policy: str) -> dict[str, tuple[str, str]]:
    if policy in CONFUSABLES:
        return CONFUSABLES[policy]
    if policy == "mixed":
        merged: dict[str, tuple[str, str]] = {}
        for name in ("fullwidth", "greek", "cyrillic"):
            merged.update(CONFUSABLES[name])
        return merged
    raise ValueError(f"unsupported policy: {policy}")


def validate_input(text: str, policy: str, max_variants: int) -> None:
    if not isinstance(text, str) or not text:
        raise ValueError("text must be a non-empty string")
    if len(text) > MAX_INPUT_LEN:
        raise ValueError(f"text exceeds maximum length of {MAX_INPUT_LEN} characters")
    if any(unicodedata.category(c) == "Cc" for c in text):
        raise ValueError("text must not contain control characters")
    if policy not in POLICIES:
        raise ValueError(f"policy must be one of: {', '.join(POLICIES)}")
    if not isinstance(max_variants, int) or max_variants < 1 or max_variants > MAX_VARIANTS:
        raise ValueError(f"max_variants must be between 1 and {MAX_VARIANTS}")


def _build_entry(text: str, chars: list[str], changes: list[dict[str, object]]) -> dict[str, object]:
    variant = "".join(chars)
    scripts = sorted({_script_of(c) for c in variant})
    return {
        "variant": variant,
        "codepoints": [_cp(c) for c in variant],
        "scripts": scripts,
        "mappings": changes,
    }


def generate_vectors(text: str, policy: str = "cyrillic", max_variants: int = 10) -> dict[str, object]:
    validate_input(text, policy, max_variants)
    table = _mapping_for_policy(policy)

    candidates: list[tuple[list[str], list[dict[str, object]]]] = []
    all_chars = list(text)
    all_changes: list[dict[str, object]] = []

    for idx, ch in enumerate(text):
        if ch not in table:
            continue
        repl, script = table[ch]
        single_chars = list(text)
        single_chars[idx] = repl
        change = {
            "index": idx,
            "from": ch,
            "from_codepoint": _cp(ch),
            "to": repl,
            "to_codepoint": _cp(repl),
            "script": script,
        }
        candidates.append((single_chars, [change]))
        all_chars[idx] = repl
        all_changes.append(change)

    if len(all_changes) > 1:
        candidates.append((all_chars, all_changes))

    seen = {text}
    variants: list[dict[str, object]] = []
    for chars, changes in candidates:
        rendered = "".join(chars)
        if rendered in seen:
            continue
        seen.add(rendered)
        variants.append(_build_entry(text, chars, changes))
        if len(variants) >= max_variants:
            break

    return {
        "generated_test_data": True,
        "purpose": "authorized_normalization_testing",
        "policy": policy,
        "original": text,
        "variants": variants,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate deterministic homoglyph test vectors for authorized normalization testing."
    )
    parser.add_argument("--text", required=True, help="Input string (1..256 chars, no control chars)")
    parser.add_argument("--policy", default="cyrillic", choices=POLICIES, help="Homoglyph mapping policy")
    parser.add_argument("--max-variants", type=int, default=10, help="Maximum variants (1..20)")
    args = parser.parse_args(argv)
    try:
        result = generate_vectors(args.text, policy=args.policy, max_variants=args.max_variants)
    except ValueError as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

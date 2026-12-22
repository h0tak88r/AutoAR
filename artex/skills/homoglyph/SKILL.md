---
name: homoglyph
description: "Opt-in, deterministic homoglyph test-vector generator for authorized Unicode normalization testing across input validation, WAF/proxy, and backend layers."
---

# Homoglyph test-vector generator

Generate deterministic, auditable Unicode homoglyph variants with codepoint and script metadata to test whether validation, proxy/WAF, and backend layers normalize inputs consistently on **in-scope, authorized targets**.

## Guardrails

- Operator-initiated only; never auto-submit generated strings to any target.
- Only for authorized, in-scope normalization consistency testing.
- Do not use to bypass authentication, authorization, or access controls, or to disguise content on systems you do not own or lack permission to test.

## Usage

```bash
python3 skills/homoglyph/scripts/homoglyph.py --text "admin" --policy cyrillic --max-variants 5
```

Policies: `cyrillic`, `greek`, `fullwidth`, `mixed` (default: `cyrillic`).
Input is bounded to 256 characters and output to 20 variants. Output is JSON marked `"generated_test_data": true`.

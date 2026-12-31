#!/usr/bin/env python3
"""Deterministic, offline multi-language web source surface extractor.

Emits an artex.source_surface.v1 JSON document (routes, auth hints, and bounded
secret-redacted high-signal sinks) with strict file/size/route/sink caps and
symlink escape protection. Zero third-party dependencies (Python 3 stdlib only).
"""

from __future__ import annotations

import argparse
import heapq
import json
import os
import posixpath
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "artex.source_surface.v1"

DEFAULT_MAX_FILES = 2000
DEFAULT_MAX_FILE_BYTES = 512 * 1024
DEFAULT_MAX_ROUTES = 500
DEFAULT_MAX_SINKS = 200
DEFAULT_MAX_SNIPPET_CHARS = 160
MAX_SURFACE_JSON_BYTES = 8 * 1024 * 1024

SKIPPED_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    "target",
    ".next",
    ".nuxt",
    ".idea",
    ".vscode",
}

EXT_TO_LANG = {
    ".go": "go",
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".java": "java",
    ".php": "php",
}

RE_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"
)
RE_AWS_KEY = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
RE_GITHUB_TOKEN = re.compile(
    r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
)
RE_STRIPE_KEY = re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b")
RE_SLACK_TOKEN = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")
RE_GOOGLE_KEY = re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")
RE_JWT = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
)
RE_AUTH_HEADER = re.compile(
    r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE
)
RE_URL_CREDS = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)")
RE_SECRET_ASSIGN_PREFIX = re.compile(
    r"\b([a-z0-9_.-]*(?:secret|password|passwd|pwd|api[_-]?key|apikey|access[_-]?token|"
    r"auth[_-]?token|private[_-]?key|client[_-]?secret|signing[_-]?key|jwt[_-]?secret|"
    r"db[_-]?pass(?:word)?|token)[a-z0-9_.-]*)\b[\"']?\s*(?::=|=|:)\s*",
    re.IGNORECASE,
)
RE_SECRET_DETECT_PREFIX = re.compile(
    r"\b([a-z0-9_.-]*(?:secret|password|passwd|pwd|api[_-]?key|apikey|access[_-]?token|"
    r"auth[_-]?token|private[_-]?key|client[_-]?secret|signing[_-]?key|jwt[_-]?secret|"
    r"db[_-]?pass(?:word)?)[a-z0-9_.-]*)\b[\"']?\s*(?::=|=|:)\s*",
    re.IGNORECASE,
)
RE_DJANGO_NAMED_GROUP = re.compile(r"\(\?P<([A-Za-z_][A-Za-z0-9_]*)>[^)]*\)")
RE_PLACEHOLDER = re.compile(
    r"^(?:\$\{.*\}|<[^>]+>|\[REDACTED\]|changeme|example|placeholder|dummy|sample|"
    r"test[_-]?(?:key|secret|pass|token)?|your[_-].*|xxx+|000+|12345678|password|secret|localhost)$",
    re.IGNORECASE,
)

# Route patterns
RE_GO_HANDLE = re.compile(
    r"\b(?:HandleFunc|Handle)\s*\(\s*[\"'`]((?:(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+)?/[^\"'`]*)[\"'`]\s*,\s*([^,)]+)"
)
RE_GO_ROUTER = re.compile(
    r"\.\s*(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|Get|Post|Put|Delete|Patch|Any)\s*\(\s*[\"'`](/[^\"'`]*)[\"'`](?:\s*,\s*([^)]+))?"
)
RE_GO_METHOD_PATH = re.compile(r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(/\S*)$")

RE_PY_ROUTE = re.compile(
    r"@\s*[A-Za-z_][A-Za-z0-9_.]*\.route\s*\(\s*[\"']([^\"']+)[\"']([^)]*)\)"
)
RE_PY_VERB = re.compile(
    r"@\s*[A-Za-z_][A-Za-z0-9_.]*\.(get|post|put|delete|patch|options|head)\s*\(\s*[\"']([^\"']+)[\"']"
)
RE_PY_METHODS = re.compile(r"methods\s*=\s*[\[(]([^\]\)]+)[\])]")
RE_PY_DEF = re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
RE_PY_DJANGO = re.compile(
    r"\b(?:re_path|path)\s*\(\s*r?[\"']([^\"']*)[\"']\s*,\s*([A-Za-z0-9_.]+)"
)

RE_JS_ROUTE = re.compile(
    r"\b(?:app|router|server|fastify|api|v\d+|[a-zA-Z0-9_]*[Rr]outer)\.(get|post|put|delete|patch|all|options|head)\s*\(\s*[\"'`](/[^\"'`]*)[\"'`]([^;\n]*)"
)
RE_NEXT_EXPORT = re.compile(
    r"\bexport\s+(?:async\s+)?(?:function|const|let)\s+(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b"
)
RE_NEXT_REQ_METHOD = re.compile(
    r"req\.method\s*===?\s*[\"'](GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)[\"']"
)

RE_JAVA_CLASS = re.compile(r"\bclass\s+[A-Za-z_][A-Za-z0-9_]*")
RE_JAVA_MAPPING = re.compile(
    r"@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\s*(?:\(([^)]*)\))?"
)
RE_JAVA_PATH_ATTR = re.compile(r"(?:path|value)\s*=\s*(?:\{\s*)?\"([^\"]*)\"")
RE_JAVA_QUOTED = re.compile(r"\"([^\"]*)\"")
RE_JAVA_REQ_METHOD = re.compile(
    r"RequestMethod\.(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)"
)
RE_JAVA_METHOD = re.compile(
    r"\b(?:public|protected|private)\s+[\w<>\[\], ?]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("
)

RE_PHP_ROUTE = re.compile(
    r"\bRoute::(get|post|put|delete|patch|any)\s*\(\s*[\"']([^\"']+)[\"']([^;\n]*)"
)

# Route::match(['get', 'post'], '/path', ...): the methods come first.
RE_PHP_MATCH_ROUTE = re.compile(
    r"\bRoute::match\s*\(\s*(\[[^\]]*\]|array\s*\([^)]*\)|[\"'][^\"']*[\"'])\s*,"
    r"\s*[\"']([^\"']+)[\"']([^;\n]*)"
)
# A comment, or a quoted string with the => that makes it an array key.
RE_PHP_METHOD_TOKEN = re.compile(r"/\*.*?(?:\*/|$)|[\"']([^\"']*)[\"'](\s*=>)?")

# Param and auth patterns
RE_PARAM_BRACES = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)(?:[:?][^}]*)?\}")
RE_PARAM_COLON = re.compile(r"/:([A-Za-z_][A-Za-z0-9_]*)")
RE_PARAM_ANGLE = re.compile(r"<(?:[A-Za-z_][A-Za-z0-9_]*:)?([A-Za-z_][A-Za-z0-9_]*)>")
RE_PARAM_BRACKETS = re.compile(
    r"\[\.\.\.([A-Za-z_][A-Za-z0-9_]*)\]|\[([A-Za-z_][A-Za-z0-9_]*)\]"
)
# Optional parameters: {id?} in Laravel and ASP.NET, :id? in Express.
RE_OPTIONAL_BRACES = re.compile(r"\{([^{}?]+)\?\}")
# The colon must start a segment: the ? in /urn:note?/x is a query.
RE_OPTIONAL_COLON = re.compile(r"((?:^|/):[A-Za-z_][A-Za-z0-9_]*(?:\([^()]*\))?)\?(?=/|$)")
RE_PARAM_NAMED = re.compile(r"\(\?P<([A-Za-z_][A-Za-z0-9_]*)>")

RE_AUTH_PROTECTED = re.compile(
    r"\b(require_?auth|auth_?required|login_?required|jwt_?required|permission_?required|"
    r"authmiddleware|authenticate|isauthenticated|is_authenticated|isadmin|is_admin|"
    r"preauthorize|@secured|@rolesallowed|verify_?token|verify_?jwt|getserversession|"
    r"getsession|get_current_user|current_user|currentuser|securitycontextholder|"
    r"passport\.authenticate|auth:sanctum|auth:api|middleware\(['\"]auth|protect|checkrole|authorize)\b",
    re.IGNORECASE,
)
RE_AUTH_PUBLIC = re.compile(
    r"\b(allow_?anonymous|allowany|permitall|public_?route|no_?auth|skip_?auth)\b",
    re.IGNORECASE,
)
RE_PUBLIC_PATH = re.compile(
    r"^(?:/api(?:/v\d+)?)?/(?:healthz?|readyz?|ping|status|login|signin|register|signup|"
    r"forgot[-_]?password|reset[-_]?password|public|docs|openapi|swagger)(?:/|$)",
    re.IGNORECASE,
)
RE_SENSITIVE_PATH = re.compile(
    r"/(?:admin|auth|login|token|session|role|permission|user|account|profile|order|"
    r"invoice|payment|billing|transfer|checkout|refund|coupon|credit|internal|settings|secret|key)(?:/|$)",
    re.IGNORECASE,
)
RE_BIZ_PATH = re.compile(
    r"/(?:order|orders|pay|payment|checkout|transfer|refund|coupon|credit|balance|"
    r"wallet|cart|subscribe|billing|withdraw)(?:/|$)",
    re.IGNORECASE,
)
RE_IDOR_PATH = re.compile(
    r"/(?:user|users|order|orders|account|accounts|invoice|invoices|profile|profiles|"
    r"doc|docs|document|file|files|item|items|record|records|project|projects|org|tenant|ticket|message)(?:/|$)",
    re.IGNORECASE,
)

# Sink patterns
RE_SQL_KW = re.compile(
    r"\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b",
    re.IGNORECASE,
)
RE_SQL_GO = re.compile(
    r"(?:fmt\.Sprintf\s*\(|\.(?:Query|QueryRow|Exec)(?:Context)?\s*\([^)]*(?:\+|fmt\.Sprintf))"
)
RE_SQL_PY = re.compile(
    r"(?:\.execute\s*\(\s*(?:f[\"']|[\"'][^\"']*[\"']\s*(?:%|\.format|\+))|\.raw\s*\(\s*(?:f[\"']|[\"'][^\"']*[\"']\s*(?:%|\.format|\+)))"
)
RE_SQL_JS = re.compile(
    r"(?:\.(?:query|execute|raw)\s*\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+))"
)
RE_SQL_JAVA = re.compile(
    r"(?:executeQuery|executeUpdate|createStatement|createNativeQuery)\s*\([^)]*(?:\+|String\.format)"
)
RE_SQL_PHP = re.compile(
    r"(?:mysqli_query|->query|DB::raw|DB::select)\s*\([^)]*(?:\$[A-Za-z_]|\.)"
)

RE_RCE_GO = re.compile(
    r"\bexec\.Command(?:Context)?\s*\(\s*(?:[\"'](?:sh|bash|cmd|powershell)[\"']|[A-Za-z_][A-Za-z0-9_.]*)"
)
RE_RCE_PY = re.compile(
    r"\b(?:os\.system|os\.popen)\s*\(|\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^)]*shell\s*=\s*True|\b(?:eval|exec)\s*\("
)
RE_RCE_JS = re.compile(
    r"\b(?:child_process\.)?(?:exec|execSync)\s*\(|\bnew\s+Function\s*\(|\beval\s*\("
)
RE_RCE_JAVA = re.compile(
    r"Runtime\.getRuntime\s*\(\s*\)\.exec\s*\(|\bnew\s+ProcessBuilder\s*\("
)
RE_RCE_PHP = re.compile(
    r"\b(?:shell_exec|system|passthru|proc_open|popen|exec)\s*\("
)

RE_DESER_PY = re.compile(
    r"\b(?:pickle\.loads?|marshal\.loads?)\s*\(|\byaml\.load\s*\("
)
RE_DESER_JAVA = re.compile(
    r"\bObjectInputStream\b|\.readObject\s*\(|\bXMLDecoder\b"
)
RE_DESER_PHP = re.compile(r"\bunserialize\s*\(")
RE_DESER_JS = re.compile(r"\bnode-serialize\b|\bserialize\.unserialize\s*\(")

RE_SSRF_GO = re.compile(
    r"\bhttp\.(?:Get|Post|Head|NewRequest(?:WithContext)?)\s*\(\s*(?:[A-Za-z_][A-Za-z0-9_.]*|fmt\.Sprintf|[^\"'`)]*\+)"
)
RE_SSRF_PY = re.compile(
    r"\b(?:requests|httpx)\.(?:get|post|put|delete|head|request)\s*\(\s*(?:f[\"']|[A-Za-z_][A-Za-z0-9_.]*|[^\"')]*(?:\+|\.format|%))|\burllib\.request\.urlopen\s*\(\s*(?:f[\"']|[A-Za-z_])"
)
RE_SSRF_JS = re.compile(
    r"\b(?:fetch|axios\.(?:get|post|put|delete|request))\s*\(\s*(?:`[^`]*\$\{|[A-Za-z_][A-Za-z0-9_.]*|[^{\"'`)]*\+)"
)
RE_SSRF_JAVA = re.compile(
    r"\bnew\s+URL\s*\(\s*[A-Za-z_][A-Za-z0-9_.]*|\bgetForObject\s*\(\s*[A-Za-z_][A-Za-z0-9_.]*"
)
RE_SSRF_PHP = re.compile(
    r"\bfile_get_contents\s*\(\s*\$|\bcurl_setopt\s*\([^)]*CURLOPT_URL\s*,\s*\$"
)

RE_SSTI_PY = re.compile(
    r"\brender_template_string\s*\(|\bjinja2\.Template\s*\(|\bTemplate\s*\(\s*[A-Za-z_]"
)
RE_SSTI_JS = re.compile(
    r"\b(?:ejs|pug)\.render\s*\(|\bhandlebars\.compile\s*\(|\bnunjucks\.renderString\s*\("
)
RE_SSTI_JAVA = re.compile(r"\bVelocity\.evaluate\s*\(")
RE_SSTI_PHP = re.compile(r"->createTemplate\s*\(")

RE_PATH_GO = re.compile(
    r"\b(?:os\.(?:ReadFile|Open|WriteFile)|ioutil\.ReadFile)\s*\([^)]*filepath\.Join\s*\(|\bhttp\.ServeFile\s*\("
)
RE_PATH_PY = re.compile(
    r"\b(?:send_file|send_from_directory)\s*\(|\bopen\s*\(\s*os\.path\.join\s*\("
)
RE_PATH_JS = re.compile(
    r"\b(?:fs\.(?:readFile|readFileSync|createReadStream|writeFile)|res\.sendFile)\s*\(\s*(?:path\.join|path\.resolve|`[^`]*\$\{|[A-Za-z_][A-Za-z0-9_.]*)"
)
RE_PATH_JAVA = re.compile(r"\b(?:new\s+File|Paths\.get)\s*\([^)]*\+")
RE_PATH_PHP = re.compile(
    r"\b(?:file_get_contents|readfile|include|include_once|require|require_once)\s*\(\s*\$"
)

RE_REDIRECT = re.compile(
    r"\b(?:http\.Redirect|res\.redirect|HttpResponseRedirect)\s*\(|\bredirect\s*\(\s*(?:request\.|req\.|[A-Za-z_][A-Za-z0-9_.]*)|\bheader\s*\(\s*[\"']Location:\s*[\"']\s*\."
)
RE_XSS = re.compile(
    r"\bdangerouslySetInnerHTML\b|\.innerHTML\s*=|\bdocument\.write\s*\(|\btemplate\.HTML\s*\(|\b(?:Markup|mark_safe)\s*\("
)


def scan_quoted_literal(text: str, start: int) -> tuple[str, int, bool]:
    quote = text[start]
    i = start + 1
    n = len(text)
    while i < n:
        c = text[i]
        if c in ("\r", "\n"):
            return quote, i, False
        if c == "\\" and i + 1 < n and text[i + 1] not in ("\r", "\n"):
            i += 2
            continue
        if c == quote:
            return quote, i, True
        i += 1
    return quote, n, False


def redact_secret_assignments(text: str) -> str:
    parts: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = RE_SECRET_ASSIGN_PREFIX.search(text, pos)
        if not m:
            if not parts:
                return text
            parts.append(text[pos:])
            break
        val_start = m.end()
        if val_start >= n:
            if not parts:
                return text
            parts.append(text[pos:])
            break
        c = text[val_start]
        if c not in ("\"", "'", "`"):
            parts.append(text[pos:val_start])
            pos = val_start
            continue
        q, close_idx, closed = scan_quoted_literal(text, val_start)
        inner_len = close_idx - (val_start + 1)
        if closed:
            if inner_len >= 4:
                parts.append(text[pos:val_start])
                parts.append(f"{q}[REDACTED]{q}")
            else:
                parts.append(text[pos : close_idx + 1])
            pos = close_idx + 1
            continue
        # Unclosed quoted literal: fail closed to end of line.
        parts.append(text[pos:val_start])
        parts.append(f"{q}[REDACTED]")
        pos = close_idx
    return "".join(parts)


def find_secret_assignment(line: str, min_len: int = 8) -> tuple[str, str] | None:
    pos = 0
    n = len(line)
    while pos < n:
        m = RE_SECRET_DETECT_PREFIX.search(line, pos)
        if not m:
            return None
        val_start = m.end()
        if val_start >= n:
            return None
        c = line[val_start]
        if c not in ("\"", "'", "`"):
            pos = val_start
            continue
        _, close_idx, closed = scan_quoted_literal(line, val_start)
        if not closed:
            pos = close_idx
            continue
        inner = line[val_start + 1 : close_idx]
        if len(inner) >= min_len:
            return m.group(1), inner
        pos = close_idx + 1
    return None


def redact_secrets(text: str) -> str:
    if not text:
        return ""
    out = RE_PRIVATE_KEY.sub("[REDACTED]", text)
    out = RE_AWS_KEY.sub("[REDACTED]", out)
    out = RE_GITHUB_TOKEN.sub("[REDACTED]", out)
    out = RE_STRIPE_KEY.sub("[REDACTED]", out)
    out = RE_SLACK_TOKEN.sub("[REDACTED]", out)
    out = RE_GOOGLE_KEY.sub("[REDACTED]", out)
    out = RE_JWT.sub("[REDACTED]", out)
    out = RE_AUTH_HEADER.sub(r"\1 [REDACTED]", out)
    out = RE_URL_CREDS.sub(r"\1[REDACTED]\3", out)
    out = redact_secret_assignments(out)
    return out


def bound_snippet(text: str, max_chars: int = DEFAULT_MAX_SNIPPET_CHARS) -> str:
    clean = redact_secrets(text)
    clean = re.sub(r"[\x00-\x1f\x7f\s]+", " ", clean).strip()
    if max_chars == 0:
        return ""
    if len(clean) <= max_chars:
        return clean
    if max_chars <= 3:
        return clean[:max_chars]
    return clean[: max_chars - 3] + "..."


def sanitize_sink_snippet(kind: str, raw_line: str, max_chars: int) -> str:
    snip = bound_snippet(raw_line, max_chars)
    if kind == "hardcoded_secret" and snip and "[REDACTED]" not in snip:
        return "[REDACTED]"
    return snip


def normalize_method(raw: str) -> str:
    m = raw.strip().upper()
    if m in {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "ANY"}:
        return m
    return "ANY"


def normalize_route_path(raw: str) -> str:
    p = raw.strip()
    if not p:
        return "/"
    # The ? of an optional parameter does not start a query string.
    p = RE_OPTIONAL_BRACES.sub(r"{\1}", p)
    p = RE_OPTIONAL_COLON.sub(r"\1", p)
    for sep in ("?", "#"):
        idx = p.find(sep)
        if idx >= 0:
            p = p[:idx]
    if not p.startswith("/"):
        p = "/" + p
    while "//" in p:
        p = p.replace("//", "/")
    return p or "/"


def normalize_rel_file(raw: str) -> str:
    f = raw.strip().replace("\\", "/")
    if f.startswith("./"):
        f = f[2:]
    if not f:
        return ""
    cleaned = posixpath.normpath(f)
    if cleaned in (".", "/"):
        return ""
    return redact_secrets(cleaned)


def extract_path_params(route_path: str) -> list[str]:
    params: set[str] = set()
    for m in RE_PARAM_BRACES.findall(route_path):
        params.add(m)
    for m in RE_PARAM_COLON.findall(route_path):
        params.add(m)
    for m in RE_PARAM_ANGLE.findall(route_path):
        params.add(m)
    for g1, g2 in RE_PARAM_BRACKETS.findall(route_path):
        params.add(g1 or g2)
    for m in RE_PARAM_NAMED.findall(route_path):
        params.add(m)
    return sorted(p for p in params if p)


def classify_auth(route_path: str, ctx: str) -> str:
    if RE_AUTH_PROTECTED.search(ctx):
        return "protected"
    if RE_AUTH_PUBLIC.search(ctx) or RE_PUBLIC_PATH.search(route_path):
        return "public"
    return "unknown"


def derive_risk_hints(route: dict[str, Any], file_sink_kinds: list[str]) -> list[str]:
    hints: set[str] = set()
    if route["auth_hint"] == "protected" or RE_SENSITIVE_PATH.search(route["path"]):
        hints.add("authn_authz")
    if route.get("params") or RE_IDOR_PATH.search(route["path"]):
        hints.add("idor_bola")
    if route["method"] in {"POST", "PUT", "PATCH", "DELETE"} or route.get("params"):
        hints.add("injection")
    if RE_BIZ_PATH.search(route["path"]):
        hints.add("business_logic")
    for kind in file_sink_kinds:
        if kind == "ssrf":
            hints.add("ssrf")
        elif kind in {
            "sqli",
            "rce",
            "ssti",
            "xss",
            "deserialization",
            "path_traversal",
        }:
            hints.add("injection")
        elif kind == "open_redirect":
            hints.add("misconfig")
        elif kind == "hardcoded_secret":
            hints.add("secrets_leakage")
    return sorted(hints)


def last_handler_arg(args: str) -> str:
    args = (args or "").strip()
    if not args:
        return ""
    last = args.split(",")[-1].strip().rstrip("); ")
    if last.startswith(("func(", "async ", "(")):
        return "inline"
    return bound_snippet(last, 80)


def python_auth_ctx(lines: list[str], idx: int) -> str:
    start = idx
    while start > 0 and lines[start - 1].strip().startswith("@"):
        start -= 1
    end = idx
    for j in range(idx + 1, min(len(lines), idx + 7)):
        tr = lines[j].strip()
        if not tr:
            break
        end = j
        if RE_PY_DEF.match(lines[j]):
            for k in range(j, min(len(lines), j + 5)):
                end = k
                if "):" in lines[k] or ") ->" in lines[k]:
                    break
            break
        if not tr.startswith("@"):
            break
    return "\n".join(lines[start : end + 1])


def java_auth_ctx(lines: list[str], idx: int) -> str:
    start = idx
    while start > 0 and lines[start - 1].strip().startswith("@"):
        start -= 1
    end = idx
    for j in range(idx + 1, min(len(lines), idx + 7)):
        tr = lines[j].strip()
        if not tr:
            break
        end = j
        if "{" in tr:
            break
    return "\n".join(lines[start : end + 1])


def php_auth_ctx(lines: list[str], idx: int) -> str:
    end = idx
    for j in range(idx, min(len(lines), idx + 4)):
        end = j
        if ";" in lines[j]:
            break
    return "\n".join(lines[idx : end + 1])


def is_js_import_line(trimmed: str) -> bool:
    return (
        trimmed.startswith("import ")
        or trimmed.startswith("import{")
        or trimmed.startswith("import(")
        or "require(" in trimmed
    )


def filter_non_import_js_lines(lines: list[str]) -> str:
    kept: list[str] = []
    for line in lines:
        tr = line.strip()
        if not tr or tr.startswith(("//", "/*", "*")) or is_js_import_line(tr):
            continue
        kept.append(line)
    return "\n".join(kept)


def brace_delta_outside_strings(line: str) -> tuple[int, int]:
    opens = 0
    closes = 0
    in_single = False
    in_double = False
    in_backtick = False
    i = 0
    n = len(line)
    while i < n:
        c = line[i]
        if in_single:
            if c == "\\" and i + 1 < n:
                i += 2
                continue
            if c == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if c == "\\" and i + 1 < n:
                i += 2
                continue
            if c == '"':
                in_double = False
            i += 1
            continue
        if in_backtick:
            if c == "\\" and i + 1 < n:
                i += 2
                continue
            if c == "`":
                in_backtick = False
            i += 1
            continue
        if c == "/" and i + 1 < n and line[i + 1] == "/":
            break
        if c == "'":
            in_single = True
        elif c == '"':
            in_double = True
        elif c == "`":
            in_backtick = True
        elif c == "{":
            opens += 1
        elif c == "}":
            closes += 1
        i += 1
    return opens, closes


def js_block_slice(lines: list[str], start_idx: int, end_limit: int) -> str:
    limit = min(end_limit, len(lines))
    depth = 0
    seen_open = False
    block: list[str] = []
    for j in range(start_idx, limit):
        line = lines[j]
        block.append(line)
        opens, closes = brace_delta_outside_strings(line)
        if opens > 0:
            seen_open = True
        depth += opens - closes
        if seen_open and depth <= 0:
            break
    return filter_non_import_js_lines(block)


def java_annotation_targets_class(lines: list[str], idx: int) -> bool:
    for j in range(idx + 1, min(len(lines), idx + 11)):
        tr = lines[j].strip()
        if not tr or tr.startswith(("//", "/*", "*", "@")):
            continue
        return bool(RE_JAVA_CLASS.search(lines[j]))
    return False


def nextjs_route_path(rel_path: str) -> tuple[str, bool, bool]:
    p = normalize_rel_file(rel_path)
    if p.startswith("src/"):
        p = p[4:]
    if p.startswith("app/api/"):
        base = posixpath.basename(p)
        stem, _ = posixpath.splitext(base)
        if stem == "route":
            d = posixpath.dirname(p)
            return normalize_route_path(d[len("app") :]), True, True
    if p.startswith("pages/api/"):
        trimmed = p[len("pages") :]
        trimmed, _ = posixpath.splitext(trimmed)
        if trimmed.endswith("/index"):
            trimmed = trimmed[: -len("/index")]
        return normalize_route_path(trimmed), False, True
    return "", False, False


def extract_routes(lang: str, rel_path: str, lines: list[str]) -> list[dict[str, Any]]:
    routes: list[dict[str, Any]] = []
    if lang == "go":
        for i, line in enumerate(lines):
            if line.strip().startswith("//"):
                continue
            m = RE_GO_HANDLE.search(line)
            if m:
                method = "ANY"
                rpath = m.group(1).strip()
                mp = RE_GO_METHOD_PATH.match(rpath)
                if mp:
                    method, rpath = mp.group(1), mp.group(2)
                rpath = normalize_route_path(rpath)
                routes.append(
                    {
                        "method": method,
                        "path": rpath,
                        "file": rel_path,
                        "line": i + 1,
                        "handler": bound_snippet(m.group(2).rstrip(") "), 80),
                        "auth_hint": classify_auth(rpath, line),
                    }
                )
                continue
            m = RE_GO_ROUTER.search(line)
            if m:
                rpath = normalize_route_path(m.group(2))
                routes.append(
                    {
                        "method": normalize_method(m.group(1)),
                        "path": rpath,
                        "file": rel_path,
                        "line": i + 1,
                        "handler": last_handler_arg(m.group(3) or ""),
                        "auth_hint": classify_auth(rpath, line),
                    }
                )
    elif lang == "python":

        def find_py_handler(idx: int) -> str:
            for j in range(idx + 1, min(len(lines), idx + 7)):
                dm = RE_PY_DEF.match(lines[j])
                if dm:
                    return dm.group(1)
            return ""

        for i, line in enumerate(lines):
            if line.strip().startswith("#"):
                continue
            m = RE_PY_ROUTE.search(line)
            if m:
                rpath = normalize_route_path(m.group(1))
                methods = ["GET"]
                mm = RE_PY_METHODS.search(m.group(2))
                if mm:
                    parsed = [
                        normalize_method(tok.strip().strip("\"'"))
                        for tok in mm.group(1).split(",")
                        if tok.strip().strip("\"'")
                    ]
                    if parsed:
                        methods = parsed
                handler = find_py_handler(i)
                auth = classify_auth(rpath, python_auth_ctx(lines, i))
                for meth in methods:
                    routes.append(
                        {
                            "method": meth,
                            "path": rpath,
                            "file": rel_path,
                            "line": i + 1,
                            "handler": handler,
                            "auth_hint": auth,
                        }
                    )
                continue
            m = RE_PY_VERB.search(line)
            if m:
                rpath = normalize_route_path(m.group(2))
                routes.append(
                    {
                        "method": normalize_method(m.group(1)),
                        "path": rpath,
                        "file": rel_path,
                        "line": i + 1,
                        "handler": find_py_handler(i),
                        "auth_hint": classify_auth(rpath, python_auth_ctx(lines, i)),
                    }
                )
                continue
            m = RE_PY_DJANGO.search(line)
            if m:
                raw_pat = m.group(1).lstrip("^").rstrip("$")
                raw_pat = RE_DJANGO_NAMED_GROUP.sub(r"{\1}", raw_pat)
                rpath = normalize_route_path(raw_pat)
                routes.append(
                    {
                        "method": "ANY",
                        "path": rpath,
                        "file": rel_path,
                        "line": i + 1,
                        "handler": m.group(2).strip(),
                        "auth_hint": classify_auth(rpath, line),
                    }
                )
    elif lang in ("javascript", "typescript"):
        rpath, is_app, ok = nextjs_route_path(rel_path)
        if ok:
            if is_app:
                exports: list[tuple[int, str, str]] = []
                for i, line in enumerate(lines):
                    m = RE_NEXT_EXPORT.search(line)
                    if m:
                        exports.append((i, normalize_method(m.group(1)), m.group(1)))
                for idx, (start_i, meth, name) in enumerate(exports):
                    end_limit = exports[idx + 1][0] if idx + 1 < len(exports) else len(lines)
                    body = js_block_slice(lines, start_i, end_limit)
                    routes.append(
                        {
                            "method": meth,
                            "path": rpath,
                            "file": rel_path,
                            "line": start_i + 1,
                            "handler": name,
                            "auth_hint": classify_auth(rpath, body),
                        }
                    )
                if not exports:
                    routes.append(
                        {
                            "method": "ANY",
                            "path": rpath,
                            "file": rel_path,
                            "line": 1,
                            "handler": "route",
                            "auth_hint": classify_auth(rpath, filter_non_import_js_lines(lines)),
                        }
                    )
            else:
                branches: list[tuple[int, str]] = []
                seen_methods: set[str] = set()
                for i, line in enumerate(lines):
                    m = RE_NEXT_REQ_METHOD.search(line)
                    if m:
                        meth = normalize_method(m.group(1))
                        if meth not in seen_methods:
                            seen_methods.add(meth)
                            branches.append((i, meth))
                if branches:
                    shared_header = filter_non_import_js_lines(lines[: branches[0][0]])
                    for idx, (start_i, meth) in enumerate(branches):
                        end_limit = branches[idx + 1][0] if idx + 1 < len(branches) else len(lines)
                        body = js_block_slice(lines, start_i, end_limit)
                        routes.append(
                            {
                                "method": meth,
                                "path": rpath,
                                "file": rel_path,
                                "line": start_i + 1,
                                "handler": "handler",
                                "auth_hint": classify_auth(rpath, shared_header + "\n" + body),
                            }
                        )
                else:
                    routes.append(
                        {
                            "method": "ANY",
                            "path": rpath,
                            "file": rel_path,
                            "line": 1,
                            "handler": "handler",
                            "auth_hint": classify_auth(rpath, filter_non_import_js_lines(lines)),
                        }
                    )
        for i, line in enumerate(lines):
            if line.strip().startswith("//"):
                continue
            m = RE_JS_ROUTE.search(line)
            if m:
                rpath = normalize_route_path(m.group(2))
                routes.append(
                    {
                        "method": normalize_method(m.group(1)),
                        "path": rpath,
                        "file": rel_path,
                        "line": i + 1,
                        "handler": last_handler_arg(m.group(3) or ""),
                        "auth_hint": classify_auth(rpath, line),
                    }
                )
    elif lang == "java":
        class_stack: list[tuple[int, str]] = []
        pending_class_prefix = ""
        awaiting_class_brace = False
        awaiting_class_depth = 0
        brace_depth = 0
        ann_to_method = {
            "GetMapping": "GET",
            "PostMapping": "POST",
            "PutMapping": "PUT",
            "DeleteMapping": "DELETE",
            "PatchMapping": "PATCH",
        }
        for i, line in enumerate(lines):
            tr = line.strip()
            if tr.startswith(("//", "*")):
                continue
            opens, closes = brace_delta_outside_strings(line)
            depth_before = brace_depth

            if RE_JAVA_CLASS.search(line):
                if opens > 0:
                    class_stack.append((depth_before, pending_class_prefix))
                    pending_class_prefix = ""
                    awaiting_class_brace = False
                else:
                    awaiting_class_brace = True
                    awaiting_class_depth = depth_before
                brace_depth = max(0, brace_depth + opens - closes)
                while class_stack and brace_depth <= class_stack[-1][0]:
                    class_stack.pop()
                continue

            if awaiting_class_brace and opens > 0:
                class_stack.append((awaiting_class_depth, pending_class_prefix))
                pending_class_prefix = ""
                awaiting_class_brace = False

            m = RE_JAVA_MAPPING.search(line)
            if m:
                ann, args = m.group(1), m.group(2) or ""
                pa = RE_JAVA_PATH_ATTR.search(args)
                qm = RE_JAVA_QUOTED.search(args)
                sub_path = pa.group(1) if pa else (qm.group(1) if qm else "")
                if ann == "RequestMapping" and java_annotation_targets_class(lines, i):
                    pending_class_prefix = sub_path
                else:
                    method = ann_to_method.get(ann, "ANY")
                    if ann == "RequestMapping":
                        rm = RE_JAVA_REQ_METHOD.search(args)
                        if rm:
                            method = rm.group(1)
                    combined = class_stack[-1][1] if class_stack else ""
                    if sub_path:
                        if combined and not combined.endswith("/") and not sub_path.startswith("/"):
                            combined += "/"
                        combined += sub_path
                    rpath = normalize_route_path(combined)
                    handler = ""
                    for j in range(i + 1, min(len(lines), i + 7)):
                        mm = RE_JAVA_METHOD.search(lines[j])
                        if mm:
                            handler = mm.group(1)
                            break
                    routes.append(
                        {
                            "method": method,
                            "path": rpath,
                            "file": rel_path,
                            "line": i + 1,
                            "handler": handler,
                            "auth_hint": classify_auth(rpath, java_auth_ctx(lines, i)),
                        }
                    )

            brace_depth = max(0, brace_depth + opens - closes)
            while class_stack and brace_depth <= class_stack[-1][0]:
                class_stack.pop()
    elif lang == "php":
        for i, line in enumerate(lines):
            tr = line.strip()
            if tr.startswith(("//", "#")):
                continue
            methods: list[str] = []
            m = RE_PHP_ROUTE.search(line)
            if m:
                methods = [m.group(1)]
            else:
                m = RE_PHP_MATCH_ROUTE.search(line)
                if m:  # no literal method: a constant or a variable
                    tokens = RE_PHP_METHOD_TOKEN.findall(m.group(1))
                    methods = [word for word, key in tokens if word and not key] or ["any"]
            if m:
                rpath = normalize_route_path(m.group(2))
                handler = last_handler_arg(m.group(3) or "")
                auth_hint = classify_auth(rpath, php_auth_ctx(lines, i))
            for method in methods:
                routes.append(
                    {
                        "method": normalize_method(method),
                        "path": rpath,
                        "file": rel_path,
                        "line": i + 1,
                        "handler": handler,
                        "auth_hint": auth_hint,
                    }
                )
    return routes


def detect_secret(line: str) -> str:
    if RE_PRIVATE_KEY.search(line):
        return "private_key"
    if RE_AWS_KEY.search(line):
        return "aws_access_key"
    if RE_GITHUB_TOKEN.search(line):
        return "github_token"
    if RE_STRIPE_KEY.search(line):
        return "stripe_key"
    if RE_SLACK_TOKEN.search(line):
        return "slack_token"
    if RE_GOOGLE_KEY.search(line):
        return "google_api_key"
    found = find_secret_assignment(line, 8)
    if found:
        if any(
            tok in line
            for tok in ("os.Getenv", "os.environ", "process.env", "System.getenv", "getenv(")
        ):
            return ""
        key, val = found
        val = val.strip()
        if val and not RE_PLACEHOLDER.match(val):
            return key.lower()
    return ""


def is_comment(lang: str, trimmed: str) -> bool:
    if not trimmed:
        return True
    if lang == "python":
        return trimmed.startswith("#")
    if lang == "php":
        return trimmed.startswith(("//", "#", "/*", "*"))
    return trimmed.startswith(("//", "/*", "*"))


def extract_sinks(
    lang: str, rel_path: str, lines: list[str], max_snippet: int
) -> list[dict[str, Any]]:
    sinks: list[dict[str, Any]] = []

    def add(kind: str, line_num: int, symbol: str, raw_line: str) -> None:
        sinks.append(
            {
                "kind": kind,
                "file": rel_path,
                "line": line_num,
                "symbol": symbol,
                "snippet": sanitize_sink_snippet(kind, raw_line, max_snippet),
            }
        )

    for i, line in enumerate(lines):
        tr = line.strip()
        if is_comment(lang, tr):
            continue
        ln = i + 1

        if RE_SQL_KW.search(line):
            if lang == "go" and RE_SQL_GO.search(line):
                add("sqli", ln, "sql_format_or_concat", line)
            elif lang == "python" and RE_SQL_PY.search(line):
                add("sqli", ln, "cursor.execute", line)
            elif lang in ("javascript", "typescript") and RE_SQL_JS.search(line):
                add("sqli", ln, "sql_query", line)
            elif lang == "java" and RE_SQL_JAVA.search(line):
                add("sqli", ln, "jdbc_statement", line)
            elif lang == "php" and RE_SQL_PHP.search(line):
                add("sqli", ln, "sql_query", line)

        if lang == "go" and RE_RCE_GO.search(line):
            add("rce", ln, "exec.Command", line)
        elif lang == "python" and RE_RCE_PY.search(line) and ".exec(" not in line:
            add("rce", ln, "os_exec", line)
        elif lang in ("javascript", "typescript"):
            if (
                RE_RCE_JS.search(line)
                and "RegExp" not in line
                and "regex" not in line
                and ".exec(" not in line
            ):
                add("rce", ln, "child_process_exec", line)
            elif "child_process.exec(" in line or "child_process.execSync(" in line:
                add("rce", ln, "child_process.exec", line)
        elif lang == "java" and RE_RCE_JAVA.search(line):
            add("rce", ln, "Runtime.exec", line)
        elif lang == "php" and RE_RCE_PHP.search(line):
            add("rce", ln, "php_exec", line)

        if lang == "python" and RE_DESER_PY.search(line):
            if "yaml.load(" not in line or not any(
                safe in line for safe in ("SafeLoader", "CSafeLoader", "BaseLoader")
            ):
                add("deserialization", ln, "unsafe_deserialize", line)
        elif lang == "java" and RE_DESER_JAVA.search(line):
            add("deserialization", ln, "ObjectInputStream", line)
        elif lang == "php" and RE_DESER_PHP.search(line):
            add("deserialization", ln, "unserialize", line)
        elif lang in ("javascript", "typescript") and RE_DESER_JS.search(line):
            add("deserialization", ln, "node_unserialize", line)

        if lang == "go" and RE_SSRF_GO.search(line):
            add("ssrf", ln, "http_client", line)
        elif lang == "python" and RE_SSRF_PY.search(line):
            add("ssrf", ln, "http_request", line)
        elif lang in ("javascript", "typescript") and RE_SSRF_JS.search(line):
            add("ssrf", ln, "fetch_or_axios", line)
        elif lang == "java" and RE_SSRF_JAVA.search(line):
            add("ssrf", ln, "url_fetch", line)
        elif lang == "php" and RE_SSRF_PHP.search(line):
            add("ssrf", ln, "php_url_fetch", line)

        if lang == "python" and RE_SSTI_PY.search(line):
            add("ssti", ln, "template_render", line)
        elif lang in ("javascript", "typescript") and RE_SSTI_JS.search(line):
            add("ssti", ln, "template_render", line)
        elif lang == "java" and RE_SSTI_JAVA.search(line):
            add("ssti", ln, "Velocity.evaluate", line)
        elif lang == "php" and RE_SSTI_PHP.search(line):
            add("ssti", ln, "createTemplate", line)

        if lang == "go" and RE_PATH_GO.search(line):
            add("path_traversal", ln, "file_read_join", line)
        elif lang == "python" and RE_PATH_PY.search(line):
            add("path_traversal", ln, "send_file_or_open", line)
        elif lang in ("javascript", "typescript") and RE_PATH_JS.search(line):
            add("path_traversal", ln, "fs_read_or_sendFile", line)
        elif lang == "java" and RE_PATH_JAVA.search(line):
            add("path_traversal", ln, "file_path_concat", line)
        elif lang == "php" and RE_PATH_PHP.search(line):
            add("path_traversal", ln, "php_file_access", line)

        if RE_REDIRECT.search(line):
            add("open_redirect", ln, "redirect", line)
        if RE_XSS.search(line):
            add("xss", ln, "raw_html_sink", line)
        sec_sym = detect_secret(line)
        if sec_sym:
            add("hardcoded_secret", ln, sec_sym, line)
    return sinks


def is_within_root(real_root: str, target: str) -> bool:
    try:
        rel = os.path.relpath(target, real_root)
    except ValueError:
        return False
    if rel == ".":
        return True
    return not (rel == ".." or rel.startswith(".." + os.sep) or os.path.isabs(rel))


def has_skipped_dir_component(real_root: str, resolved_path: str, is_dir: bool) -> bool:
    try:
        rel = os.path.relpath(resolved_path, real_root)
    except ValueError:
        return True
    if rel == ".":
        return False
    rel_slash = rel.replace("\\", "/")
    if not is_dir:
        rel_slash = posixpath.dirname(rel_slash)
        if not rel_slash or rel_slash in (".", "/"):
            return False
    return any(part in SKIPPED_DIRS for part in rel_slash.split("/"))


class _RevKey:
    """Wrapper reversing comparison order so heapq acts as a max-heap."""

    __slots__ = ("val",)

    def __init__(self, val: tuple[Any, ...]) -> None:
        self.val = val

    def __lt__(self, other: _RevKey) -> bool:
        return self.val > other.val

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, _RevKey):
            return NotImplemented
        return self.val == other.val


class _BoundedRouteCollector:
    def __init__(self, max_items: int) -> None:
        self.max_items = max_items
        self.by_key: dict[tuple[str, str, str, int], dict[str, Any]] = {}
        self.heap: list[tuple[_RevKey, tuple[str, str, str, int]]] = []
        self.truncated = False

    def _merge(self, dst: dict[str, Any], src: dict[str, Any]) -> None:
        handler = src.get("handler", "")
        if handler and (not dst["handler"] or handler < dst["handler"]):
            dst["handler"] = handler
        auth = src.get("auth_hint", "unknown")
        if auth != "unknown":
            if dst["auth_hint"] == "unknown" or auth < dst["auth_hint"]:
                dst["auth_hint"] = auth
        for p in src.get("params") or ():
            if p:
                dst["params"].add(p)
        for rh in src.get("risk_hints") or ():
            if rh:
                dst["risk_hints"].add(rh)

    def add(self, route: dict[str, Any]) -> None:
        if self.max_items == 0:
            self.truncated = True
            return
        dedupe_key = (route["method"], route["path"], route["file"], route["line"])
        if dedupe_key in self.by_key:
            self._merge(self.by_key[dedupe_key], route)
            return

        sort_key = (route["path"], route["method"], route["file"], route["line"])
        if len(self.heap) >= self.max_items:
            self.truncated = True
            worst_rev, _ = self.heap[0]
            if sort_key >= worst_rev.val:
                return
            _, evicted_key = heapq.heappop(self.heap)
            self.by_key.pop(evicted_key, None)

        entry = {
            "method": route["method"],
            "path": route["path"],
            "file": route["file"],
            "line": route["line"],
            "handler": route.get("handler", ""),
            "auth_hint": route.get("auth_hint", "unknown"),
            "params": set(route.get("params") or ()),
            "risk_hints": set(route.get("risk_hints") or ()),
        }
        self.by_key[dedupe_key] = entry
        heapq.heappush(self.heap, (_RevKey(sort_key), dedupe_key))

    def finalize(self) -> tuple[list[dict[str, Any]], bool]:
        items: list[dict[str, Any]] = []
        for entry in self.by_key.values():
            rec: dict[str, Any] = {
                "method": entry["method"],
                "path": entry["path"],
                "file": entry["file"],
                "line": entry["line"],
                "auth_hint": entry["auth_hint"],
            }
            if entry["handler"]:
                rec["handler"] = entry["handler"]
            if entry["params"]:
                rec["params"] = sorted(entry["params"])
            if entry["risk_hints"]:
                rec["risk_hints"] = sorted(entry["risk_hints"])
            items.append(rec)
        items.sort(
            key=lambda r: (r["path"], r["method"], r["file"], r["line"], r.get("handler", ""))
        )
        return items, self.truncated


class _BoundedSinkCollector:
    def __init__(self, max_items: int) -> None:
        self.max_items = max_items
        self.by_key: dict[tuple[str, str, int, str], dict[str, Any]] = {}
        self.heap: list[tuple[_RevKey, tuple[str, str, int, str]]] = []
        self.truncated = False

    def add(self, sink: dict[str, Any]) -> None:
        if self.max_items == 0:
            self.truncated = True
            return
        dedupe_key = (sink["kind"], sink["file"], sink["line"], sink.get("symbol", ""))
        snip = sink.get("snippet", "")
        if dedupe_key in self.by_key:
            cur = self.by_key[dedupe_key]
            if snip and (not cur["snippet"] or snip < cur["snippet"]):
                cur["snippet"] = snip
            return

        sort_key = dedupe_key
        if len(self.heap) >= self.max_items:
            self.truncated = True
            worst_rev, _ = self.heap[0]
            if sort_key >= worst_rev.val:
                return
            _, evicted_key = heapq.heappop(self.heap)
            self.by_key.pop(evicted_key, None)

        entry = {
            "kind": sink["kind"],
            "file": sink["file"],
            "line": sink["line"],
            "symbol": sink.get("symbol", ""),
            "snippet": snip,
        }
        self.by_key[dedupe_key] = entry
        heapq.heappush(self.heap, (_RevKey(sort_key), dedupe_key))

    def finalize(self) -> tuple[list[dict[str, Any]], bool]:
        items = list(self.by_key.values())
        items.sort(
            key=lambda sk: (
                sk["kind"],
                sk["file"],
                sk["line"],
                sk.get("symbol", ""),
                sk.get("snippet", ""),
            )
        )
        return items, self.truncated


def encode_surface_json(doc: dict[str, Any], max_bytes: int = MAX_SURFACE_JSON_BYTES) -> str:
    encoded = json.dumps(doc, indent=2, sort_keys=False) + "\n"
    if len(encoded.encode("utf-8")) <= max_bytes:
        return encoded
    compact = json.dumps(doc, separators=(",", ":"), sort_keys=False) + "\n"
    size = len(compact.encode("utf-8"))
    if size <= max_bytes:
        return compact
    raise ValueError(
        f"serialized source surface is {size} bytes, exceeding the {max_bytes} byte portable parser cap; "
        "rerun with lower --max-routes or --max-sinks"
    )


def extract_dir(
    root: str,
    repo_name: str = "",
    max_files: int = DEFAULT_MAX_FILES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_routes: int = DEFAULT_MAX_ROUTES,
    max_sinks: int = DEFAULT_MAX_SINKS,
    max_snippet: int = DEFAULT_MAX_SNIPPET_CHARS,
) -> dict[str, Any]:
    if max_files < 0:
        raise ValueError("max_files must be >= 0")
    if max_file_bytes < 0:
        raise ValueError("max_file_bytes must be >= 0")
    if max_routes < 0:
        raise ValueError("max_routes must be >= 0")
    if max_sinks < 0:
        raise ValueError("max_sinks must be >= 0")
    if max_snippet < 0:
        raise ValueError("max_snippet must be >= 0")

    real_root = os.path.realpath(root)
    if not os.path.isdir(real_root):
        raise ValueError(f"root path is not a directory: {root}")

    try:
        with os.scandir(real_root) as it:
            root_entries = sorted(it, key=lambda e: e.name)
    except OSError as exc:
        raise OSError(f"cannot list root directory {root}: {exc}") from exc

    repo = redact_secrets(repo_name.strip() or os.path.basename(real_root))
    languages: set[str] = set()
    route_collector = _BoundedRouteCollector(max_routes)
    sink_collector = _BoundedSinkCollector(max_sinks)
    stats: dict[str, Any] = {
        "files_scanned": 0,
        "files_skipped": 0,
    }
    symlinks_rejected = 0
    files_truncated = False
    visited_dirs: set[str] = {real_root}

    # Explicit stack avoids hitting Python's recursion limit on deep valid trees.
    stack: list[tuple[list[os.DirEntry[str]], int]] = [(root_entries, 0)]
    while stack and not files_truncated:
        entries, idx = stack[-1]
        if idx >= len(entries):
            stack.pop()
            continue
        stack[-1] = (entries, idx + 1)
        ent = entries[idx]
        full_path = ent.path
        try:
            is_link = ent.is_symlink()
        except OSError:
            stats["files_skipped"] += 1
            continue
        target_path = full_path
        if is_link:
            resolved = os.path.realpath(full_path)
            if not os.path.exists(resolved) or not is_within_root(real_root, resolved):
                symlinks_rejected += 1
                stats["files_skipped"] += 1
                continue
            target_path = resolved
        if os.path.isdir(target_path):
            if (
                ent.name in SKIPPED_DIRS
                or has_skipped_dir_component(real_root, target_path, is_dir=True)
                or target_path in visited_dirs
            ):
                continue
            visited_dirs.add(target_path)
            try:
                with os.scandir(full_path) as it:
                    child_entries = sorted(it, key=lambda e: e.name)
            except OSError:
                stats["files_skipped"] += 1
                continue
            stack.append((child_entries, 0))
            continue
        if has_skipped_dir_component(real_root, target_path, is_dir=False):
            continue
        if not os.path.isfile(target_path):
            stats["files_skipped"] += 1
            continue
        ext = os.path.splitext(ent.name)[1].lower()
        lang = EXT_TO_LANG.get(ext)
        if not lang:
            continue
        if stats["files_scanned"] >= max_files:
            files_truncated = True
            break
        try:
            size = os.path.getsize(target_path)
            if size > max_file_bytes:
                stats["files_skipped"] += 1
                continue
            with open(target_path, "rb") as fh:
                raw = fh.read(max_file_bytes + 1)
        except OSError:
            stats["files_skipped"] += 1
            continue
        if len(raw) > max_file_bytes or b"\x00" in raw[:512]:
            stats["files_skipped"] += 1
            continue

        stats["files_scanned"] += 1
        languages.add(lang)
        rel_path = normalize_rel_file(os.path.relpath(full_path, real_root))
        text = raw.decode("utf-8", errors="replace")
        lines = text.splitlines()
        file_routes = extract_routes(lang, rel_path, lines)
        file_sinks = extract_sinks(lang, rel_path, lines, max_snippet)
        file_sink_kinds = [sk["kind"] for sk in file_sinks]
        for r in file_routes:
            params = extract_path_params(r["path"])
            if params:
                r["params"] = params
            hints = derive_risk_hints(r, file_sink_kinds)
            if hints:
                r["risk_hints"] = hints
            if not r.get("handler"):
                r.pop("handler", None)
            route_collector.add(r)
        for sk in file_sinks:
            sink_collector.add(sk)

    sorted_routes, routes_truncated = route_collector.finalize()
    sorted_sinks, sinks_truncated = sink_collector.finalize()

    if symlinks_rejected:
        stats["symlinks_rejected"] = symlinks_rejected
    if routes_truncated:
        stats["routes_truncated"] = True
    if sinks_truncated:
        stats["sinks_truncated"] = True
    if files_truncated:
        stats["files_truncated"] = True

    doc: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "repo_name": repo,
        "root_hint": repo,
        "languages": sorted(languages),
        "routes": sorted_routes,
        "sinks": sorted_sinks,
        "stats": stats,
    }
    return doc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Extract an artex.source_surface.v1 JSON document from a source directory."
    )
    parser.add_argument("root", help="Source root directory to scan")
    parser.add_argument("-o", "--output", help="Write JSON output to file instead of stdout")
    parser.add_argument("--repo-name", default="", help="Optional repository name label")
    parser.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES)
    parser.add_argument("--max-file-bytes", type=int, default=DEFAULT_MAX_FILE_BYTES)
    parser.add_argument("--max-routes", type=int, default=DEFAULT_MAX_ROUTES)
    parser.add_argument("--max-sinks", type=int, default=DEFAULT_MAX_SINKS)
    args = parser.parse_args(argv)

    try:
        doc = extract_dir(
            args.root,
            repo_name=args.repo_name,
            max_files=args.max_files,
            max_file_bytes=args.max_file_bytes,
            max_routes=args.max_routes,
            max_sinks=args.max_sinks,
        )
        encoded = encode_surface_json(doc)
    except Exception as exc:
        print(f"extract_source_surface: {exc}", file=sys.stderr)
        return 1

    if args.output:
        Path(args.output).write_text(encoded, encoding="utf-8")
    else:
        sys.stdout.write(encoded)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

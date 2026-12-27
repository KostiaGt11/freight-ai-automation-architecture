#!/usr/bin/env python3
"""
Reusable Static QA & Multi-Tenant Isolation Auditor for Make.com Blueprints.

Runs offline against exported Make.com scenario JSON snapshots to catch common
production regressions before deployment:
- Malformed Make IML expressions ({{...}}) and wrong function arities
- Forbidden / non-existent Make IML functions (e.g., toJSON, startsWith)
- Empty string literals ("") inside IML expressions
- Retired Make modules (e.g., google-email:ActionSendEmail, datastore:Search)
- Deprecated Gemini model strings
- Invalid JSON inside jsonStringBodyContent payloads
- Cross-tenant connection, Data Store, and webhook secret leakage

Usage:
  python3 qa/make_blueprint_auditor.py --config qa/example_tenants.json --dir qa/sample_blueprints
"""

import argparse
import json
import os
import re
import sys

RETIRED_MODULES = {
    "google-email:ActionSendEmail",
    "http:ActionSendData",
    "http:ActionGetFile",
    "datastore:Search",
}

DEPRECATED_MODEL_PATTERNS = (
    re.compile(r"\bgemini-2\.0\b", re.IGNORECASE),
    re.compile(r"\bgemini-2\.5-pro-exp\b", re.IGNORECASE),
)

_IML_FUNCTION_ARITIES = {
    "if": 3,
    "ifempty": 2,
    "replace": 3,
    "contains": 2,
    "split": 2,
    "get": 2,
    "substring": 3,
    "escapeJSON": 1,
    "escapeHTML": 1,
    "lower": 1,
    "upper": 1,
    "trim": 1,
    "length": 1,
    "parseNumber": 1,
    "toString": 1,
    "first": 1,
    "last": 1,
}

_FORBIDDEN_IML_FUNCTIONS = {"toJSON", "startsWith", "endsWith", "and", "or", "not"}


def find_iml_empty_string_literals(val_str):
    """Detect real empty string literals ("") inside Make {{...}} expressions."""
    hits = []
    for expr in re.findall(r"\{\{.*?\}\}", val_str, flags=re.DOTALL):
        if re.search(r'(?:[;(]\s*""\s*[;)])', expr):
            hits.append(expr[:90])
    return hits


def validate_make_iml_expr(expr):
    """Quote-aware recursive-descent parser for a single Make IML expression.

    Pass the inner expression (without surrounding {{ }}).
    Returns None when valid, or an error description string when invalid.
    """
    tokens = []
    i = 0
    n = len(expr)
    while i < n:
        c = expr[i]
        if c in " \t\r\n":
            i += 1
            continue
        if c == '"':
            j = i + 1
            while j < n and expr[j] != '"':
                j += 1
            if j >= n:
                return f"unclosed string literal at {i}"
            tokens.append(("STR", expr[i + 1 : j], i))
            i = j + 1
            continue
        if expr[i : i + 2] in ("!=", "<=", ">="):
            tokens.append(("OP", expr[i : i + 2], i))
            i += 2
            continue
        if c in "();=<>+-*/":
            tokens.append((c if c in "();" else "OP", c, i))
            i += 1
            continue
        if c == "`":
            j = i + 1
            while j < n and expr[j] != "`":
                j += 1
            if j >= n:
                return f"unclosed backtick identifier at {i}"
            tokens.append(("IDENT", expr[i : j + 1], i))
            i = j + 1
            continue
        m = re.match(r"[A-Za-z0-9_.\[\]:]+", expr[i:])
        if m:
            tokens.append(("IDENT", m.group(0), i))
            i += len(m.group(0))
            continue
        return f"unexpected char {c!r} at {i}"

    if not tokens:
        return "empty expression"

    pos = [0]

    def peek():
        return tokens[pos[0]] if pos[0] < len(tokens) else None

    def eat(kind=None):
        tok = peek()
        if tok is None:
            raise ValueError("unexpected EOF")
        if kind and tok[0] != kind:
            raise ValueError(f"expected {kind}, got {tok[0]} ({tok[1]!r})")
        pos[0] += 1
        return tok

    def parse_expr():
        parse_add()
        while peek() and peek()[0] == "OP" and peek()[1] in ("=", "!=", "<", ">", "<=", ">="):
            eat("OP")
            parse_add()

    def parse_add():
        parse_mul()
        while peek() and peek()[0] == "OP" and peek()[1] in ("+", "-"):
            eat("OP")
            parse_mul()

    def parse_mul():
        parse_unary()
        while peek() and peek()[0] == "OP" and peek()[1] in ("*", "/"):
            eat("OP")
            parse_unary()

    def parse_unary():
        if peek() and peek()[0] == "OP" and peek()[1] in ("+", "-"):
            eat("OP")
        parse_primary()

    def parse_primary():
        tok = peek()
        if tok is None:
            raise ValueError("unexpected EOF expecting primary")
        if tok[0] == "STR":
            eat("STR")
        elif tok[0] == "(":
            eat("(")
            parse_expr()
            eat(")")
        elif tok[0] == "IDENT":
            name = eat("IDENT")[1]
            if peek() and peek()[0] == "(":
                eat("(")
                argc = 0
                if peek() and peek()[0] != ")":
                    parse_expr()
                    argc += 1
                    while peek() and peek()[0] == ";":
                        eat(";")
                        parse_expr()
                        argc += 1
                eat(")")
                if name in _FORBIDDEN_IML_FUNCTIONS:
                    raise ValueError(f"forbidden/non-existent Make IML function {name}()")
                expected_argc = _IML_FUNCTION_ARITIES.get(name)
                if expected_argc is not None and argc != expected_argc:
                    raise ValueError(f"{name}() expects {expected_argc} args, got {argc}")
        else:
            raise ValueError(f"unexpected token {tok[0]} ({tok[1]!r})")

    try:
        parse_expr()
        if pos[0] != len(tokens):
            tok = tokens[pos[0]]
            return f"trailing token {tok[0]} ({tok[1]!r})"
    except ValueError as exc:
        return str(exc)
    return None


def iter_strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from iter_strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from iter_strings(v)


def iter_modules(blueprint):
    """Yield every module dict from a Make.com blueprint flow tree."""
    flow = blueprint.get("flow", [])
    stack = list(flow)
    while stack:
        mod = stack.pop(0)
        if not isinstance(mod, dict):
            continue
        yield mod
        for route in mod.get("routes", []) or []:
            if isinstance(route, dict):
                stack.extend(route.get("flow", []) or [])
        if isinstance(mod.get("onerror"), list):
            stack.extend(mod["onerror"])


def audit_scenario(scenario_doc, expected=None, shared_datastores=None, check_iml=True):
    """Audit a single parsed Make.com scenario document and return a list of issue strings."""
    issues = []
    shared_ds = set(shared_datastores or [])
    blueprint = scenario_doc.get("blueprint", scenario_doc)
    name = blueprint.get("name", scenario_doc.get("name", "unnamed"))

    for mod in iter_modules(blueprint):
        mod_id = mod.get("id", "?")
        mod_type = mod.get("module", "")
        if mod_type in RETIRED_MODULES:
            issues.append(f"[{name} mod {mod_id}] retired module {mod_type}")

        params = mod.get("parameters") or {}
        if expected:
            allowed_ds = set(expected.get("allowed_datastores", [])) | shared_ds
            ds_id = params.get("datastore")
            if ds_id is not None and allowed_ds and ds_id not in allowed_ds:
                issues.append(f"[{name} mod {mod_id}] unauthorized datastore {ds_id}")

            allowed_conns = set(expected.get("allowed_connections", []))
            for k, v in params.items():
                if k == "__IMTCONN__" and allowed_conns and v not in allowed_conns:
                    issues.append(f"[{name} mod {mod_id}] unauthorized connection {v}")

        mapper = mod.get("mapper") or {}
        if isinstance(mapper, dict) and "jsonStringBodyContent" in mapper:
            body = mapper["jsonStringBodyContent"]
            if isinstance(body, str):
                sanitized = re.sub(r"\{\{.*?\}\}", '"__EXPR__"', body, flags=re.DOTALL)
                try:
                    json.loads(sanitized)
                except json.JSONDecodeError as exc:
                    issues.append(f"[{name} mod {mod_id}] invalid jsonStringBodyContent: {exc.msg}")

        for s in iter_strings(mapper):
            for pat in DEPRECATED_MODEL_PATTERNS:
                if pat.search(s):
                    issues.append(f"[{name} mod {mod_id}] deprecated Gemini model matched {pat.pattern}")

            if check_iml:
                for hit in find_iml_empty_string_literals(s):
                    issues.append(f"[{name} mod {mod_id}] empty string literal in IML: {hit}")
                for expr in re.findall(r"\{\{(.*?)\}\}", s, flags=re.DOTALL):
                    err = validate_make_iml_expr(expr)
                    if err:
                        issues.append(f"[{name} mod {mod_id}] invalid IML ({err}): {expr[:80]}")

    if expected:
        expected_secret = expected.get("webhook_secret")
        if expected_secret:
            all_text = "\n".join(iter_strings(blueprint))
            if expected_secret not in all_text:
                issues.append(f"[{name}] expected webhook secret marker not found")
        for forbidden in expected.get("forbidden_markers", []):
            all_text = "\n".join(iter_strings(blueprint))
            if forbidden in all_text:
                issues.append(f"[{name}] cross-tenant marker leaked: {forbidden}")

    return issues


def main():
    parser = argparse.ArgumentParser(description="Static QA & isolation auditor for Make.com blueprints.")
    parser.add_argument("--config", required=True, help="Path to tenant isolation config JSON.")
    parser.add_argument("--dir", required=True, help="Directory containing blueprint JSON files.")
    args = parser.parse_args()

    with open(args.config, encoding="utf-8") as f:
        cfg = json.load(f)

    shared_ds = cfg.get("shared_datastores", [])
    scenarios = cfg.get("scenarios", {})
    total_issues = []

    for filename, expected in scenarios.items():
        path = os.path.join(args.dir, filename)
        if not os.path.exists(path):
            total_issues.append(f"[{filename}] file not found in {args.dir}")
            continue
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
        total_issues.extend(audit_scenario(doc, expected=expected, shared_datastores=shared_ds))

    if total_issues:
        print(f"FAIL: {len(total_issues)} issue(s) found:")
        for issue in total_issues:
            print(f"  - {issue}")
        sys.exit(1)

    print(f"PASS: audited {len(scenarios)} scenario blueprint(s), 0 issues found.")


if __name__ == "__main__":
    main()

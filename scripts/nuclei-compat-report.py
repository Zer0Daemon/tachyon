#!/usr/bin/env python3
"""
nuclei-compat-report.py
=======================

Sweeps a directory of nuclei-templates and reports which ones Tachyon
can load. The rule of thumb used here mirrors what Tachyon's signature
loader enforces at runtime — if this script says a template should
load, Tachyon will generally agree. It does NOT run the templates
against a target; it only validates their static shape.

Usage
-----
    git clone https://github.com/projectdiscovery/nuclei-templates /tmp/nt
    python3 scripts/nuclei-compat-report.py --templates-dir /tmp/nt

Flags
-----
    --templates-dir DIR     Required. Root of a nuclei-templates checkout.
    --json                  Emit a machine-readable JSON summary.
    --verbose               Print one line per template.
    --fail-reasons-top N    Show the top-N fail reasons in summary (default 15).

Exit codes
----------
    0   Report generated successfully (any compat rate).
    1   Bad arguments / unreadable directory.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError:
    sys.stderr.write("This script requires PyYAML. Install with: pip install pyyaml\n")
    sys.exit(1)


# ---------------------------------------------------------------------------
# Compatibility rules
# ---------------------------------------------------------------------------
#
# A template is "loadable by Tachyon" if it passes every check below.
# Every check emits a specific failure reason so the summary is useful.
# The rules mirror the feature matrix documented in docs/NUCLEI_COMPAT.md.

UNSUPPORTED_TOP_LEVEL_PROTOCOLS = {
    "network", "dns", "ssl", "code", "javascript",
    "headless", "file", "websocket", "whois",
}

UNSUPPORTED_FLAGS = {
    "unsafe", "self-contained", "stop-at-first-match-global",
    "flow", "workflows",
}

SUPPORTED_MATCHER_TYPES = {"status", "word", "regex", "binary", "dsl"}

SUPPORTED_PARTS = {"", "body", "header", "all", "response", "request"}

SUPPORTED_EXTRACTOR_TYPES = {"regex"}  # json/kval/dsl planned but not live

# The DSL subset Tachyon implements. We don't parse the expression — we
# just refuse DSL that contains operators we don't have.
FORBIDDEN_DSL_TOKENS = [
    "interactsh_protocol",
    "interactsh_request",
    "interactsh_matched",
    "rand_base", "rand_char", "rand_text",
    "base64", "base64_decode",
    "hex_encode", "hex_decode",
    "compare_versions",
    "md5(", "sha1(", "sha256(",
    "wait_for(", "to_number(", "to_string(",
    "&", "|", "^", "~", ">>", "<<",  # bitwise
]


def _norm_requests_block(tpl: dict[str, Any]) -> tuple[list[dict[str, Any]], str]:
    """Return the list of request dicts and which key held them.

    Nuclei v3 uses `http:`; older templates use `requests:`. Tachyon
    accepts both.
    """
    if "http" in tpl and isinstance(tpl["http"], list):
        return tpl["http"], "http"
    if "requests" in tpl and isinstance(tpl["requests"], list):
        return tpl["requests"], "requests"
    return [], ""


def check_template(tpl: dict[str, Any]) -> list[str]:
    """Return an empty list if the template loads; otherwise one or more
    failure reasons."""
    reasons: list[str] = []

    if not isinstance(tpl, dict):
        return ["not a YAML mapping at top level"]

    for p in UNSUPPORTED_TOP_LEVEL_PROTOCOLS:
        if p in tpl:
            reasons.append(f"uses unsupported protocol: {p}")

    for flag in UNSUPPORTED_FLAGS:
        if tpl.get(flag):
            reasons.append(f"uses unsupported flag: {flag}")

    requests, _ = _norm_requests_block(tpl)
    if not requests:
        # Templates with no HTTP requests are uninteresting — either
        # they're pure info templates or they use an unsupported protocol
        # that we may not have listed above.
        reasons.append("no http/requests block found")
        return reasons

    for i, req in enumerate(requests):
        if not isinstance(req, dict):
            reasons.append(f"request[{i}]: not a mapping")
            continue

        # Raw mode — we handle the common subset but not full raw parsing.
        if "raw" in req and not req.get("path"):
            # If the raw block uses features we can't parse, we flag it.
            raw_block = req.get("raw")
            if isinstance(raw_block, list):
                for entry in raw_block:
                    if isinstance(entry, str) and ("@Host" in entry or "@tls" in entry):
                        reasons.append(f"request[{i}]: raw block uses @directives")
                        break

        # Matchers
        matchers = req.get("matchers") or []
        if not isinstance(matchers, list):
            reasons.append(f"request[{i}]: matchers must be a list")
            continue
        for j, m in enumerate(matchers):
            if not isinstance(m, dict):
                reasons.append(f"request[{i}].matchers[{j}]: not a mapping")
                continue
            mtype = (m.get("type") or "").lower()
            if mtype not in SUPPORTED_MATCHER_TYPES:
                reasons.append(f"request[{i}].matchers[{j}]: unsupported matcher type '{mtype}'")
            part = (m.get("part") or "").lower()
            if part not in SUPPORTED_PARTS:
                reasons.append(f"request[{i}].matchers[{j}]: unsupported part '{part}'")
            if mtype == "dsl":
                for expr in m.get("dsl") or []:
                    for tok in FORBIDDEN_DSL_TOKENS:
                        if tok in expr:
                            reasons.append(f"request[{i}].matchers[{j}]: DSL uses unsupported token '{tok}'")
                            break

        # Extractors
        extractors = req.get("extractors") or []
        if not isinstance(extractors, list):
            reasons.append(f"request[{i}]: extractors must be a list")
            continue
        for j, e in enumerate(extractors):
            if not isinstance(e, dict):
                reasons.append(f"request[{i}].extractors[{j}]: not a mapping")
                continue
            etype = (e.get("type") or "").lower()
            if etype and etype not in SUPPORTED_EXTRACTOR_TYPES:
                reasons.append(f"request[{i}].extractors[{j}]: unsupported extractor type '{etype}'")

        # Interactsh references (OAST)
        # Nuclei templates often reference {{interactsh-url}} in payloads.
        as_text = yaml.safe_dump(req, sort_keys=False)
        if "interactsh" in as_text.lower() or "oast" in as_text.lower():
            reasons.append(f"request[{i}]: references interactsh / OAST (no listener)")

    return reasons


def iter_templates(root: Path):
    """Yield (path, parsed_or_None, parse_error_or_None) for every .yaml
    under root that looks like a nuclei template (has an `id` key)."""
    for path in root.rglob("*.yaml"):
        if not path.is_file():
            continue
        try:
            with path.open("r", encoding="utf-8", errors="replace") as f:
                data = yaml.safe_load(f)
        except yaml.YAMLError as e:
            yield path, None, f"yaml parse error: {e.__class__.__name__}"
            continue
        except OSError as e:
            yield path, None, f"read error: {e}"
            continue
        if isinstance(data, dict) and data.get("id"):
            yield path, data, None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--templates-dir", required=True, type=Path)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--fail-reasons-top", type=int, default=15)
    args = parser.parse_args()

    root = args.templates_dir
    if not root.exists() or not root.is_dir():
        sys.stderr.write(f"error: not a directory: {root}\n")
        return 1

    total = 0
    loadable = 0
    fail_reasons: Counter[str] = Counter()
    failing_examples: dict[str, list[str]] = {}

    for path, tpl, parse_err in iter_templates(root):
        total += 1
        if parse_err is not None:
            fail_reasons[parse_err] += 1
            failing_examples.setdefault(parse_err, []).append(str(path))
            if args.verbose:
                print(f"FAIL {path}: {parse_err}")
            continue

        reasons = check_template(tpl)
        if not reasons:
            loadable += 1
            if args.verbose:
                print(f"OK   {path}")
            continue

        for r in reasons:
            fail_reasons[r] += 1
            failing_examples.setdefault(r, []).append(str(path))
        if args.verbose:
            print(f"FAIL {path}: {'; '.join(reasons)}")

    # ----- summary -----
    if args.json:
        # Limit examples for JSON stability.
        trimmed_examples = {
            reason: paths[:5] for reason, paths in failing_examples.items()
        }
        summary = {
            "total": total,
            "loadable": loadable,
            "loadable_pct": (loadable / total * 100.0) if total else 0.0,
            "fail_reasons_top": fail_reasons.most_common(args.fail_reasons_top),
            "fail_examples": trimmed_examples,
        }
        json.dump(summary, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        pct = (loadable / total * 100.0) if total else 0.0
        print("")
        print(f"Scanned {total} templates")
        print(f"Loadable by Tachyon: {loadable}  ({pct:.1f}%)")
        print("")
        if fail_reasons:
            print("Top failure reasons:")
            for reason, n in fail_reasons.most_common(args.fail_reasons_top):
                share = n / total * 100.0 if total else 0.0
                print(f"  [{n:>5}  {share:5.1f}%]  {reason}")
            print("")
            print("Run with --verbose to see per-template results")
            print("or with --json for machine-readable output.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

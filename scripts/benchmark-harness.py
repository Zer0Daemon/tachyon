#!/usr/bin/env python3
"""Focused benchmark harness for Tachyon."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Dict, List, Tuple


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Run focused Tachyon benchmark matrix and score results.")
    p.add_argument("--target", help="Target URL to benchmark.")
    p.add_argument("--config", help="Path to benchmark suite JSON config.")
    p.add_argument(
        "--profiles",
        default="normal",
        help="Comma-separated profiles to run (safe,normal,aggressive). Default: normal",
    )
    p.add_argument(
        "--expect-ids",
        default="",
        help="Comma-separated vulnerability IDs expected at least once (e.g. X-001,S-001).",
    )
    p.add_argument(
        "--forbid-ids",
        default="",
        help="Comma-separated vulnerability IDs that must not appear.",
    )
    p.add_argument(
        "--min-findings",
        type=int,
        default=0,
        help="Minimum total findings required per profile for PASS.",
    )
    p.add_argument(
        "--max-seconds",
        type=float,
        default=0,
        help="If >0, profile FAILs if runtime exceeds this budget.",
    )
    p.add_argument(
        "--tachyon-bin",
        default="./tachyon",
        help="Path to Tachyon binary. Default: ./tachyon",
    )
    p.add_argument(
        "--out-dir",
        default="reports/benchmark",
        help="Directory for benchmark artifacts.",
    )
    p.add_argument(
        "--build",
        action="store_true",
        help="Build Tachyon before running benchmark.",
    )
    p.add_argument(
        "--header",
        action="append",
        default=[],
        help='Repeatable request header passed to Tachyon (example: --header "Authorization: Bearer ...").',
    )
    p.add_argument(
        "--cookie",
        default="",
        help='Cookie header value convenience shortcut (example: --cookie "PHPSESSID=...; security=low").',
    )
    return p.parse_args()


def parse_csv(raw: str) -> List[str]:
    out = []
    for item in raw.split(","):
        s = item.strip()
        if s:
            out.append(s)
    return out


def extract_json(payload: str) -> Dict:
    idx = payload.find("{")
    if idx < 0:
        raise ValueError("No JSON object found in Tachyon output")
    return json.loads(payload[idx:])


def run_scan(bin_path: str, target: str, profile: str, headers: List[str]) -> Tuple[Dict, str, float, int]:
    cmd = [bin_path, "--target", target, "--profile", profile, "--output", "json"]
    for h in headers:
        cmd.extend(["-Add-header", h])
    t0 = time.time()
    proc = subprocess.run(cmd, capture_output=True, text=True)
    elapsed = time.time() - t0
    data = extract_json(proc.stdout)
    return data, proc.stderr, elapsed, proc.returncode


def summarize_findings(data: Dict) -> Tuple[Counter, Counter]:
    findings = data.get("findings") or []
    if not isinstance(findings, list):
        findings = []
    ids = Counter((f.get("VulnerabilityID") or "").strip() for f in findings)
    sev = Counter((f.get("Severity") or "").upper().strip() for f in findings)
    return ids, sev


def score_profile(
    profile: str,
    findings_count: int,
    ids: Counter,
    elapsed: float,
    expect_ids: List[str],
    forbid_ids: List[str],
    min_findings: int,
    max_seconds: float,
    exit_code: int,
) -> Tuple[bool, List[str]]:
    reasons: List[str] = []
    if exit_code != 0:
        reasons.append(f"exit_code={exit_code}")
    if findings_count < min_findings:
        reasons.append(f"findings<{min_findings}")
    missing = [vid for vid in expect_ids if ids.get(vid, 0) == 0]
    if missing:
        reasons.append("missing_expected=" + ",".join(missing))
    forbidden_hit = [vid for vid in forbid_ids if ids.get(vid, 0) > 0]
    if forbidden_hit:
        reasons.append("forbidden_present=" + ",".join(forbidden_hit))
    if max_seconds > 0 and elapsed > max_seconds:
        reasons.append(f"elapsed>{max_seconds}s")
    return len(reasons) == 0, reasons


def run_case(
    *,
    case_name: str,
    target: str,
    profiles: List[str],
    expect_ids: List[str],
    forbid_ids: List[str],
    min_findings: int,
    max_seconds: float,
    bin_path: str,
    out_dir: Path,
    headers: List[str],
) -> bool:
    case_dir = out_dir / case_name
    case_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    overall_pass = True

    for profile in profiles:
        data, stderr_text, elapsed, exit_code = run_scan(bin_path, target, profile, headers)
        ids, sev = summarize_findings(data)
        findings = data.get("findings") or []
        if not isinstance(findings, list):
            findings = []

        passed, reasons = score_profile(
            profile=profile,
            findings_count=len(findings),
            ids=ids,
            elapsed=elapsed,
            expect_ids=expect_ids,
            forbid_ids=forbid_ids,
            min_findings=min_findings,
            max_seconds=max_seconds,
            exit_code=exit_code,
        )
        if not passed:
            overall_pass = False

        payload = {
            "profile": profile,
            "target": target,
            "elapsed_sec": round(elapsed, 3),
            "exit_code": exit_code,
            "findings": len(findings),
            "ids": ids,
            "severity": sev,
            "pass": passed,
            "reasons": reasons,
        }
        with (case_dir / f"{profile}.json").open("w", encoding="utf-8") as f:
            json.dump(
                {
                    "case": case_name,
                    "profile": payload["profile"],
                    "target": payload["target"],
                    "elapsed_sec": payload["elapsed_sec"],
                    "exit_code": payload["exit_code"],
                    "findings": payload["findings"],
                    "ids": dict(payload["ids"]),
                    "severity": dict(payload["severity"]),
                    "pass": payload["pass"],
                    "reasons": payload["reasons"],
                    "stderr_tail": stderr_text[-2000:],
                },
                f,
                indent=2,
            )
        rows.append(payload)

    print("")
    print(f"Case: {case_name}")
    print("-" * (6 + len(case_name)))
    print(f"target={target}")
    print(f"profiles={','.join(profiles)}")
    print(f"expect_ids={','.join(expect_ids) if expect_ids else '(none)'}")
    print(f"forbid_ids={','.join(forbid_ids) if forbid_ids else '(none)'}")
    print(f"headers={len(headers)} configured")
    for row in rows:
        status = "PASS" if row["pass"] else "FAIL"
        top_ids = ",".join(f"{k}:{v}" for k, v in row["ids"].most_common(6))
        print(
            f"[{status}] profile={row['profile']} elapsed={row['elapsed_sec']}s "
            f"findings={row['findings']} exit={row['exit_code']} top_ids={top_ids or '-'}"
        )
        if row["reasons"]:
            print(f"       reasons={'; '.join(row['reasons'])}")
    return overall_pass


def load_suite_config(path: str) -> Dict:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("config root must be an object")
    cases = data.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("config must contain non-empty 'cases' array")
    return data


def parse_headers(raw_headers: List[str], cookie_value: str) -> List[str]:
    out: List[str] = []
    for h in raw_headers:
        s = str(h).strip()
        if s:
            out.append(s)
    c = cookie_value.strip()
    if c:
        out.append(f"Cookie: {c}")
    return out


def main() -> int:
    args = parse_args()
    profiles = parse_csv(args.profiles)
    expect_ids = parse_csv(args.expect_ids)
    forbid_ids = parse_csv(args.forbid_ids)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    cli_headers = parse_headers(args.header, args.cookie)

    if args.build:
        build_cmd = ["go", "build", "-o", args.tachyon_bin, "."]
        rc = subprocess.call(build_cmd)
        if rc != 0:
            print(f"[FAIL] build failed: rc={rc}", file=sys.stderr)
            return 2

    overall_pass = True
    print("")
    print("Focused Benchmark Scoreboard")
    print("============================")
    if args.config:
        suite = load_suite_config(args.config)
        defaults = suite.get("defaults", {}) if isinstance(suite.get("defaults"), dict) else {}
        for idx, case in enumerate(suite["cases"]):
            if not isinstance(case, dict):
                raise ValueError(f"case index {idx} must be an object")
            target = str(case.get("target", "")).strip()
            if not target:
                raise ValueError(f"case index {idx} missing target")
            case_name = str(case.get("name") or f"case-{idx+1}")
            case_profiles = parse_csv(str(case.get("profiles", defaults.get("profiles", ",".join(profiles)))))
            case_expect = parse_csv(str(case.get("expect_ids", defaults.get("expect_ids", ""))))
            case_forbid = parse_csv(str(case.get("forbid_ids", defaults.get("forbid_ids", ""))))
            case_min = int(case.get("min_findings", defaults.get("min_findings", args.min_findings)))
            case_max = float(case.get("max_seconds", defaults.get("max_seconds", args.max_seconds)))
            case_header_raw = parse_csv(str(case.get("headers", defaults.get("headers", ""))))
            case_cookie = str(case.get("cookie", defaults.get("cookie", "")))
            case_headers = parse_headers(case_header_raw, case_cookie)
            ok = run_case(
                case_name=case_name,
                target=target,
                profiles=case_profiles,
                expect_ids=case_expect,
                forbid_ids=case_forbid,
                min_findings=case_min,
                max_seconds=case_max,
                bin_path=args.tachyon_bin,
                out_dir=out_dir,
                headers=case_headers,
            )
            if not ok:
                overall_pass = False
    else:
        if not args.target:
            raise ValueError("either --target or --config is required")
        overall_pass = run_case(
            case_name="single",
            target=args.target,
            profiles=profiles,
            expect_ids=expect_ids,
            forbid_ids=forbid_ids,
            min_findings=args.min_findings,
            max_seconds=args.max_seconds,
            bin_path=args.tachyon_bin,
            out_dir=out_dir,
            headers=cli_headers,
        )

    print("")
    print(f"artifacts={out_dir}")
    return 0 if overall_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())

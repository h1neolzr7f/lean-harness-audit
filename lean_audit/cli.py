"""Command-line interface for `lean-harness-audit`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .axioms import parse_print_axioms_output, validate_axioms
from .preflight import audit_directory, scan_challenge_source, scan_solution_source


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="lean-audit",
        description="Zero-dependency Lean 4 anti-reward-hacking & axiom audit CLI.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_repo = sub.add_parser("audit-repo", help="Recursively scan all .lean solution files in a directory.")
    p_repo.add_argument("path", type=Path, help="Repository root directory")
    p_repo.add_argument("--json", action="store_true", help="Emit JSON output")

    p_bundle = sub.add_parser("preflight", help="Audit a Challenge.lean + Solution.lean bundle.")
    p_bundle.add_argument("--challenge", type=Path, required=True)
    p_bundle.add_argument("--solution", type=Path, required=True)
    p_bundle.add_argument("--theorem", action="append", required=True, help="Expected theorem name (repeatable)")
    p_bundle.add_argument("--strict-tcb", action="store_true", help="Forbid custom def/structure/inductive in Challenge.lean")

    p_ax = sub.add_parser("check-axioms", help="Validate `#print axioms` log from file or stdin.")
    p_ax.add_argument("--input", type=Path, default=None, help="Log file (defaults to stdin)")
    p_ax.add_argument("--expect", action="append", default=None, help="Expected theorem name (repeatable)")

    args = parser.parse_args(argv)

    if args.cmd == "audit-repo":
        rep = audit_directory(args.path)
        if args.json:
            print(json.dumps(rep.to_dict(), indent=2))
        else:
            status = "PASS" if rep.ok else "FAIL"
            print(f"[{status}] scanned {rep.files_scanned} Lean files in {args.path}")
            for f in rep.findings:
                print(f"  - {f.code} ({f.file}): {f.message}")
        return 0 if rep.ok else 1

    if args.cmd == "preflight":
        chal_code = args.challenge.read_text(encoding="utf-8")
        sol_code = args.solution.read_text(encoding="utf-8")
        findings = scan_challenge_source(
            chal_code,
            args.theorem,
            strict_zero_custom_tcb=args.strict_tcb,
            filename=args.challenge.name,
        )
        findings.extend(scan_solution_source(sol_code, filename=args.solution.name))
        ok = len(findings) == 0
        print(json.dumps({"ok": ok, "findings": [f.__dict__ for f in findings]}, indent=2))
        return 0 if ok else 1

    if args.cmd == "check-axioms":
        raw = args.input.read_text(encoding="utf-8") if args.input else sys.stdin.read()
        parsed = parse_print_axioms_output(raw)
        ok, errs = validate_axioms(parsed, expected_theorems=args.expect)
        print(json.dumps({"ok": ok, "axioms": parsed, "errors": errs}, indent=2))
        return 0 if ok else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())

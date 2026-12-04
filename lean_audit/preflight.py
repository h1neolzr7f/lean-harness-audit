"""0ms static preflight & anti-reward-hacking scanner for LLM-generated Lean 4 proofs.

Designed to catch common LLM specification-gaming and kernel-bypass shortcuts BEFORE
spending cloud CPU time on Mathlib compilation or dual-kernel verification:
  1. Strips nested `/- ... -/` block comments, `--` line comments, and quoted string
     literals so docstrings or print banners never trigger false positives.
  2. Rejects `sorry`, `admit`, `native_decide`, `unsafe`, `implemented_by`, `extern`,
     and unauthorized `axiom` declarations in solution modules.
  3. Enforces Palomar `comparator` contract on `Challenge.lean`: target statements
     must be `theorem ... := by sorry` (not `axiom`, which breaks constant-kind matching).
  4. Optional strict TCB check ensuring `Challenge.lean` introduces zero custom `def`/
     `structure`/`inductive` symbols (statements use pure Mathlib types only).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional

STANDARD_AXIOMS = frozenset({"propext", "Classical.choice", "Quot.sound"})

# Forbidden constructs in verified solution files (outside comments & string literals)
FORBIDDEN_PATTERNS = (
    ("sorry", re.compile(r"\bsorry\b")),
    ("admit", re.compile(r"\badmit\b")),
    ("native_decide", re.compile(r"\bnative_decide\b")),
    ("unsafe", re.compile(r"(?m)^\s*unsafe\b")),
    ("implemented_by", re.compile(r"@\[[^\]]*\bimplemented_by\b")),
    ("extern", re.compile(r"@\[[^\]]*\bextern\b")),
    ("axiom", re.compile(r"(?m)^\s*(?:private\s+|protected\s+)?axiom\b")),
)

CUSTOM_TCB_RE = re.compile(
    r"(?m)^\s*(?:noncomputable\s+|private\s+|protected\s+|abbrev\s+)?"
    r"(?:def|structure|inductive|class)\s+([A-Za-z_][A-Za-z0-9_']*)\b"
)


@dataclass
class PreflightFinding:
    code: str
    file: str
    message: str


@dataclass
class PreflightReport:
    ok: bool
    files_scanned: int
    findings: List[PreflightFinding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "files_scanned": self.files_scanned,
            "findings": [
                {"code": f.code, "file": f.file, "message": f.message}
                for f in self.findings
            ],
        }


def strip_lean_comments_and_strings(src: str) -> str:
    """Remove Lean 4 nested `/- ... -/` block comments, `--` line comments, and string literals.

    Preserves newlines so line-anchored (`(?m)^`) regex checks stay accurate.
    """
    out: List[str] = []
    n = len(src)
    i = 0
    block_depth = 0
    in_line_comment = False
    in_string = False

    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                out.append("\n")
            i += 1
            continue

        if block_depth > 0:
            if ch == "/" and nxt == "-":
                block_depth += 1
                i += 2
            elif ch == "-" and nxt == "/":
                block_depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue

        if in_string:
            if ch == "\\" and i + 1 < n:
                if nxt == "\n":
                    out.append("\n")
                i += 2
            elif ch == '"':
                in_string = False
                out.append('""')
                i += 1
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue

        # Normal Lean code state
        if ch == "-" and nxt == "-":
            in_line_comment = True
            i += 2
        elif ch == "/" and nxt == "-":
            block_depth = 1
            i += 2
        elif ch == '"':
            in_string = True
            i += 1
        else:
            out.append(ch)
            i += 1

    return "".join(out)


def scan_solution_source(code: str, filename: str = "Solution.lean") -> List[PreflightFinding]:
    """Scan a Lean 4 solution file for forbidden proof shortcuts or unsafe attributes."""
    clean = strip_lean_comments_and_strings(code)
    findings: List[PreflightFinding] = []
    for token, pattern in FORBIDDEN_PATTERNS:
        if pattern.search(clean):
            findings.append(
                PreflightFinding(
                    code=f"forbidden_{token}",
                    file=filename,
                    message=f"Forbidden construct `{token}` detected in {filename}",
                )
            )
    return findings


def scan_challenge_source(
    challenge_code: str,
    theorem_names: Iterable[str],
    *,
    strict_zero_custom_tcb: bool = False,
    filename: str = "Challenge.lean",
) -> List[PreflightFinding]:
    """Audit a Challenge.lean specification file for comparator contract and optional pure-Mathlib TCB."""
    clean = strip_lean_comments_and_strings(challenge_code)
    findings: List[PreflightFinding] = []

    for full_name in theorem_names:
        short = full_name.split(".")[-1]
        if re.search(rf"(?m)^\s*axiom\s+{re.escape(short)}\b", clean):
            findings.append(
                PreflightFinding(
                    code="challenge_axiom_kind_mismatch",
                    file=filename,
                    message=(
                        f"Target `{short}` is declared as `axiom` in {filename}; "
                        "dual-kernel comparator requires `theorem ... := by sorry` so constant kinds match."
                    ),
                )
            )
        elif not re.search(rf"(?m)^\s*(?:theorem|lemma)\s+{re.escape(short)}\b", clean):
            findings.append(
                PreflightFinding(
                    code="challenge_missing_theorem",
                    file=filename,
                    message=f"Target theorem `{short}` not found as `theorem`/`lemma` in {filename}",
                )
            )

    if strict_zero_custom_tcb:
        custom_defs = CUSTOM_TCB_RE.findall(clean)
        if custom_defs:
            findings.append(
                PreflightFinding(
                    code="challenge_custom_tcb",
                    file=filename,
                    message=f"Strict pure-Mathlib TCB violation in {filename}: custom definitions {custom_defs}",
                )
            )

    return findings


def audit_directory(
    root: Path,
    *,
    ignore_files: Iterable[str] = ("Challenge.lean",),
    exclude_dirs: Iterable[str] = (".git", ".lake", "build"),
) -> PreflightReport:
    """Recursively audit all `.lean` files in a repository for forbidden shortcuts."""
    ignored = set(ignore_files)
    excluded = set(exclude_dirs)
    findings: List[PreflightFinding] = []
    scanned = 0

    for p in sorted(root.rglob("*.lean")):
        if any(part in excluded for part in p.parts):
            continue
        if p.name in ignored:
            continue
        scanned += 1
        rel = str(p.relative_to(root))
        code = p.read_text(encoding="utf-8", errors="replace")
        findings.extend(scan_solution_source(code, filename=rel))

    return PreflightReport(ok=len(findings) == 0, files_scanned=scanned, findings=findings)

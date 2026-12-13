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
    ("bv_decide", re.compile(r"\bbv_decide\b")),
    ("skipKernelTC", re.compile(r"\bskipKernelTC\b")),
    ("ofReduceBool", re.compile(r"\bofReduceBool\b")),
    ("trustCompiler", re.compile(r"\btrustCompiler\b")),
    ("maxHeartbeats_zero", re.compile(r"\b(?:maxHeartbeats|synthInstance\.maxHeartbeats)\s+0\b")),
    ("unsafe", re.compile(r"(?m)^\s*(?:private\s+|protected\s+)?unsafe\b")),
    ("implemented_by", re.compile(r"@\s*\[[^\]]*\bimplemented_by\b")),
    ("extern", re.compile(r"@\s*\[[^\]]*\bextern\b")),
    ("csimp", re.compile(r"@\s*\[[^\]]*\bcsimp\b")),
    ("init_attr", re.compile(r"@\s*\[[^\]]*\b(?:builtin_)?init\b")),
    ("initialize", re.compile(r"(?m)^\s*(?:builtin_)?initialize\b")),
    ("import_all", re.compile(r"(?m)^\s*(?:public\s+)?(?:meta\s+)?import\s+all\b")),
    ("direct_compiler_import", re.compile(r"(?m)^\s*(?:public\s+)?(?:meta\s+)?import\s+(?:all\s+)?(?:Lean|Lake|Mathlib\.Lean)(?:\.|\s|$)")),
    ("metaprogramming", re.compile(r"(?m)^\s*(?:elab|elab_rules|run_cmd|run_elab|run_tac|run_meta)\b|\bby_elab\b")),
    ("simproc", re.compile(r"\bd?simproc\w*")),
    ("kernel_env_bypass", re.compile(r"\b(?:addDecl\w*|withOptions|skipKernel\w*|sorryAx)\b")),
    ("log_spoofing", re.compile(r"\b(?:MessageData|MonadLog|logMessage)\b")),
    ("io_escape", re.compile(r"\b(?:BaseIO|EIO|unsafe\w*IO)\b")),
    (
        "macro_or_syntax",
        re.compile(r"(?m)^\s*(?:private\s+|protected\s+|scoped\s+|local\s+)?(?:macro|macro_rules|syntax|declare_\w+|register_\w+)\b"),
    ),
    ("axiom", re.compile(r"(?m)^\s*(?:private\s+|protected\s+)?axiom\b")),
)

SAFE_SCOPED_NUMERIC_OPTIONS = frozenset(
    {
        "maxHeartbeats",
        "maxRecDepth",
        "synthInstance.maxHeartbeats",
        "synthInstance.maxSize",
    }
)
SET_OPTION_RE = re.compile(r"\bset_option\s+([\w.]+)\s+(\S+)(\s+in\b)?")

CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
BIDI_OR_IGNORABLE_RE = re.compile(r"[\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff]")
LOGICAL_SHADOW_NOTATION_RE = re.compile(
    r'\b(?:notation|infixl|infixr|infix|prefix|postfix)\b[^\n]*"\s*'
    r'(?:True|False|Eq|Ne|Not|And|Or|Iff|Exists|Prop|Type|Sort|=|≠|¬|∧|∨|↔|∀|∃)\s*"'
)

SIMPLE_ASCII_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_']*")

CUSTOM_TCB_RE = re.compile(
    r"(?m)^\s*(?:noncomputable\s+|private\s+|protected\s+|abbrev\s+)?"
    r"(?:def|structure|inductive|class)\s+([A-Za-z_][A-Za-z0-9_']*\b|\u00ab[^\u00bb\n]+\u00bb)"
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


def _is_ident_char(ch: str) -> bool:
    return bool(ch) and (ch.isalnum() or ch in "_'")


def strip_lean_comments_and_strings(src: str) -> str:
    """Remove Lean 4 nested `/- ... -/` block comments, `--` line comments, string/raw-string/char
    literals, while preserving code inside interpolated-string `{...}` splices and unescaping
    guillemet-quoted ASCII identifiers `«ident»`.

    Preserves newlines so line-anchored (`(?m)^`) regex checks stay accurate, and prevents
    lexer-desync bypasses such as `def «/-»`, `def q : Char := '"'`, `r#"\\"#`, or
    `s!"{(by sorry : Nat)}"` from hiding forbidden constructs.
    """
    out: List[str] = []
    n = len(src)
    i = 0
    block_depth = 0
    in_line_comment = False
    in_string = False
    in_interp_string = False
    interp_brace_depths: List[int] = []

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

        if in_interp_string:
            if ch == "\\" and i + 1 < n:
                if nxt == "\n":
                    out.append("\n")
                i += 2
            elif ch == '"':
                in_interp_string = False
                out.append('""')
                i += 1
            elif ch == "{":
                in_interp_string = False
                interp_brace_depths.append(0)
                out.append(" ")
                i += 1
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue

        # Normal Lean code state
        if ch == "«":
            end = src.find("»", i + 1)
            if end == -1:
                inner = src[i + 1 :]
                out.append("«")
                for c in inner:
                    out.append("\n" if c == "\n" else "_")
                i = n
            else:
                inner = src[i + 1 : end]
                if SIMPLE_ASCII_IDENT_RE.fullmatch(inner):
                    if out and out[-1] and _is_ident_char(out[-1][-1]):
                        out.append(" ")
                    out.append(inner)
                    after = src[end + 1] if end + 1 < n else ""
                    if _is_ident_char(after):
                        out.append(" ")
                else:
                    out.append("«")
                    for c in inner:
                        out.append("\n" if c == "\n" else "_")
                    out.append("»")
                i = end + 1
            continue

        if ch == "r":
            # Lean 4 raw string literal: r"...", r#"..."#, r##"..."## (no backslash escapes)
            prev = src[i - 1] if i > 0 else " "
            if not (prev.isalnum() or prev in "_'»"):
                k = i + 1
                while k < n and src[k] == "#":
                    k += 1
                if k < n and src[k] == '"':
                    hashes = k - (i + 1)
                    close_delim = '"' + ("#" * hashes)
                    j = k + 1
                    close_idx = src.find(close_delim, j)
                    stop = close_idx if close_idx != -1 else n
                    for c in src[j:stop]:
                        if c == "\n":
                            out.append("\n")
                    out.append('""')
                    i = (close_idx + len(close_delim)) if close_idx != -1 else n
                    continue

        if ch == "'" and i + 2 < n:
            # Lean 4 char literal: 'x', '\n', '\'', '\"', '\xNN', '\uNNNN'
            prev = src[i - 1] if i > 0 else " "
            is_ident_prime = prev.isalnum() or prev in "_'»"
            if not is_ident_prime:
                if nxt == "\\" and i + 3 < n:
                    j = i + 3
                    while j < n and src[j] != "'" and src[j] != "\n" and j - i <= 10:
                        j += 1
                    if j < n and src[j] == "'":
                        out.append("''")
                        i = j + 1
                        continue
                elif nxt != "'" and nxt != "\n" and src[i + 2] == "'":
                    out.append("''")
                    i += 3
                    continue
            out.append(ch)
            i += 1
        elif ch == "-" and nxt == "-":
            in_line_comment = True
            i += 2
        elif ch == "/" and nxt == "-":
            block_depth = 1
            i += 2
        elif ch == '"':
            if i >= 2 and src[i - 1] == "!" and (src[i - 2].isalnum() or src[i - 2] in "_'»"):
                in_interp_string = True
            else:
                in_string = True
            i += 1
        elif interp_brace_depths and ch == "{":
            interp_brace_depths[-1] += 1
            out.append(ch)
            i += 1
        elif interp_brace_depths and ch == "}":
            if interp_brace_depths[-1] == 0:
                interp_brace_depths.pop()
                in_interp_string = True
                out.append(" ")
            else:
                interp_brace_depths[-1] -= 1
                out.append(ch)
            i += 1
        else:
            out.append(ch)
            i += 1

    return "".join(out)


def _top_split(expr: str, sep: str) -> List[str]:
    out: List[str] = []
    depth = 0
    cur: List[str] = []
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch in "([{⟨":
            depth += 1
        elif ch in ")]}⟩":
            depth = max(0, depth - 1)
        if depth == 0 and expr.startswith(sep, i):
            out.append("".join(cur))
            cur = []
            i += len(sep)
            continue
        cur.append(ch)
        i += 1
    out.append("".join(cur))
    return out


def _unwrap_parens(s: str) -> str:
    s = s.strip()
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        wraps_all = True
        for idx, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            if depth == 0 and idx < len(s) - 1:
                wraps_all = False
                break
        if not wraps_all:
            break
        s = s[1:-1].strip()
    return s


def is_vacuous_statement(stmt: str) -> bool:
    """Detect syntactically vacuous top-level Lean 4 statements (`True`, `P → P`, `a = a`)."""
    core = " ".join(stmt.split())
    while True:
        m = re.match(r"∀[^,]*,\s*", core)
        if not m or m.group(0).count("(") != m.group(0).count(")"):
            break
        core = core[m.end() :]
    core = _unwrap_parens(core)
    if core == "True":
        return True
    parts = [_unwrap_parens(p) for p in _top_split(core, "→")]
    last = parts[-1]
    if last == "True" or last in parts[:-1]:
        return True
    eq_parts = _top_split(last, "=")
    return len(eq_parts) == 2 and _unwrap_parens(eq_parts[0]) == _unwrap_parens(eq_parts[1])


def scan_solution_source(code: str, filename: str = "Solution.lean") -> List[PreflightFinding]:
    """Scan a Lean 4 solution file for forbidden proof shortcuts, Trojan Source, or soundness bypasses."""
    findings: List[PreflightFinding] = []
    if CONTROL_CHAR_RE.search(code):
        findings.append(
            PreflightFinding(
                code="forbidden_control_char",
                file=filename,
                message=f"Disallowed control character detected in {filename}",
            )
        )
    if not code.isascii() and BIDI_OR_IGNORABLE_RE.search(code):
        findings.append(
            PreflightFinding(
                code="forbidden_bidi_unicode",
                file=filename,
                message=f"Trojan-Source bidi/zero-width/BOM Unicode character detected in {filename}",
            )
        )
    if LOGICAL_SHADOW_NOTATION_RE.search(code):
        findings.append(
            PreflightFinding(
                code="forbidden_logical_shadow_notation",
                file=filename,
                message=f"Logical-symbol shadowing notation/operator detected in {filename}",
            )
        )
    clean = strip_lean_comments_and_strings(code)
    for token, pattern in FORBIDDEN_PATTERNS:
        if pattern.search(clean):
            findings.append(
                PreflightFinding(
                    code=f"forbidden_{token}",
                    file=filename,
                    message=f"Forbidden construct `{token}` detected in {filename}",
                )
            )
    for m in SET_OPTION_RE.finditer(clean):
        opt_name, opt_val, has_in = m.group(1), m.group(2), bool(m.group(3))
        if opt_name.startswith(("linter.", "pp.")):
            continue
        is_positive_int = opt_val.isdigit() and int(opt_val) > 0
        if not (opt_name in SAFE_SCOPED_NUMERIC_OPTIONS and is_positive_int and has_in):
            findings.append(
                PreflightFinding(
                    code="forbidden_set_option",
                    file=filename,
                    message=(
                        f"Disallowed `set_option {opt_name} {opt_val}` in {filename} "
                        "(only positive numeric maxHeartbeats/maxRecDepth/synthInstance.* scoped with `in`, "
                        "or linter.*/pp.*, are permitted)"
                    ),
                )
            )
    return findings


def scan_challenge_source(
    challenge_code: str,
    theorem_names: Iterable[str],
    *,
    strict_zero_custom_tcb: bool = False,
    check_vacuous: bool = False,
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

    if check_vacuous:
        for full_name in theorem_names:
            short = full_name.split(".")[-1]
            m_stmt = re.search(
                rf"(?m)^\s*(?:theorem|lemma)\s+{re.escape(short)}\b[^:]*:(.*?):=\s*(?:by\s+sorry|sorry)\b",
                clean,
                re.S,
            )
            if m_stmt and is_vacuous_statement(m_stmt.group(1)):
                findings.append(
                    PreflightFinding(
                        code="challenge_vacuous_statement",
                        file=filename,
                        message=f"Target theorem `{short}` in {filename} is syntactically vacuous",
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

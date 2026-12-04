"""Axiom audit parser and reproducible AUDIT.md / formalization.yaml generator."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Tuple

from .preflight import STANDARD_AXIOMS

AXIOM_LINE_RE = re.compile(
    r"'([^']+)'\s+depends on axioms:\s*\[([^\]]*)\]"
)
NO_AXIOM_LINE_RE = re.compile(
    r"'([^']+)'\s+does not depend on any axioms"
)


def parse_print_axioms_output(output: str) -> Dict[str, List[str]]:
    """Parse one or more Lean 4 `#print axioms <name>` outputs into `{theorem: [axioms]}`."""
    parsed: Dict[str, List[str]] = {}
    for m in AXIOM_LINE_RE.finditer(output):
        thm = m.group(1).strip()
        axs = [a.strip() for a in m.group(2).split(",") if a.strip()]
        parsed[thm] = axs
    for m in NO_AXIOM_LINE_RE.finditer(output):
        thm = m.group(1).strip()
        parsed[thm] = []
    return parsed


def validate_axioms(
    axioms_by_theorem: Dict[str, List[str]],
    expected_theorems: Iterable[str] | None = None,
    allowed_axioms: frozenset[str] = STANDARD_AXIOMS,
) -> Tuple[bool, List[str]]:
    """Verify every audited theorem uses only standard Lean 4 axioms."""
    errors: List[str] = []
    if not axioms_by_theorem:
        errors.append("No `#print axioms` entries found in output")
        return False, errors

    for thm, axs in axioms_by_theorem.items():
        bad = [a for a in axs if a not in allowed_axioms]
        if bad:
            errors.append(f"Theorem `{thm}` depends on disallowed axioms: {bad}")

    if expected_theorems is not None:
        for exp in expected_theorems:
            if exp not in axioms_by_theorem:
                errors.append(f"Expected theorem `{exp}` missing from `#print axioms` output")

    return len(errors) == 0, errors


@dataclass
class AuditManifest:
    repo: str
    toolchain: str
    theorems: List[str]
    axioms_by_theorem: Dict[str, List[str]] = field(default_factory=dict)
    lean_kernel_ok: bool = False
    nanoda_kernel_ok: bool = False
    automation_disclosed: bool = True
    notes: List[str] = field(default_factory=list)

    def passes_all_gates(self) -> Tuple[bool, List[str]]:
        ok_ax, reasons = validate_axioms(self.axioms_by_theorem, self.theorems)
        if not self.lean_kernel_ok:
            reasons.append("Primary Lean 4 kernel check did not pass")
        if not self.nanoda_kernel_ok:
            reasons.append("Independent Rust nanoda_bin dual-kernel check did not pass")
        if not self.automation_disclosed:
            reasons.append("AI / automation provenance must be explicitly disclosed")
        return len(reasons) == 0, reasons

    def render_markdown(self) -> str:
        ok, reasons = self.passes_all_gates()
        lines = [
            f"# Machine Verification Audit — `{self.repo}`",
            "",
            f"- **Toolchain**: `{self.toolchain}`",
            f"- **Primary Lean 4 Kernel**: `{'PASS' if self.lean_kernel_ok else 'FAIL'}`",
            f"- **Independent Rust `nanoda_bin` Kernel**: `{'PASS' if self.nanoda_kernel_ok else 'FAIL'}`",
            f"- **AI/Automation Provenance Disclosed**: `{self.automation_disclosed}`",
            f"- **Overall Gate**: `{'PASS' if ok else 'BLOCKED'}`",
            "",
            "## `#print axioms` Record",
        ]
        for thm in self.theorems:
            axs = self.axioms_by_theorem.get(thm, ["<missing>"])
            lines.append(f"- `{thm}`: `{axs}`")
        if self.notes:
            lines.extend(["", "## Notes"])
            for n in self.notes:
                lines.append(f"- {n}")
        if reasons:
            lines.extend(["", "## Blocking Issues"])
            for r in reasons:
                lines.append(f"- {r}")
        return "\n".join(lines) + "\n"

    def write(self, out_dir: Path) -> Dict[str, Path]:
        out_dir.mkdir(parents=True, exist_ok=True)
        md_path = out_dir / "AUDIT.md"
        js_path = out_dir / "audit_report.json"
        md_path.write_text(self.render_markdown(), encoding="utf-8")
        js_path.write_text(json.dumps(asdict(self), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return {"markdown": md_path, "json": js_path}

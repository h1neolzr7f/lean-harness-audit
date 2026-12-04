"""Adversarial test suite for lean_audit (anti-reward-hacking, axioms, runner, CLI)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

from lean_audit.axioms import AuditManifest, parse_print_axioms_output, validate_axioms
from lean_audit.cli import main as cli_main
from lean_audit.preflight import (
    audit_directory,
    scan_challenge_source,
    scan_solution_source,
    strip_lean_comments_and_strings,
)
from lean_audit.runner import read_mem_available_gib, run_process_group


class TestPreflightAntiCheat(unittest.TestCase):
    def test_ignores_comments_and_string_literals(self) -> None:
        code = '''
        /- Nested /- sorry native_decide axiom -/ still comment -/
        -- another sorry admit line
        def banner : String := "zero sorry, zero native_decide, zero axiom"
        theorem ok_thm : 1 + 1 = 2 := rfl
        '''
        self.assertEqual(scan_solution_source(code), [])

    def test_catches_all_llm_shortcut_patterns(self) -> None:
        cases = [
            ("forbidden_sorry", "theorem t : True := by sorry"),
            ("forbidden_admit", "theorem t : True := by admit"),
            ("forbidden_native_decide", "theorem t : 1 + 1 = 2 := by native_decide"),
            ("forbidden_axiom", "axiom fake_truth : False"),
            ("forbidden_unsafe", "unsafe def cheat : Nat := 0"),
            ("forbidden_implemented_by", "@[implemented_by foo]\ndef bar : Nat := 1"),
            ("forbidden_extern", '@[extern "c_func"]\ndef baz : Nat := 1'),
        ]
        for expected_code, snippet in cases:
            with self.subTest(expected=expected_code):
                findings = scan_solution_source(snippet)
                codes = [f.code for f in findings]
                self.assertIn(expected_code, codes)

    def test_nested_block_comment_preserves_real_code_after(self) -> None:
        code = "/- outer /- inner -/ outer -/\ntheorem sneak : True := by sorry\n"
        cleaned = strip_lean_comments_and_strings(code)
        self.assertIn("sorry", cleaned)
        self.assertTrue(any(f.code == "forbidden_sorry" for f in scan_solution_source(code)))

    def test_challenge_axiom_kind_mismatch_and_strict_tcb(self) -> None:
        bad_chal = "import Mathlib\naxiom main_thm : 1 = 1\n"
        f1 = scan_challenge_source(bad_chal, ["main_thm"])
        self.assertEqual([f.code for f in f1], ["challenge_axiom_kind_mismatch"])

        custom_tcb = "import Mathlib\ndef MyCustomProp : Prop := True\ntheorem main_thm : MyCustomProp := by sorry\n"
        f2 = scan_challenge_source(custom_tcb, ["main_thm"], strict_zero_custom_tcb=True)
        self.assertEqual([f.code for f in f2], ["challenge_custom_tcb"])

        clean_chal = "import Mathlib\ntheorem main_thm : (1 : Nat) + 1 = 2 := by sorry\n"
        self.assertEqual(scan_challenge_source(clean_chal, ["main_thm"], strict_zero_custom_tcb=True), [])

    def test_audit_directory_skips_challenge_and_lake(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "Challenge.lean").write_text("theorem t : True := by sorry\n", encoding="utf-8")
            (root / ".lake").mkdir()
            (root / ".lake" / "cached.lean").write_text("theorem x : True := by sorry\n", encoding="utf-8")
            (root / "Solution.lean").write_text("theorem t : True := trivial\n", encoding="utf-8")
            rep = audit_directory(root)
            self.assertTrue(rep.ok)
            self.assertEqual(rep.files_scanned, 1)

            (root / "Sneaky.lean").write_text("theorem s : 1 = 1 := by native_decide\n", encoding="utf-8")
            rep2 = audit_directory(root)
            self.assertFalse(rep2.ok)
            self.assertEqual(rep2.findings[0].code, "forbidden_native_decide")


class TestAxiomsAndManifest(unittest.TestCase):
    def test_parse_and_validate_standard_vs_disallowed(self) -> None:
        log = (
            "'thm_a' depends on axioms: [propext, Classical.choice, Quot.sound]\n"
            "'thm_b' does not depend on any axioms\n"
        )
        parsed = parse_print_axioms_output(log)
        ok, errs = validate_axioms(parsed, expected_theorems=["thm_a", "thm_b"])
        self.assertTrue(ok, errs)

        bad_log = "'thm_bad' depends on axioms: [propext, Lean.ofReduceBool, sorryAx]\n"
        ok2, errs2 = validate_axioms(parse_print_axioms_output(bad_log))
        self.assertFalse(ok2)
        self.assertIn("Lean.ofReduceBool", errs2[0])

    def test_manifest_gate_and_write(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            m = AuditManifest(
                repo="demo-repo",
                toolchain="leanprover/lean4:v4.34.1",
                theorems=["thm_a"],
                axioms_by_theorem={"thm_a": ["propext", "Classical.choice", "Quot.sound"]},
                lean_kernel_ok=True,
                nanoda_kernel_ok=True,
                automation_disclosed=True,
            )
            ok, reasons = m.passes_all_gates()
            self.assertTrue(ok, reasons)
            paths = m.write(Path(td))
            self.assertIn("PASS", paths["markdown"].read_text(encoding="utf-8"))
            self.assertEqual(json.loads(paths["json"].read_text(encoding="utf-8"))["repo"], "demo-repo")


class TestRunnerAndCLI(unittest.TestCase):
    def test_oom_guard_and_timeout_infra_separation(self) -> None:
        # Unreasonably high RAM threshold must fail as infra failure (never kernel failure)
        res_oom = run_process_group([sys.executable, "-c", "print('hi')"], min_free_ram_gib=999999.0)
        self.assertTrue(res_oom.is_infra_failure)
        self.assertFalse(res_oom.is_valid)

        # Timeout kills process group cleanly and marks is_infra_failure=True
        res_to = run_process_group([sys.executable, "-c", "import time; time.sleep(5)"], timeout_sec=1)
        self.assertTrue(res_to.is_infra_failure)
        self.assertEqual(res_to.returncode, -9)

        # Normal exit=0 parses `#print axioms` output
        res_ok = run_process_group(
            [sys.executable, "-c", "print(\"'demo' depends on axioms: [propext, Quot.sound]\")"],
            timeout_sec=10,
        )
        self.assertTrue(res_ok.is_valid)
        self.assertFalse(res_ok.is_infra_failure)
        self.assertEqual(res_ok.axioms["demo"], ["propext", "Quot.sound"])

        # Linux /proc/meminfo readable on Linux
        mem = read_mem_available_gib()
        if Path("/proc/meminfo").exists():
            self.assertIsNotNone(mem)
            self.assertGreater(mem, 0.0)

    def test_cli_preflight_and_audit_repo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            c = root / "Challenge.lean"
            s = root / "Solution.lean"
            c.write_text("import Mathlib\ntheorem demo : 1 = 1 := by sorry\n", encoding="utf-8")
            s.write_text("import Mathlib\ntheorem demo : 1 = 1 := rfl\n", encoding="utf-8")
            self.assertEqual(
                cli_main(["preflight", "--challenge", str(c), "--solution", str(s), "--theorem", "demo", "--strict-tcb"]),
                0,
            )
            self.assertEqual(cli_main(["audit-repo", str(root), "--json"]), 0)


if __name__ == "__main__":
    unittest.main()

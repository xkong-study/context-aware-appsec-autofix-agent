"""Tests for the call graph, impact analysis, triage routing and rollback."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from autofix_agent.callgraph import build_call_graph
from autofix_agent.impact import POSSIBLY_REACHABLE, REACHABLE, UNREACHABLE, analyse
from autofix_agent.models import Finding
from autofix_agent.policy import apply_verification_gates, evaluate_static_gates
from autofix_agent.rollback import GuardedEdit
from autofix_agent.triage import AUTO_FIX, DISMISSED, HUMAN_REVIEW, triage, triage_savings


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "fixtures/vulnerable_app"


def write_repo(files: dict[str, str]) -> Path:
    root = Path(tempfile.mkdtemp(prefix="callgraph-test-"))
    for name, content in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return root


def finding_at(path: str, line: int, rule_id: str = "PY-SUBPROCESS-SHELL-TRUE") -> Finding:
    return Finding(id="t1", rule_id=rule_id, severity="high", path=path, line=line, message="test")


class CallGraphTests(unittest.TestCase):
    def test_reachability_follows_call_edges(self) -> None:
        root = write_repo({"m.py": (
            "def main():\n"
            "    live()\n"
            "def live():\n"
            "    pass\n"
            "def dead():\n"
            "    pass\n"
        )})
        graph = build_call_graph(root)
        reachable = graph.reachable_from_entrypoints()
        self.assertIn("m:live", reachable)
        self.assertNotIn("m:dead", reachable)

    def test_entry_path_is_reported_as_evidence(self) -> None:
        # "Reachable: true" is an assertion; a call chain is something a
        # reviewer can check, so the graph must be able to produce one.
        graph = build_call_graph(FIXTURE)
        paths = graph.paths_to("app:run_diagnostic")
        self.assertTrue(paths, "no call chain produced for a reachable symbol")
        self.assertTrue(any(chain[0] in graph.entrypoints for chain in paths))

    def test_route_decorated_handlers_are_entrypoints(self) -> None:
        # A web handler has no in-repo caller. Without decorator awareness every
        # endpoint in a service would be classified as dead code.
        root = write_repo({"api.py": (
            "app = object()\n"
            "@app.post('/run')\n"
            "def endpoint():\n"
            "    inner()\n"
            "def inner():\n"
            "    pass\n"
        )})
        graph = build_call_graph(root)
        self.assertIn("api:endpoint", graph.entrypoints)
        self.assertIn("api:inner", graph.reachable_from_entrypoints())

    def test_literal_receiver_does_not_fabricate_an_edge(self) -> None:
        # '.'.join(...) must not resolve to a repo function named join, because
        # one invented edge can make dead code look reachable.
        root = write_repo({"m.py": (
            "def join():\n"
            "    pass\n"
            "def main():\n"
            "    return '.'.join(['a'])\n"
        )})
        graph = build_call_graph(root)
        self.assertNotIn("m:join", graph.reachable_from_entrypoints())

    def test_ambiguous_calls_are_recorded_not_guessed(self) -> None:
        root = write_repo({"m.py": (
            "class A:\n"
            "    def handle(self): pass\n"
            "class B:\n"
            "    def handle(self): pass\n"
            "def main(thing):\n"
            "    thing.handle()\n"
        )})
        graph = build_call_graph(root)
        # Two candidates named `handle`, so the resolver must refuse to pick.
        self.assertNotIn("m:A.handle", graph.reachable_from_entrypoints())
        self.assertNotIn("m:B.handle", graph.reachable_from_entrypoints())

    def test_parse_errors_are_surfaced(self) -> None:
        root = write_repo({"broken.py": "def oops(:\n"})
        graph = build_call_graph(root)
        self.assertIn("broken.py", graph.parse_errors)


class ImpactTests(unittest.TestCase):
    def setUp(self) -> None:
        self.graph = build_call_graph(FIXTURE)

    def test_live_code_is_reachable_with_evidence(self) -> None:
        report = analyse(self.graph, finding_at("app.py", 30), FIXTURE)
        self.assertEqual(report.reachability, REACHABLE)
        self.assertTrue(report.entry_paths)
        self.assertTrue(report.test_covered)

    def test_dead_code_is_unreachable(self) -> None:
        report = analyse(self.graph, finding_at("app.py", 39), FIXTURE)
        self.assertEqual(report.reachability, UNREACHABLE)
        self.assertEqual(report.blast_radius, 0)

    def test_non_python_file_is_not_called_dead(self) -> None:
        # A requirements.txt pin has no call-graph position. Reporting that as
        # "unreachable" would dismiss every dependency finding in the repo.
        report = analyse(self.graph, finding_at("requirements.txt", 1), FIXTURE)
        self.assertNotEqual(report.reachability, UNREACHABLE)
        self.assertTrue(any("not analysed" in caveat for caveat in report.caveats))

    def test_ambiguity_makes_a_symbol_possibly_reachable(self) -> None:
        root = write_repo({"m.py": (
            "class A:\n"
            "    def handle(self):\n"
            "        pass\n"
            "class B:\n"
            "    def handle(self):\n"
            "        pass\n"
            "def main(thing):\n"
            "    thing.handle()\n"
        )})
        graph = build_call_graph(root)
        report = analyse(graph, finding_at("m.py", 3), root)
        # An edge the resolver dropped must not become a dismissal.
        self.assertEqual(report.reachability, POSSIBLY_REACHABLE)


class TriageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.graph = build_call_graph(FIXTURE)

    def _verdict(self, path: str, line: int, rule_id: str = "PY-SUBPROCESS-SHELL-TRUE"):
        finding = finding_at(path, line, rule_id)
        return triage(finding, analyse(self.graph, finding, FIXTURE))

    def test_reachable_bounded_finding_is_auto_fixed(self) -> None:
        self.assertEqual(self._verdict("app.py", 30).route, AUTO_FIX)

    def test_unreachable_finding_is_dismissed(self) -> None:
        verdict = self._verdict("app.py", 39)
        self.assertEqual(verdict.route, DISMISSED)
        self.assertTrue(any("no call path" in reason for reason in verdict.reasons))

    def test_never_automated_rule_beats_unreachability(self) -> None:
        # The SQL finding sits in dead code, but dead code gets called again and
        # the defect is real either way. It must be reported, not dismissed.
        verdict = self._verdict("app.py", 45, "PY-SQL-INJECTION")
        self.assertEqual(verdict.route, HUMAN_REVIEW)

    def test_untested_symbol_is_not_auto_fixed(self) -> None:
        # The test gate can only prove a change safe for code the tests run.
        root = write_repo({"m.py": (
            "import subprocess\n"
            "def main():\n"
            "    helper('x')\n"
            "def helper(cmd):\n"
            "    return subprocess.run(cmd, shell=True)\n"
        )})
        graph = build_call_graph(root)
        finding = finding_at("m.py", 5)
        verdict = triage(finding, analyse(graph, finding, root))
        self.assertEqual(verdict.route, HUMAN_REVIEW)
        self.assertTrue(any("no test reaches" in reason for reason in verdict.reasons))

    def test_savings_are_reported_over_the_given_set(self) -> None:
        verdicts = [self._verdict(*args) for args in
                    [("app.py", 30), ("app.py", 39), ("yaml_config.py", 11)]]
        savings = triage_savings(verdicts)
        self.assertEqual(savings["findings"], 3)
        self.assertEqual(savings["manual_review"], 0)
        self.assertEqual(savings["triage_reduction"], 1.0)


class GateTests(unittest.TestCase):
    def test_four_gates_are_reported_by_name(self) -> None:
        report = evaluate_static_gates(
            finding_at("app.py", 30), "--- a/app.py\n+++ b/app.py\n-old\n+new\n", "app.py"
        )
        report = apply_verification_gates(report, {"compile_exit_code": 0, "test_exit_code": 0})
        self.assertEqual([gate.name for gate in report.gates], ["path", "diff", "compile", "test"])
        self.assertTrue(report.passed)

    def test_blocked_path_fails_the_first_gate(self) -> None:
        report = evaluate_static_gates(
            finding_at(".github/workflows/ci.yml", 1), "+x\n", ".github/workflows/ci.yml"
        )
        self.assertFalse(report.passed)
        self.assertEqual(report.failed_gate, "path")

    def test_oversized_patch_fails_the_diff_gate(self) -> None:
        patch = "--- a/app.py\n+++ b/app.py\n" + "".join(f"+line{i}\n" for i in range(200))
        report = evaluate_static_gates(finding_at("app.py", 1), patch, "app.py")
        self.assertFalse(report.passed)
        self.assertEqual(report.failed_gate, "diff")

    def test_failing_tests_fail_the_last_gate(self) -> None:
        report = evaluate_static_gates(
            finding_at("app.py", 30), "--- a/app.py\n+++ b/app.py\n-old\n+new\n", "app.py"
        )
        report = apply_verification_gates(report, {"compile_exit_code": 0, "test_exit_code": 1})
        self.assertFalse(report.passed)
        self.assertEqual(report.failed_gate, "test")


class RollbackTests(unittest.TestCase):
    def test_failed_edit_restores_every_file(self) -> None:
        root = write_repo({"a.py": "original\n"})
        with GuardedEdit(root, "trace") as edit:
            edit.write("a.py", "patched\n")
            edit.write("new.py", "created\n")
            edit.fail("test gate failed")
        self.assertEqual((root / "a.py").read_text(), "original\n")
        self.assertFalse((root / "new.py").exists())
        self.assertTrue(edit.result["rolled_back"])

    def test_successful_edit_is_kept(self) -> None:
        root = write_repo({"a.py": "original\n"})
        with GuardedEdit(root, "trace") as edit:
            edit.write("a.py", "patched\n")
        self.assertEqual((root / "a.py").read_text(), "patched\n")
        self.assertFalse(edit.result["rolled_back"])

    def test_exception_rolls_back_and_still_propagates(self) -> None:
        root = write_repo({"a.py": "original\n"})
        with self.assertRaises(RuntimeError):
            with GuardedEdit(root, "trace") as edit:
                edit.write("a.py", "patched\n")
                raise RuntimeError("verifier crashed")
        # Swallowing the exception would hide a crash behind a clean rollback.
        self.assertEqual((root / "a.py").read_text(), "original\n")

    def test_journal_is_persisted_for_audit(self) -> None:
        root = write_repo({"a.py": "original\n"})
        journal = root / "journal.jsonl"
        with GuardedEdit(root, "trace", journal_path=journal) as edit:
            edit.write("a.py", "patched\n")
            edit.fail("gate failed")
        self.assertTrue(journal.exists())
        self.assertIn("rolled_back", journal.read_text())


if __name__ == "__main__":
    unittest.main()

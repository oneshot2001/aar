"""Section preservation regressions for the KAT divergence report writers."""

import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from pyref import kat, kat_report
from pyref.kat import Audit, _audit_nested_maps


class SectionAwareDivergences(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = subprocess.check_output(
            ["git", "show", "HEAD:pyref/DIVERGENCES.md"],
            cwd=Path(__file__).resolve().parents[1],
        )

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "DIVERGENCES.md"
        self.path.write_bytes(self.original)
        patcher = patch.object(kat_report, "DIVERGENCES_PATH", self.path)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.c1 = {
            "fixture": "kats/c1-example.cbor",
            "check": "digest",
            "location": "$.payload.digest",
            "expected": "expected C1 digest",
            "produced": "produced C1 digest",
            "spec_sentences": ["Recompute the digest."],
            "ambiguity_hypothesis": "C1 example hypothesis.",
        }
        self.c2 = {
            "fixture": "kats/c2-example.cbor",
            "expected": {"result": "conformant"},
            "produced": {"result": "nonconformant"},
            "spec_sentence": "The first failure determines the verdict.",
            "ambiguity_hypothesis": "C2 example hypothesis.",
        }

    def section(self, report, heading):
        match = re.search(rb"(?m)^" + re.escape(heading.encode()) + rb"\r?\n", report)
        self.assertIsNotNone(match, heading)
        start = match.end()
        following = re.search(rb"(?m)^## ", report[start:])
        end = start + following.start() if following else len(report)
        return report[:start], report[start:end], report[end:]

    def assert_outside_unchanged(self, before, after, heading):
        prefix, _, suffix = self.section(before, heading)
        new_prefix, body, new_suffix = self.section(after, heading)
        self.assertEqual((new_prefix, new_suffix), (prefix, suffix))
        self.assertTrue(body.startswith(b"\n"))
        self.assertFalse(body.startswith(b"\n\n"))
        self.assertTrue(body.endswith(b"\n\n" if suffix else b"\n"))
        self.assertFalse(body.endswith(b"\n\n\n" if suffix else b"\n\n"))
        return body

    def test_empty_c1_run_leaves_the_committed_report_byte_identical(self):
        kat_report._write_divergences([])
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_empty_c2_run_leaves_the_committed_report_byte_identical(self):
        kat_report._write_c2_divergences([])
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_populated_c1_then_empty_c1_clears_the_resolved_finding(self):
        kat_report._write_divergences([self.c1])
        body = self.assert_outside_unchanged(self.original, self.path.read_bytes(), "## C1")
        self.assertIn(b"### 1. `kats/c1-example.cbor`", body)
        self.assertIn(b"- Location: `$.payload.digest`", body)
        self.assertNotIn(b"No C1 divergences recorded.", body)
        kat_report._write_divergences([])
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_c2_update_keeps_a_populated_c1_section(self):
        kat_report._write_divergences([self.c1])
        after_c1 = self.path.read_bytes()
        c1_body = self.section(after_c1, "## C1")[1]
        kat_report._write_c2_divergences([self.c2])
        populated = self.path.read_bytes()
        body = self.assert_outside_unchanged(after_c1, populated, "## C2 verdict/reason divergences")
        self.assertIn(b"### 1. `kats/c2-example.cbor`", body)
        self.assertNotIn(b"No verdict, reason-code, class, or determinism divergences recorded.", body)
        self.assertEqual(self.section(populated, "## C1")[1], c1_body)
        kat_report._write_c2_divergences([])
        self.assertEqual(self.section(self.path.read_bytes(), "## C1")[1], c1_body)
        self.assertEqual(self.path.read_bytes(), after_c1)
        self.assertNotIn(b"kats/c2-example.cbor", self.path.read_bytes())

    def test_c1_update_keeps_c2_findings_and_adjudication_history(self):
        kat_report._write_c2_divergences([self.c2])
        after_c2 = self.path.read_bytes()
        kat_report._write_divergences([self.c1])
        self.assert_outside_unchanged(after_c2, self.path.read_bytes(), "## C1")
        kat_report._write_divergences([])
        self.assertEqual(self.path.read_bytes(), after_c2)
        self.assertIn(b"## Adjudication history\n", self.path.read_bytes())

    def test_report_without_the_section_is_refused_and_left_unchanged(self):
        for writer, heading in (
            (kat_report._write_divergences, "## C1"),
            (kat_report._write_c2_divergences, "## C2 verdict/reason divergences"),
        ):
            for label, report in (
                ("old format", b"# C1 divergences\n\nNo divergences recorded.\n"),
                ("missing file", None),
                ("missing heading", self.original.replace(heading.encode() + b"\n", b"")),
                ("inexact heading", self.original.replace(heading.encode() + b"\n", heading.encode() + b" extra\n")),
            ):
                with self.subTest(writer=writer.__name__, report=label):
                    if report is None:
                        self.path.unlink()
                    else:
                        self.path.write_bytes(report)
                    with self.assertRaises(ValueError) as raised:
                        writer([])
                    self.assertIn(str(self.path), str(raised.exception))
                    self.assertIn(heading, str(raised.exception))
                    if report is None:
                        self.assertFalse(self.path.exists())
                    else:
                        self.assertEqual(self.path.read_bytes(), report)

    def test_newline_bearing_fields_cannot_end_a_section(self):
        injection = "\n## injected\r## injected"
        audit = Audit()
        _audit_nested_maps(
            {"key" + injection: {"canonical_bytes": b"example", "digest": bytes(32), "media_type": "text/plain"}},
            "$", audit,
        )
        self.assertIsNotNone(audit.mismatch)
        location = audit.mismatch["path"]
        self.assertIn(injection, location)
        self.c1["location"] = location
        self.c1["check"] += injection
        self.c1["spec_sentences"][0] += injection
        self.c2["spec_sentence"] += injection
        for writer, heading, finding in (
            (kat_report._write_divergences, "## C1", self.c1),
            (kat_report._write_c2_divergences, "## C2 verdict/reason divergences", self.c2),
        ):
            with self.subTest(writer=writer.__name__):
                finding["fixture"] += injection
                finding["ambiguity_hypothesis"] += injection
                finding["expected"] = "expected" + injection
                finding["produced"] = "produced" + injection
                writer([finding])
                body = self.assert_outside_unchanged(self.original, self.path.read_bytes(), heading)
                fields = [finding["fixture"], finding["ambiguity_hypothesis"], finding["expected"], finding["produced"]]
                fields += ([finding["check"], location, finding["spec_sentences"][0]]
                           if heading == "## C1" else [finding["spec_sentence"]])
                for field in fields:
                    self.assertIn(field.replace("\r", "\\r").replace("\n", "\\n").encode(), body)
                self.assertNotIn(b"\r", body)
                self.assertIsNone(re.search(rb"(?m)^## ", body))
                writer([])
                self.assertEqual(self.path.read_bytes(), self.original)

    def test_bytes_outside_the_section_are_preserved(self):
        edited = self.original
        for old, new in (
            (b"# Gate 4 clean-room divergences", b"# Edited report title"),
            (b"Generated by `python -m pyref.kat --slice c2`.", b"Generated by a different command."),
            (b"The standalone", b"Edited entry-point text. The standalone"),
            (b"The 20 Run A", b"Edited adjudication history. The 20 Run A"),
            (b"No open divergences remain.", b"Edited D-73 text; keep this adjudication."),
        ):
            self.assertIn(old, edited)
            edited = edited.replace(old, new)
        edited += b"\n## Later section\n\nKeep this later section.\n"
        # Mix LF and CRLF, including heading lines, to detect newline normalization.
        edited = b"".join(line + (b"\r\n" if index % 2 else b"\n")
                          for index, line in enumerate(edited.splitlines()))
        for writer, heading, finding in (
            (kat_report._write_divergences, "## C1", self.c1),
            (kat_report._write_c2_divergences, "## C2 verdict/reason divergences", self.c2),
        ):
            with self.subTest(writer=writer.__name__):
                self.path.write_bytes(edited)
                writer([finding])
                self.assert_outside_unchanged(edited, self.path.read_bytes(), heading)
                writer([])
                self.assert_outside_unchanged(edited, self.path.read_bytes(), heading)

    def test_code_span_values_use_a_delimiter_longer_than_their_backtick_runs(self):
        self.maxDiff = None
        self.c1.update(fixture="kats/c1```example.cbor", location="$.`key`", expected={"a`b": "``"}, produced="`")
        self.c2.update(fixture="`c2`.cbor", expected={"limits": {"``": "`"}}, produced={"limits": {"``": None}})
        kat_report._write_divergences([self.c1])
        kat_report._write_c2_divergences([self.c2])
        report = self.path.read_bytes()
        self.assertEqual([self.section(report, heading)[1].decode().splitlines() for heading in (
            "## C1", "## C2 verdict/reason divergences",
        )], [[
            "",
            "### 1. ````kats/c1```example.cbor```` — digest",
            "",
            "- Location: `` $.`key` ``",
            '- Expected: ```{"a`b": "``"}```',
            '- Produced: ``"`"``',
            "- Spec sentence(s) relied on:",
            "",
            "  > Recompute the digest.",
            "",
            "- Ambiguity hypothesis: C1 example hypothesis.",
            "",
        ], [
            "",
            "### 1. `` `c2`.cbor ``",
            "",
            '- Expected: ```{"limits": {"``": "`"}}```',
            '- Produced: ```{"limits": {"``": null}}```',
            "- Spec sentence(s) relied on:",
            "",
            "  > First failure wins. No verifier may continue to a later step and substitute its reason for an earlier failure.",
            "",
            "  > The first failure determines the verdict.",
            "",
            "- Ambiguity hypothesis: C2 example hypothesis.",
        ]])

    def test_c2_hypothesis_puts_a_declared_limit_name_in_a_code_span(self):
        path = kat.ROOT / "kats/positive/stateful/d87-retained-superset.bundle.cbor"
        sidecar = json.loads(kat._sidecar_path(path).read_text(encoding="utf-8"))
        self.assertIsInstance(sidecar, dict)
        self.assertEqual(sidecar["name"], "d87-retained-superset")
        self.assertEqual(sidecar["expected_result"], "conformant")
        self.assertIsNone(sidecar["expected_code"])
        declared = self.path.with_name("declared.json")
        declared.write_text(json.dumps({**sidecar, "expected_limits": {"_a`b_": "wrong-value"}}), encoding="utf-8")
        with patch.object(kat, "_c2_fixture_paths", return_value=[path]), \
                patch.object(kat, "_sidecar_path", return_value=declared), \
                patch.object(kat, "C2_RESULTS_PATH", self.path.with_name("results-c2.json")):
            output = kat.run_c2()
        hypothesis = 'Result, code and observations agree. The fixture and pyref disagree on the declared limit ``"_a`b_"``.'
        lines = self.path.read_text(encoding="utf-8").splitlines()
        self.assertEqual([
            [item["ambiguity_hypothesis"] for item in output["divergences"]],
            [line for line in lines if line.startswith("- Ambiguity hypothesis: ")],
        ], [[hypothesis], ["- Ambiguity hypothesis: " + hypothesis]])


class StatefulProperties(unittest.TestCase):
    def test_prior_state_supplied_but_history_phase_not_reached_reads_skipped(self):
        evaluation = SimpleNamespace(report={"stateful_properties": "not_evaluated"})
        self.assertEqual(kat_report._stateful(
            evaluation, {"prior_state": {"prior_emissions": []}},
        ), "skipped")

    def test_other_cells_are_unchanged(self):
        evaluation = SimpleNamespace(report={"stateful_properties": "evaluated"})
        for value in (evaluation, None):
            with self.subTest(evaluation=value):
                self.assertEqual(kat_report._stateful(value, {"prior_state": None}), "not_evaluated")
        arguments = {"prior_state": {"prior_emissions": []}}
        self.assertEqual(kat_report._stateful(evaluation, arguments), "evaluated")
        self.assertEqual(kat_report._stateful(None, arguments), "evaluation_failed")

    def test_committed_c2_results_mark_exactly_the_prior_state_rows_that_stopped_early(self):
        rows = json.loads(kat.C2_RESULTS_PATH.read_text())["fixtures"]
        self.assertEqual(sorted(row["fixture"] for row in rows if row["stateful_properties"] == "skipped"), [
            "kats/negative/stateful/d86-fuzz-m-01770.bundle.cbor",
            "kats/negative/stateful/d86-fuzz-m-01906.bundle.cbor",
            "kats/negative/stateful/d86-fuzz-m-01931.bundle.cbor",
            "kats/negative/stateful/d86-fuzz-m-01946.bundle.cbor",
            "kats/negative/stateful/d86-fuzz-m-01969.bundle.cbor",
            "kats/negative/stateful/d86-fuzz-m-01986.bundle.cbor",
            "kats/negative/stateful/d86-phase-order-with-prior.bundle.cbor",
            "kats/negative/stateful/d87-history-after-key-not-found.bundle.cbor",
            "kats/negative/stateful/d87-history-early-failure.bundle.cbor",
            "kats/negative/stateful/d87-history-independence-dangling-parent.bundle.cbor",
            "kats/negative/stateful/d87-history-independence-equivocation-membership.bundle.cbor",
            "kats/negative/stateful/d87-history-independence-fork.bundle.cbor",
            "kats/relying-party/rp-early-step2-state.cbor",
            "kats/relying-party/rp-early-step3-state.cbor",
        ])
        self.assertEqual(sum(row["stateful_properties"] == "evaluated" for row in rows), 22)

    def test_internal_error_uses_effective_prior_state(self):
        paths = [kat.ROOT / "kats/relying-party" / name for name in (
            "rp-early-step2-state.cbor", "rp-early-step2-alone.cbor",
        )]
        self.assertIsNone(kat._prior_path(paths[0]))
        self.assertIsNotNone(kat._rp_inputs(paths[0])["prior_state"])
        self.assertIsNone(kat._rp_inputs(paths[1])["prior_state"])
        results_path = kat.C2_RESULTS_PATH
        divergences_path = kat_report.DIVERGENCES_PATH
        original_results = results_path.read_bytes()
        original_divergences = divergences_path.read_bytes()
        evaluate = kat.evaluate
        calls = 0

        def fail_second_evaluation(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls % 2 == 0:
                raise RuntimeError("second evaluation failed")
            return evaluate(*args, **kwargs)

        with patch.object(kat, "_c2_fixture_paths", return_value=paths), \
                patch.object(kat, "evaluate", side_effect=fail_second_evaluation), \
                patch.object(kat, "C2_RESULTS_PATH") as results, \
                patch.object(kat_report, "DIVERGENCES_PATH") as divergences:
            divergences.read_bytes.return_value = original_divergences
            output = kat.run_c2()
            self.assertEqual(calls, 4)
            results.write_text.assert_called_once()
            self.assertEqual(json.loads(results.write_text.call_args.args[0]), output)
            divergences.write_bytes.assert_called_once()
            divergence_report = divergences.write_bytes.call_args.args[0]
            self.assertIn(b"internal_error", divergence_report)
            for row in output["fixtures"]:
                self.assertEqual(row["produced_result"], "internal_error")
                self.assertIn(row["fixture"].encode(), divergence_report)
            self.assertEqual(output["fixtures"][0]["stateful_properties"], "evaluation_failed")
            self.assertEqual(output["fixtures"][1]["stateful_properties"], "not_evaluated")
        self.assertEqual(results_path.read_bytes(), original_results)
        self.assertEqual(divergences_path.read_bytes(), original_divergences)


if __name__ == "__main__":
    unittest.main()

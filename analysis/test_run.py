"""Harness routing/report tests; all measurement subprocesses are mocked."""
import contextlib
import copy
import io
import os
import subprocess
import statistics
import tempfile
from pathlib import Path
import unittest
from unittest import mock

import run


class HarnessRunnerTests(unittest.TestCase):
    def v6_record(self, restricted=False):
        cells = run.MS_CELLS if restricted else run.CELLS
        rounds = 6 if restricted else 8
        record = self.restricted_record()
        record.update(schema="mpomr-msmpps-post-setup-evaluation-v6" if restricted else "mpomr-four-arm-post-setup-evaluation-v6",
                      group_size=2, retained_rounds=rounds, retained_runs=rounds * len(cells),
                      warmups_per_cell=1, warmup_cells=list(cells), runs=[], paired_contrasts=[])
        record["cells"] = [dict(cell=name, pre_release_margin_bits=3.5, pre_release_level=2,
                                within_reserved_capacity=True) for name in cells]
        record["schedule"] = [[cells[(r + p) % len(cells)] for p in range(len(cells))] for r in range(rounds)]
        times = dict(zip(run.CELLS, ([100, 200, 400, 800, 1000, 1200, 1600, 2000],
                                    [40, 50, 50, 100, 100, 100, 100, 100],
                                    [25, 50, 100, 100, 100, 100, 100, 100],
                                    [10, 20, 25, 50, 50, 50, 50, 50])))
        for r, order in enumerate(record["schedule"]):
            for p, cell in enumerate(order):
                trial = copy.deepcopy(run.load_json(run.PAPER / "retrieval/k2.json")["runs"][0])
                trial.update(cell=cell, round=r+1, position=p+1, pipeline_wall_ns=times[cell][r]*10,
                             range_ns=times[cell][r]*5, release_ns=30, release_shares=2,
                             endpoint_keygen_ns=2, share_generation_ns=[r+1, 9-r],
                             share_generation_max_ns=max(r+1, 9-r), share_generation_sum_ns=10,
                             combine_ns=3, endpoint_decrypt_decode_ns=4, release_request_bytes=600,
                             release_share_frame_bytes=[200, 300], release_share_frame_bytes_total=500,
                             endpoint_download_bytes=400)
                record["runs"].append(trial)
        for name, (reference, candidate) in run.CONTRASTS.items():
            if reference in cells and candidate in cells:
                ratio = statistics.median([times[reference][r] / times[candidate][r] for r in range(rounds)])
                record["paired_contrasts"].append(dict(name=name, baseline_cell=reference, comparison_cell=candidate,
                                                       pairs=rounds, stage="range_ns", stage_ratio_median=ratio,
                                                       pipeline_ratio_median=ratio))
        return record

    def test_v6_report_contrasts_accounting_and_schema(self):
        for restricted in (False, True):
            record = self.v6_record(restricted)
            with mock.patch.object(run, "load_json", return_value=record):
                row = run.retrieval_row(run.OUTPUT, 2)
            self.assertEqual(tuple(row["cells"]), run.MS_CELLS if restricted else run.CELLS)
            self.assertIn("D8(s)", run.retrieval_header(row))
            self.assertEqual(run.format_retrieval_row(row).count("-"), 6 if restricted else 0)
            if not restricted:
                self.assertEqual(list(row["contrasts"].values()), [9, 2, 2, 9, 18])
                for cell in row["cells"].values():
                    self.assertEqual(cell["median_share_generation_ns"], [4.5, 5.5])
                    self.assertEqual(cell["median_share_generation_max_ns"], 7)
                    self.assertEqual(cell["median_share_generation_sum_ns"], 10)
                    self.assertEqual(cell["median_release_share_frame_bytes"], [200, 300])
                    self.assertEqual(cell["median_release_share_frame_bytes_total"], 500)
                    self.assertEqual(cell["median_endpoint_keygen_ns"], 2)
                    self.assertEqual(cell["median_combine_ns"], 3)
                    self.assertEqual(cell["median_endpoint_decrypt_decode_ns"], 4)
                    self.assertEqual(cell["median_release_request_bytes"], 600)
                    self.assertEqual(cell["median_endpoint_download_bytes"], 400)
        mutations = [
            lambda r: r.update(schema="mpomr-three-arm-post-setup-evaluation-v5"),
            lambda r: r["runs"].pop(),
            lambda r: r["runs"][0].update(position=2),
            lambda r: r["runs"][0].update(share_generation_sum_ns=11),
            lambda r: r["runs"][0].pop("endpoint_download_bytes"),
            lambda r: r["runs"][0].update(release_share_frame_bytes=[200]),
            lambda r: r["paired_contrasts"][0].update(pipeline_ratio_median=8.888888),
            lambda r: r["paired_contrasts"].pop(),
        ]
        for mutate in mutations:
            record = self.v6_record()
            mutate(record)
            with mock.patch.object(run, "load_json", return_value=record), self.assertRaises(ValueError):
                run.retrieval_row(run.OUTPUT, 2)

    def test_paper_report(self):
        report = run.build_report(run.PAPER, run.GROUPS, "retained")
        self.assertEqual(report["status"], "pass")
        self.assertEqual(report["groups"], [2, 4, 8, 16, 32])
        for row in report["retrieval"]:
            self.assertEqual(tuple(row["cells"]), run.V5_CELLS)
            self.assertIn("direct_speedup", row)
            self.assertNotIn("-", run.format_retrieval_row(row))

    def restricted_record(self):
        record = copy.deepcopy(run.load_json(run.PAPER / "retrieval/k2.json"))
        record["schema"] = "mpomr-msmpps-post-setup-evaluation-v5"
        record["group_size"] = 1
        record["cells"] = record["cells"][1:]
        record["runs"] = [item for item in record["runs"] if item["cell"] != run.CELLS[0]]
        record["paired_contrasts"] = [item for item in record["paired_contrasts"] if item["name"] == "parallel-range"]
        return record

    def test_msmpps_report_and_missing_arm_validation(self):
        record = self.restricted_record()
        with mock.patch.object(run, "load_json", return_value=record):
            row = run.retrieval_row(run.OUTPUT, 1)
        self.assertEqual(tuple(row["cells"]), run.MS_CELLS)
        self.assertNotIn("direct_speedup", row)
        self.assertEqual(run.format_retrieval_row(row).count("-"), 2)
        record["schema"] = "mpomr-three-arm-post-setup-evaluation-v5"
        with mock.patch.object(run, "load_json", return_value=record), self.assertRaises(ValueError):
            run.retrieval_row(run.OUTPUT, 1)
        record = self.restricted_record()
        record["runs"][0]["correct"] = False
        with mock.patch.object(run, "load_json", return_value=record), self.assertRaises(ValueError):
            run.retrieval_row(run.OUTPUT, 1)

    def test_parser_restrictions(self):
        valid = ["setup --group 1 --replicate 6", "retrieval --group 1",
                 "scaling --group 2 --board 14", "scaling --group 32 --board 15",
                 "scaling --group 32 --capacity 25"]
        for command in valid:
            with self.subTest(command=command), mock.patch("sys.argv", ["run.py"] + command.split()):
                run.parse_args()
        invalid = ["group --group 1", "affine --group 1", "scaling --group 1 --board 14",
                   "scaling --group 4 --capacity 25", "scaling --group 2",
                   "scaling --group 2 --board 14 --capacity 25", "scaling --group 2 --board 16"]
        for command in invalid:
            with self.subTest(command=command), mock.patch("sys.argv", ["run.py"] + command.split()), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                run.parse_args()

    def test_scaling_dispatch(self):
        directory = run.OUTPUT / "unit-test-no-files"
        for group in (2, 32):
            for option, value, variant in (("board", 14, "board14"), ("board", 15, "board15"), ("capacity", 25, "capacity25")):
                with self.subTest(group=group, variant=variant), contextlib.redirect_stdout(io.StringIO()), \
                     mock.patch("sys.argv", ["run.py", "scaling", "--group", str(group), f"--{option}", str(value)]), \
                     mock.patch.object(run, "new_output", return_value=directory) as output, \
                     mock.patch.object(run, "run_retrieval") as retrieval, \
                     mock.patch.object(run, "retrieval_row", return_value={}), \
                     mock.patch.object(run, "save_json"), mock.patch.object(run, "print_retrieval"):
                    run.main()
                    output.assert_called_once_with(f"scaling-k{group}-{variant}")
                    retrieval.assert_called_once_with(group, directory, variant)

    def test_subprocess_configuration(self):
        directory = run.OUTPUT / "unit-test-no-files"
        for group, variant in ((1, ""), (2, "board14"), (32, "board15"), (32, "capacity25"), (2, "")):
            with self.subTest(group=group, variant=variant), contextlib.redirect_stdout(io.StringIO()), \
                 mock.patch.object(run, "go_test") as go_test, \
                 mock.patch.object(run, "load_json", return_value={"runs": [], "cells": [], "target_records": 50}), \
                 mock.patch.object(run, "save_json"):
                run.run_retrieval(group, directory, variant)
                name, env, timeout = go_test.call_args.args
                self.assertEqual(name, "TestRetrievalRun")
                self.assertEqual(env["MPOMR_RETRIEVAL_VARIANT"], variant)
                self.assertEqual(env["MPOMR_THREE_ARM_POST_SETUP_GROUP_SIZE_V5"], str(group))
                self.assertEqual(env["MPOMR_THREE_ARM_POST_SETUP_OUTPUT_V5"], str(directory / f"retrieval/k{group}.json"))
                self.assertEqual(timeout, "8h")
        with contextlib.redirect_stdout(io.StringIO()), mock.patch.object(run, "go_test") as go_test, \
             mock.patch.object(run, "load_json", return_value={}), mock.patch.object(run, "save_json"):
            run.run_setup(1, 3, directory)
            self.assertEqual(go_test.call_args.args[1]["MPOMR_SETUP_GROUP_SIZE"], "1")
            self.assertEqual(go_test.call_args.args[1]["MPOMR_SETUP_OUTPUT"], str(directory / "setup/k1-r03.json"))

    def test_catalog_and_margin_gate(self):
        for value, expected in (("", "cert40s"), ("cert40", "cert40"), ("cert40q", "cert40q"), ("cert40s", "cert40s"), ("cert40d", "cert40d"), ("cert40m", "cert40m"), ("published", "published")):
            with mock.patch.dict(os.environ, {"MPOMR_PARAMETER_CATALOG": value}), mock.patch.object(run.subprocess, "run") as process:
                run.go_test("TestMetadataOnly", {}, "1m")
                self.assertEqual(process.call_args.kwargs["env"]["MPOMR_PARAMETER_CATALOG"], expected)
        with mock.patch.dict(os.environ, {"MPOMR_PARAMETER_CATALOG": "typo"}), self.assertRaises(ValueError):
            run.parameter_catalog()
        cell = {"cell": "msmpps-w1", "pre_release_margin_bits": 1.5, "pre_release_level": 2, "within_reserved_capacity": True}
        run.check_margin(cell)
        cell["within_reserved_capacity"] = False
        with self.assertRaisesRegex(ValueError, "exceeds reserved capacity"):
            run.check_margin(cell)
        with mock.patch.object(run, "go_test"), mock.patch.object(run, "load_json", return_value={"cells": [cell]}), mock.patch.object(run, "save_json") as save, contextlib.redirect_stdout(io.StringIO()), self.assertRaises(ValueError):
            run.run_retrieval(2, run.OUTPUT)
        save.assert_not_called()

    def test_cert40q_command_dispatch(self):
        directory = run.OUTPUT / "unit-test-no-files"
        commands = [
            ("smoke --group 2", "run_smoke", (2, directory, "both", "")),
            ("retrieval --group 2", "run_retrieval", (2, directory)),
            ("setup --group 2 --replicate 1", "run_setup", (2, 1, directory)),
            ("group --group 2", "run_group", (2, directory)),
            ("scaling --group 2 --board 14", "run_retrieval", (2, directory, "board14")),
            ("scaling --group 2 --board 15", "run_retrieval", (2, directory, "board15")),
            ("scaling --group 2 --capacity 25", "run_retrieval", (2, directory, "capacity25")),
        ]
        for command, handler, expected in commands:
            with self.subTest(command=command), contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.dict(os.environ, {"MPOMR_PARAMETER_CATALOG": "cert40q"}))
                stack.enter_context(mock.patch("sys.argv", ["run.py"] + command.split()))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                stack.enter_context(mock.patch.object(run, "new_output", return_value=directory))
                measurement = stack.enter_context(mock.patch.object(run, handler))
                for name in ("setup_row", "retrieval_row", "build_report"):
                    stack.enter_context(mock.patch.object(run, name, return_value={}))
                for name in ("print_setup", "print_retrieval"):
                    stack.enter_context(mock.patch.object(run, name))
                save_json = stack.enter_context(mock.patch.object(run, "save_json"))
                save_report = stack.enter_context(mock.patch.object(run, "save_report", return_value=""))
                run.main()
                measurement.assert_called_once_with(*expected)
                if command.startswith("scaling"):
                    self.assertEqual(save_json.call_args.args[1]["provenance"]["parameter_catalog"], "cert40q")
                elif command.startswith("group"):
                    self.assertEqual(save_report.call_args.args[0]["provenance"]["parameter_catalog"], "cert40q")

    def test_new_report_keeps_margins(self):
        record = self.restricted_record()
        record["provenance"]["parameter_catalog"] = "cert40"
        for cell in record["cells"]:
            cell.update(pre_release_margin_bits=3.0, pre_release_level=2, within_reserved_capacity=True)
        with mock.patch.object(run, "load_json", return_value=record):
            row = run.retrieval_row(run.OUTPUT, 1)
            self.assertEqual(row["cells"]["msmpps-w1"]["pre_release_margin_bits"], 3.0)
            record["cells"][0]["within_reserved_capacity"] = False
            with self.assertRaisesRegex(ValueError, "exceeds reserved capacity"):
                run.retrieval_row(run.OUTPUT, 1)

    def test_per_run_residual_summary(self):
        records = [run.load_json(run.PAPER / "retrieval/k2.json"), self.restricted_record(),
                   self.v6_record(), self.v6_record(restricted=True)]
        gaps = [0, 1, 10, 15, 2, 30, 4, 5]
        for record in records:
            names = [cell["cell"] for cell in record["cells"]]
            for trial in record["runs"]:
                index = trial["round"] - 1
                offset = names.index(trial["cell"])
                trial["residual"] = dict(log2_max_abs=100 + index * 100 + gaps[index],
                                         log2_rms=100 + index * 100, log2_capacity=1000, log2_available=999,
                                         margin_bits=20 - index + offset, level=2, coefficients=16)
            with mock.patch.object(run, "load_json", return_value=record):
                row = run.retrieval_row(run.OUTPUT, record["group_size"])
            for offset, cell in enumerate(row["cells"].values()):
                self.assertEqual(cell["residual"], {
                    "min_margin_bits": 21 - cell["runs"] + offset,
                    "median_log2_max_abs_minus_log2_rms": statistics.median(gaps[:cell["runs"]]),
                })
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                run.print_retrieval(row)
            report = run.build_report(run.PAPER, run.GROUPS, "retained")
            report["retrieval"] = [row]
            for line in run.format_residual_lines(row):
                self.assertIn(line, printed.getvalue())
                self.assertIn(line, run.format_report(report))

    def test_residual_absence_and_zero(self):
        record = self.restricted_record()
        with mock.patch.object(run, "load_json", return_value=record):
            self.assertEqual(run.format_residual_lines(run.retrieval_row(run.OUTPUT, 1)), [])
            for trial in record["runs"]:
                trial["residual"] = dict(log2_max_abs=None, log2_rms=None, log2_capacity=8,
                                         log2_available=7, margin_bits=None, level=2, coefficients=16)
            row = run.retrieval_row(run.OUTPUT, 1)
            for cell in row["cells"].values():
                self.assertEqual(cell["residual"], {"min_margin_bits": None,
                                                  "median_log2_max_abs_minus_log2_rms": None})
            self.assertIn("unbounded", run.format_residual_lines(row)[0])
            self.assertIn("undefined", run.format_residual_lines(row)[0])
            record["runs"][0].pop("residual")
            with self.assertRaisesRegex(ValueError, "missing per-run residual"):
                run.retrieval_row(run.OUTPUT, 1)

    def test_smoke_parser_and_dispatch(self):
        for group in (1, 2, 4, 8, 16, 32):
            with mock.patch("sys.argv", ["run.py", "smoke", "--group", str(group)]):
                args = run.parse_args()
                self.assertEqual(args.mode, "msmpps" if group == 1 else "both")
        for command in ("smoke --group 1 --mode direct", "smoke --group 4 --scaling board14", "smoke --scaling board15 --mode both"):
            with mock.patch("sys.argv", ["run.py"] + command.split()), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                run.parse_args()
        directory = run.OUTPUT / "mock-smoke"
        for variant in ("board14", "board15", "capacity25"):
            with mock.patch("sys.argv", ["run.py", "smoke", "--group", "32", "--scaling", variant]), mock.patch.object(run, "new_output", return_value=directory), mock.patch.object(run, "run_smoke") as smoke, contextlib.redirect_stdout(io.StringIO()):
                run.main()
                smoke.assert_called_once_with(32, directory, "msmpps", variant)

    def test_smoke_pass_and_failure_json(self):
        for passed in (True, False):
            with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()) as printed:
                root = Path(directory)
                cell = {"cell": "direct-mpps-w1", "status": "pass", "correct": True,
                        "pre_release_margin_bits": 2.5, "pre_release_level": 2, "within_reserved_capacity": passed}
                run.save_json(root / "smoke.json", {"status": "pass", "cells": [dict(cell, cell=name) for name in run.CELLS[:2]]})
                with mock.patch.object(run, "go_test") as go_test:
                    if passed:
                        run.run_smoke(2, root, "direct")
                    else:
                        with self.assertRaisesRegex(RuntimeError, "smoke failed"):
                            run.run_smoke(2, root, "direct")
                    self.assertEqual(go_test.call_args.args[0], "TestSmokeRun")
                self.assertIn("PASS" if passed else "FAIL", printed.getvalue())
                self.assertEqual(run.load_json(root / "smoke.json")["status"], "pass" if passed else "fail")
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(run, "go_test", side_effect=subprocess.CalledProcessError(1, "go")), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(RuntimeError):
                run.run_smoke(2, Path(directory), "both")
            self.assertEqual([c["cell"] for c in run.load_json(Path(directory) / "smoke.json")["cells"]], list(run.CELLS))

    def test_smoke_four_cells_and_missing_cell(self):
        cells = [dict(cell=name, status="pass", correct=True, pre_release_margin_bits=2.5,
                      pre_release_level=2, within_reserved_capacity=True,
                      residual=dict(log2_max_abs=10, log2_rms=8, log2_capacity=13, log2_available=12.5,
                                    margin_bits=2.5, level=2, coefficients=16)) for name in run.CELLS]
        for count in (4, 3):
            with tempfile.TemporaryDirectory() as directory, mock.patch.object(run, "go_test"), contextlib.redirect_stdout(io.StringIO()) as printed:
                root = Path(directory)
                run.save_json(root / "smoke.json", dict(status="pass", cells=cells[:count]))
                if count == 4:
                    run.run_smoke(2, root, "both")
                    self.assertEqual(printed.getvalue().count("margin=2.50 bits"), 4)
                    self.assertEqual(printed.getvalue().count("log2_max_abs=10.00 log2_rms=8.00"), 4)
                    self.assertEqual(run.load_json(root / "smoke.json")["cells"], cells)
                else:
                    with self.assertRaisesRegex(RuntimeError, "smoke failed"):
                        run.run_smoke(2, root, "both")


if __name__ == "__main__":
    unittest.main()

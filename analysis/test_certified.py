"""Fast consistency check against the bundled certified default table; no boards."""
import gzip
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from fractions import Fraction

ROOT = Path(__file__).resolve().parents[1]


class CertifiedPresetTests(unittest.TestCase):
    def test_go_presets_equal_certified_default(self):
        with gzip.open(ROOT / "analysis/certified/rigorous_results.json.gz", "rt") as handle:
            certificate = json.load(handle)
        validation = ROOT / "output/validation"
        for directory in (validation, validation / "go-cache", validation / "tmp"):
            directory.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ, GOMAXPROCS="2", GOMEMLIMIT="2GiB", GOFLAGS="-p=2",
                   GOCACHE=str(validation / "go-cache"), GOTMPDIR=str(validation / "tmp"),
                   TMPDIR=str(validation / "tmp"))
        with tempfile.TemporaryDirectory(dir=validation) as temporary:
            path = Path(temporary) / "params.json"
            env["MPOMR_CERT40_DUMP_PATH"] = str(path)
            subprocess.run(["go", "test", "./groupomr", "-run", "^TestCert40Dump$", "-count=1"],
                           cwd=ROOT, env=env, check=True, capture_output=True, text=True)
            presets = json.loads(path.read_text())
        def key(row):
            return row["mode"], row["k"], row["M"], row["T"]
        defaults = {key(row): row for row in certificate["rows"]}
        self.assertEqual(len(defaults), 17)
        self.assertEqual(len(presets), 17)
        actual = {( "D" if p["Mode"] == "MPPS" else "MS", p["PartyNum"],
                    p["NumTransactions"], p["NumPertinent"]): p for p in presets}
        self.assertEqual(actual.keys(), defaults.keys())
        for identity, row in defaults.items():
            with self.subTest(identity=identity):
                p, selected = actual[identity], row["selected"]
                self.assertEqual((p["DetectionZeroRange"], p["Ell"]), (selected["rho"], selected["ell"]))
                self.assertEqual((p["N"], p["H"], p["PlainMod"], p["SignalPlainMod"]),
                                 (row["n"], row["h"], row["q"], row["qprime"]))
                self.assertIn("cert40", p["Name"])
                self.assertLessEqual(Fraction(selected["target"]["hi"]), Fraction(1, 2**41))
                self.assertLessEqual(Fraction(selected["cross_exact"]), Fraction(1, 2**41))
                variants = [next(r for r in certificate[v]["rows"] if key(r) == identity) for v in ("W", "NA")]
                winner = min(zip(("W", "NA"), variants), key=lambda v: (v[1]["selected"]["factors"], v[0] != "NA"))
                self.assertEqual(row["variant"], winner[0])
                self.assertEqual(selected, winner[1]["selected"])


if __name__ == "__main__":
    unittest.main()

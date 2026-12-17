"""Port vs node-tar's original [CHECKPATH] text on Node v16.6.0 path.js (vm, inert strings)."""
import csv
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))
from node_tar_path_model.checkpath import Env, check_path  # noqa: E402


class ReadEntryNormPath(unittest.TestCase):
    # Expected value from lib/read-entry.js:50 (v6.1.8) `normPath(header.path)` and
    # lib/normalize-windows-path.js (win32: \ -> /); no root is stripped from 'x:..\y\z'
    # at v6.1.8 because win32.isAbsolute('x:../y/z') is false.
    def test_win32_618_entry_path_is_normalized(self):
        r = check_path("6.1.8", Env("win32", "D:\\safety\\land"), "x:..\\y\\z")
        self.assertEqual(r["entry_path"], "x:../y/z")

    def test_posix_618_entry_path_is_raw(self):
        r = check_path("6.1.8", Env("posix", "/srv/out"), "\\../x")
        self.assertEqual((r["stripped_root"], r["entry_path"]), ("\\", "../x"))


class OracleValidation(unittest.TestCase):
    """A broken oracle output must FAIL and must not produce a summary."""

    def setUp(self):
        import differential
        self.d = differential
        self.base = list(differential.cases())
        self.req = differential.requests(self.base)

    def fake(self, n=None, ids=None):
        n = len(self.req) if n is None else n
        ids = list(range(n)) if ids is None else ids
        return [{"id": i, "ret": True, "warns": [], "entry_path": "x", "absolute": "/x"} for i in ids]

    def assert_fails_without_summary(self, oracle):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(self.d.OracleError):
                self.d.main(d, oracle=oracle)
            self.assertFalse((Path(d) / "differential_summary.csv").exists())
            self.assertFalse((Path(d) / "differential_mismatches.csv").exists())

    def test_empty_output_fails(self):
        self.assert_fails_without_summary(lambda req: [])

    def test_truncated_output_fails(self):
        self.assert_fails_without_summary(lambda req: self.fake(len(req) - 1))

    def test_extra_output_fails(self):
        self.assert_fails_without_summary(lambda req: self.fake(len(req) + 1))

    def test_reordered_output_fails(self):
        ids = list(range(len(self.req)))
        ids[0], ids[1] = ids[1], ids[0]
        self.assert_fails_without_summary(lambda req: self.fake(ids=ids))

    def test_non_list_output_fails(self):
        self.assert_fails_without_summary(lambda req: {"ok": True})

    def test_partial_coverage_fails(self):
        # drop every 6.1.9/win32 request: validation passes, coverage must not
        base, req = self.base, [r for r in self.req if not (r["version"] == "6.1.9" and r["platform"] == "win32")]
        for i, r in enumerate(req):
            r["id"] = i
        with self.assertRaises(self.d.OracleError):
            self.d.compare(base, req, self.fake(len(req)))

    def test_expected_combos(self):
        exp = self.d.expected_combos(self.base)
        self.assertEqual(sum(1 for k in exp if k[2] == "readentry"), 8)
        self.assertEqual(sum(1 for k in exp if k[2] == "raw"), 4)
        per = {p: sum(1 for c in self.base if c["platform"] == p) for p in ("posix", "win32")}
        for (v, p, kind), n in exp.items():
            self.assertEqual(n, per[p])


@unittest.skipUnless(shutil.which("node"), "node not available")
class Differential(unittest.TestCase):
    def test_port_matches_original_with_readentry(self):
        import differential
        base = list(differential.cases())
        exp = differential.expected_combos(base)
        with tempfile.TemporaryDirectory() as d:
            differential.main(d)
            with open(Path(d) / "differential_summary.csv", newline="") as fh:
                rows = list(csv.DictReader(fh))
        got = {(r["version"], r["platform"], r["entry_path_input"]): r for r in rows}
        self.assertEqual(set(got), set(exp))
        for k, r in got.items():
            self.assertEqual(int(r["cases"]), exp[k], k)
            if k[2] == "readentry":
                self.assertEqual(r["mismatch_cases"], "0", r)
        self.assertEqual(got[("6.1.8", "win32", "raw")]["mismatch_cases"], "13")


if __name__ == "__main__":
    unittest.main()

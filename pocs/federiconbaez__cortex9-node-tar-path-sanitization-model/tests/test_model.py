import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from node_tar_path_model import nodepath as P  # noqa: E402
from node_tar_path_model.checkpath import (VERSIONS, Env, check_path,  # noqa: E402
                                           outcome, strip_absolute_path, wc_encode)
from node_tar_path_model.scenario import corpus, load, run  # noqa: E402

# Vectors copied from node-tar test/strip-absolute-path.js (1f036ca, 875a37e).
BASIC = {
    "/": ("/", ""),
    "////": ("////", ""),
    "c:///a/b/c": ("c:///", "a/b/c"),
    "\\\\foo\\bar\\baz": ("\\\\foo\\bar\\", "baz"),
    "//foo//bar//baz": ("//", "foo//bar//baz"),
    "c:\\c:\\c:\\c:\\\\d:\\e/f/g": ("c:\\c:\\c:\\c:\\\\d:\\", "e/f/g"),
}
DRIVE_LOCAL = {
    "c:..\\system\\explorer.exe": ("c:", "..\\system\\explorer.exe"),
    "d:..\\..\\unsafe\\land": ("d:", "..\\..\\unsafe\\land"),
    "c:foo": ("c:", "foo"),
    "D:mark": ("D:", "mark"),
    "//?/X:/y/z": ("//?/X:/", "y/z"),
    "\\\\?\\X:\\y\\z": ("\\\\?\\X:\\", "y\\z"),
}


class NodePathPort(unittest.TestCase):
    """Vectors from Node v16.6.0 test/parallel (resolve, isabsolute, parse-format)."""

    def test_win32_resolve(self):
        cases = [
            (("c:/blah\\blah", "d:/games", "c:../a"), "c:\\blah\\a"),
            (("c:/ignore", "d:\\a/b\\c/d", "\\e.exe"), "d:\\e.exe"),
            (("c:/ignore", "c:/some/file"), "c:\\some\\file"),
            (("d:/ignore", "d:some/dir//"), "d:\\ignore\\some\\dir"),
            (("//server/share", "..", "relative\\"), "\\\\server\\share\\relative"),
            (("c:/", "//"), "c:\\"),
            (("c:/", "//dir"), "c:\\dir"),
            (("c:/", "//server/share"), "\\\\server\\share\\"),
            (("c:/", "//server//share"), "\\\\server\\share\\"),
            (("c:/", "///some//dir"), "c:\\some\\dir"),
            (("C:\\foo\\tmp.3\\", "..\\tmp.3\\cycles\\root.js"), "C:\\foo\\tmp.3\\cycles\\root.js"),
            ((".",), "D:\\model"),  # Node: process.cwd(); here the explicit stand-in
        ]
        for args, want in cases:
            self.assertEqual(P.win32_resolve(*args, process_cwd="D:\\model"), want, args)

    def test_posix_resolve(self):
        cases = [
            (("/var/lib", "../", "file/"), "/var/file"),
            (("/var/lib", "/../", "file/"), "/file"),
            (("a/b/c/", "../../.."), "/model"),
            ((".",), "/model"),
            (("/some/dir", ".", "/absolute/"), "/absolute"),
            (("/foo/tmp.3/", "../tmp.3/cycles/root.js"), "/foo/tmp.3/cycles/root.js"),
        ]
        for args, want in cases:
            self.assertEqual(P.posix_resolve(*args, process_cwd="/model"), want, args)

    def test_is_absolute(self):
        t = ["/", "//", "//server", "//server/file", "\\\\server\\file", "\\\\server", "\\\\",
             "c:\\", "c:/", "c://", "C:/Users/", "C:\\Users\\"]
        f = ["c", "c:", "C:cwd/another", "C:cwd\\another", "directory/directory",
             "directory\\directory"]
        for p in t:
            self.assertTrue(P.win32_is_absolute(p), p)
        for p in f:
            self.assertFalse(P.win32_is_absolute(p), p)
        self.assertTrue(P.posix_is_absolute("/home/foo/.."))
        self.assertFalse(P.posix_is_absolute("./baz"))

    def test_win32_parse_root(self):
        cases = [
            ("C:\\path\\dir\\index.html", "C:\\"), ("another_path\\DIR\\1", ""), ("\\", "\\"),
            ("\\foo\\C:", "\\"), ("file", ""), ("file:stream", ""), (".\\file", ""), ("C:", "C:"),
            ("C:.", "C:"), ("C:..", "C:"), ("C:abc", "C:"), ("C:\\", "C:\\"), ("C:\\abc", "C:\\"),
            ("", ""), ("\\\\server\\share\\file_path", "\\\\server\\share\\"),
            ("\\\\teela\\admin$\\system32", "\\\\teela\\admin$\\"),
            ("\\\\?\\UNC\\server\\share", "\\\\?\\UNC\\"), ("/foo/bar", "/"),
        ]
        for p, want in cases:
            self.assertEqual(P.win32_parse_root(p), want, p)


class StripAbsolutePath(unittest.TestCase):
    def test_basic_vectors_after_1f036ca(self):
        for v in ("6.1.1", "6.1.8", "6.1.9"):
            for p, want in BASIC.items():
                self.assertEqual(strip_absolute_path(v, p), want, (v, p))

    def test_drive_local_vectors_875a37e(self):
        for p, want in DRIVE_LOCAL.items():
            self.assertEqual(strip_absolute_path("6.1.9", p), want, p)

    def test_drive_local_not_stripped_before_875a37e(self):
        # c:foo is not absolute, so the 6.1.8 loop never runs on it.
        self.assertEqual(strip_absolute_path("6.1.8", "c:foo"), ("", "c:foo"))
        self.assertEqual(strip_absolute_path("6.1.8", "//?/X:/y/z"), ("//", "?/X:/y/z"))

    def test_single_pass_before_1f036ca(self):
        self.assertEqual(strip_absolute_path("6.1.0", "////etc/passwd"), ("/", "///etc/passwd"))

    def test_result_never_absolute_after_fix(self):
        for platform, path, _ in corpus():
            for v in ("6.1.1", "6.1.8", "6.1.9"):
                _, rest = strip_absolute_path(v, path)
                self.assertFalse(P.win32_is_absolute(rest), (v, path))
            _, rest = strip_absolute_path("6.1.9", path)
            self.assertEqual(P.win32_parse_root(rest), "", path)


class Fixtures(unittest.TestCase):
    def test_hand_derived_expectations(self):
        exp = json.loads((ROOT / "fixtures/expected.json").read_text())
        files = sorted((ROOT / "fixtures/scenarios").glob("*.json"))
        self.assertEqual(len(files), len(exp) - 1)
        for f in files:
            sc = load(f)
            e = exp[sc["name"]]
            rows = run(sc)
            self.assertEqual(len(rows), len(e), sc["name"])
            for r in rows:
                k = r["path"] if r["path"] in e else f"{r['path']}|{r['type']}"
                got = [[r["versions"][v]["outcome"], r["versions"][v]["stripped_root"]] for v in VERSIONS]
                self.assertEqual(got, e[k], (sc["name"], k))

    def test_cve_2021_32804_absolute_kept_raw(self):
        r = check_path("6.1.0", Env("posix", "/srv/out"), "////etc/passwd")
        self.assertEqual(r["absolute"], "///etc/passwd")

    def test_cve_2021_37713_resolves_to_other_drive(self):
        r = check_path("6.1.8", Env("win32", "D:\\safety\\land"), "C:../x/y/z")
        self.assertEqual(r["absolute"], "C:/x/y/z")
        self.assertEqual(r["stripped_root"], "")


class Properties(unittest.TestCase):
    def test_v619_never_writes_outside_on_corpus(self):
        for platform, path, res in corpus():
            self.assertNotEqual(res["6.1.9"], "WRITE_OUTSIDE", (platform, path))

    def test_older_versions_do_write_outside_somewhere(self):
        seen = {v: 0 for v in VERSIONS}
        for _, _, res in corpus():
            for v in VERSIONS:
                seen[v] += res[v] == "WRITE_OUTSIDE"
        self.assertGreater(seen["6.1.0"], 0)
        self.assertGreater(seen["6.1.8"], 0)
        self.assertEqual(seen["6.1.9"], 0)

    def test_escape_check_is_reached_only_on_posix_corpus(self):
        # On win32 the drive-dotdot test rejects first; on POSIX it does not run.
        hits = {(p, res["6.1.9"]) for p, _, res in corpus() if res["6.1.9"] == "REJECT_ESCAPED"}
        self.assertEqual({p for p, _ in hits}, {"posix"})

    def test_wc_encode(self):
        self.assertEqual(wc_encode("a:b?"), "a\uf03ab\uf03f")

    def test_no_filesystem_access(self):
        before = sorted(os.listdir(ROOT))
        for _ in corpus():
            pass
        self.assertEqual(sorted(os.listdir(ROOT)), before)


class Cli(unittest.TestCase):
    def test_check(self):
        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
        out = subprocess.run([sys.executable, "-m", "node_tar_path_model", "check", "--version",
                              "6.1.0", "////etc/passwd"], capture_output=True, text=True,
                             env=env, check=True).stdout
        self.assertEqual(json.loads(out)["outcome"], "WRITE_OUTSIDE")


if __name__ == "__main__":
    unittest.main()

"""Scenario fixtures and the generated corpus."""
import json
from pathlib import Path

from .checkpath import VERSIONS, Env, check_path, outcome


def load(p) -> dict:
    return json.loads(Path(p).read_text())


def env_of(sc: dict) -> Env:
    return Env(sc["platform"], sc["cwd"], sc.get("process_cwd"), sc.get("drive_cwds"))


def run(sc: dict) -> list:
    env = env_of(sc)
    rows = []
    for e in sc["entries"]:
        per = {}
        for v in VERSIONS:
            r = check_path(v, env, e["path"], e.get("type", "File"))
            per[v] = {"outcome": outcome(r), "stripped_root": r["stripped_root"],
                      "entry_path": r["entry_path"], "absolute": r["absolute"],
                      "trace": r["trace"]}
        rows.append({"path": e["path"], "type": e.get("type", "File"), "versions": per})
    return rows


# Independent corpus: built from these lists only (not copied from any other repo).
PREFIXES = ("", "/", "//", "///", "\\", "\\\\", "C:", "c:", "C:/", "C:\\", "C:..", "C:../",
            "C:..\\", "D:", "D:..\\", "//?/C:/", "\\\\?\\C:\\", "//srv/share/",
            "\\\\srv\\share\\", "/C:/", "C:/C:/", "//./C:/")
TAILS = ("x", "a/b", "../x", "a/../x", "a/../../x", "..\\x", "a\\..\\..\\x", ".", "C:x")
CORPUS_ENVS = (("posix", "/srv/out"), ("win32", "D:\\safety\\land"))


def corpus():
    for platform, cwd in CORPUS_ENVS:
        env = Env(platform, cwd)
        for pre in PREFIXES:
            for tail in TAILS:
                path = pre + tail
                yield platform, path, {v: outcome(check_path(v, env, path)) for v in VERSIONS}

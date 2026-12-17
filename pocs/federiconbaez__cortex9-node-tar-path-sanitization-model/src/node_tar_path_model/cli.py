"""CLI: check one or more entry names, or run a scenario file."""
import argparse
import json
import sys

from .checkpath import VERSIONS, Env, check_path, outcome
from .scenario import load, run


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="node_tar_path_model",
                                 description="Offline port of node-tar CHECKPATH (no extraction).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="check entry names")
    c.add_argument("--platform", choices=("posix", "win32"), default="posix")
    c.add_argument("--cwd", default=None)
    c.add_argument("--version", choices=VERSIONS + ("all",), default="all")
    c.add_argument("paths", nargs="+")
    s = sub.add_parser("scenario", help="run a scenario JSON")
    s.add_argument("file")
    a = ap.parse_args(argv)
    if a.cmd == "scenario":
        print(json.dumps(run(load(a.file)), indent=1, ensure_ascii=True))
        return 0
    cwd = a.cwd or ("D:\\safety\\land" if a.platform == "win32" else "/srv/out")
    env = Env(a.platform, cwd)
    vs = VERSIONS if a.version == "all" else (a.version,)
    for p in a.paths:
        for v in vs:
            r = check_path(v, env, p)
            print(json.dumps({"path": p, "version": v, "outcome": outcome(r),
                              "stripped_root": r["stripped_root"], "absolute": r["absolute"]},
                             ensure_ascii=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

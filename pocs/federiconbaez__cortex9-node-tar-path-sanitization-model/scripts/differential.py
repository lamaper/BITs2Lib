"""Differential check: Python port vs node-tar's original [CHECKPATH] text
run on Node v16.6.0 lib/path.js inside a vm (tools/oracle/oracle.js).

Inert strings only: the oracle context has no fs and blocks every require.
Usage: differential.py <out_dir>   (needs `node` on PATH; not run in CI)

The oracle output is validated before any comparison: it must be a list
with exactly one object per request, each echoing the request `id` in
order. Coverage is then checked: every (version, platform, input) combo
must be present with exactly as many cases as the base corpus has for
that platform (4 versions x 2 platforms readentry combos, plus raw for
6.1.8/6.1.9). Any violation raises OracleError and no summary is written.
"""
import csv
import io
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from node_tar_path_model.checkpath import PLATFORMS, VERSIONS, Env, check_path  # noqa: E402
from node_tar_path_model.scenario import CORPUS_ENVS, PREFIXES, TAILS, load  # noqa: E402


def cases():
    for p in sorted((ROOT / "fixtures/scenarios").glob("*.json")):
        sc = load(p)
        for e in sc["entries"]:
            yield {"src": sc["name"], "platform": sc["platform"], "cwd": sc["cwd"],
                   "process_cwd": sc.get("process_cwd"), "drive_cwds": sc.get("drive_cwds") or {},
                   "path": e["path"], "type": e.get("type", "File")}
    for platform, cwd in CORPUS_ENVS:
        for pre in PREFIXES:
            for tail in TAILS:
                yield {"src": "corpus", "platform": platform, "cwd": cwd, "process_cwd": None,
                       "drive_cwds": {}, "path": pre + tail, "type": "File"}


def decision(o):
    if o["ret"] is True:
        return "ACCEPT"
    if o["ret"] is False:
        if any("contains '..'" in w for w in o["warns"]):
            return "REJECT_DOTDOT"
        if any("escaped extraction" in w for w in o["warns"]):
            return "REJECT_ESCAPED"
        return "REJECT_CWD_REPLACE"
    return str(o["ret"])


def stripped(o):
    for w in o["warns"]:
        if w.startswith("stripping ") and w.endswith(" from absolute path"):
            return w[len("stripping "):-len(" from absolute path")]
    return ""


class OracleError(Exception):
    pass


RAW_VERSIONS = ("6.1.8", "6.1.9")
ORACLE_KEYS = ("id", "ret", "warns", "entry_path", "absolute")


def requests(base):
    req = []
    for c in base:
        for v in VERSIONS:
            for re_ in ((True, False) if v in RAW_VERSIONS else (True,)):
                req.append(dict(c, version=v, readentry=re_, id=len(req)))
    return req


def expected_combos(base):
    per_platform = Counter(c["platform"] for c in base)
    exp = {}
    for v in VERSIONS:
        for p in PLATFORMS:
            exp[(v, p, "readentry")] = per_platform[p]
            if v in RAW_VERSIONS:
                exp[(v, p, "raw")] = per_platform[p]
    return exp


def validate(req, res):
    if not isinstance(res, list):
        raise OracleError(f"oracle output is {type(res).__name__}, not a list")
    if len(res) != len(req):
        raise OracleError(f"oracle returned {len(res)} results for {len(req)} requests")
    for i, (q, o) in enumerate(zip(req, res)):
        if not isinstance(o, dict) or any(k not in o for k in ORACLE_KEYS):
            raise OracleError(f"result {i} lacks keys {ORACLE_KEYS}")
        if o["id"] != q["id"]:
            raise OracleError(f"result {i} has id {o['id']!r}, expected {q['id']!r}")


def check_coverage(base, tally):
    exp = expected_combos(base)
    got = {k[:3]: tally[k] for k in tally if k[3] == "cases"}
    if set(got) != set(exp):
        raise OracleError(f"combos differ: missing {sorted(set(exp) - set(got))}, extra {sorted(set(got) - set(exp))}")
    for k, n in exp.items():
        if n == 0 or got[k] != n:
            raise OracleError(f"combo {k}: {got[k]} cases, expected {n}")
    if sum(1 for k in exp if k[2] == "readentry") != len(VERSIONS) * len(PLATFORMS):
        raise OracleError("readentry combos are not versions x platforms")


def run_oracle(req):
    return json.loads(subprocess.run(["node", str(ROOT / "tools/oracle/oracle.js")],
                                     input=json.dumps(req), capture_output=True, text=True,
                                     check=True).stdout)


def compare(base, req, res):
    validate(req, res)
    rows = [["src", "platform", "path", "version", "readentry_normpath", "field", "port", "oracle"]]
    tally = Counter()
    for c, o in zip(req, res):
        env = Env(c["platform"], c["cwd"], c["process_cwd"], c["drive_cwds"])
        r = check_path(c["version"], env, c["path"], c["type"])
        port = {"decision": r["decision"], "stripped_root": r["stripped_root"],
                "entry_path": r["entry_path"] if r["decision"] == "ACCEPT" else None,
                "absolute": r["absolute"] if r["decision"] == "ACCEPT" else None}
        orc = {"decision": decision(o), "stripped_root": stripped(o),
               "entry_path": o["entry_path"] if o["ret"] is True else None,
               "absolute": o["absolute"] if o["ret"] is True else None}
        key = (c["version"], c["platform"], "readentry" if c["readentry"] else "raw")
        tally[key + ("cases",)] += 1
        bad = [f for f in port if port[f] != orc[f]]
        if bad:
            tally[key + ("mismatch",)] += 1
        for f in bad:
            tally[key + (f,)] += 1
            rows.append([c["src"], c["platform"], c["path"], c["version"], c["readentry"], f,
                         port[f], orc[f]])
    check_coverage(base, tally)
    return rows, tally


def main(out, oracle=run_oracle):
    base = list(cases())
    req = requests(base)
    rows, tally = compare(base, req, oracle(req))
    o = Path(out)
    o.mkdir(parents=True, exist_ok=True)
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\n").writerows(rows)
    (o / "differential_mismatches.csv").write_text(buf.getvalue())
    srows = [["version", "platform", "entry_path_input", "cases", "mismatch_cases",
              "decision", "stripped_root", "entry_path", "absolute"]]
    for k in sorted({k[:3] for k in tally}):
        srows.append(list(k) + [tally[k + (f,)] for f in
                                ("cases", "mismatch", "decision", "stripped_root", "entry_path", "absolute")])
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\n").writerows(srows)
    (o / "differential_summary.csv").write_text(buf.getvalue())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))

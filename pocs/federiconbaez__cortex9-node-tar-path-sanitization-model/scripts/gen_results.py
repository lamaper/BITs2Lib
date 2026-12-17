"""Regenerate results/ from fixtures/scenarios and the built-in corpus. Usage: gen_results.py <out_dir>"""
import csv
import hashlib
import io
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from node_tar_path_model.checkpath import VERSIONS  # noqa: E402
from node_tar_path_model.scenario import corpus, load, run  # noqa: E402

FILES = ("scenarios.csv", "scenarios.json", "corpus.csv", "summary.csv", "transitions.csv")


def _csv(rows) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerows(rows)
    return buf.getvalue()


def main(out: str) -> int:
    o = Path(out)
    o.mkdir(parents=True, exist_ok=True)
    allr, srows = {}, [["scenario", "path", "type", "version", "outcome", "stripped_root", "absolute"]]
    for p in sorted((ROOT / "fixtures/scenarios").glob("*.json")):
        sc = load(p)
        rows = run(sc)
        allr[sc["name"]] = rows
        for r in rows:
            for v in VERSIONS:
                x = r["versions"][v]
                srows.append([sc["name"], r["path"], r["type"], v, x["outcome"], x["stripped_root"],
                              x["absolute"] if x["absolute"] is not None else ""])
    crow = [["platform", "path", *VERSIONS]]
    count = Counter()
    trans = Counter()
    for platform, path, res in corpus():
        crow.append([platform, path, *(res[v] for v in VERSIONS)])
        for v in VERSIONS:
            count[(platform, v, res[v])] += 1
        for a, b in zip(VERSIONS, VERSIONS[1:]):
            if res[a] != res[b]:
                trans[(platform, a, b, res[a], res[b])] += 1
    summ = [["platform", "version", "outcome", "count"]] + [[*k, n] for k, n in sorted(count.items())]
    tr = [["platform", "from", "to", "outcome_from", "outcome_to", "count"]] + \
        [[*k, n] for k, n in sorted(trans.items())]
    (o / "scenarios.csv").write_text(_csv(srows), encoding="utf-8")
    (o / "scenarios.json").write_text(json.dumps(allr, indent=1, ensure_ascii=True) + "\n")
    (o / "corpus.csv").write_text(_csv(crow), encoding="utf-8")
    (o / "summary.csv").write_text(_csv(summ), encoding="utf-8")
    (o / "transitions.csv").write_text(_csv(tr), encoding="utf-8")
    (o / "SHA256SUMS").write_text("".join(
        f"{hashlib.sha256((o / n).read_bytes()).hexdigest()}  {n}\n" for n in FILES))
    print(f"wrote {len(allr)} scenarios and {len(crow) - 1} corpus rows to {o}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))

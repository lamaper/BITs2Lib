# Port vs original code: differential evidence

Regenerate: `python scripts/differential.py review/oracle` (needs `node`).

- `tools/oracle/oracle.js` runs, inside a `vm` context with no `fs` and every
  `require` blocked, the verbatim text of node-tar's `[CHECKPATH]` for
  v6.1.0/6.1.1/6.1.8/6.1.9 with the original `strip-absolute-path.js`,
  `normalize-windows-path.js`, `winchars.js` and Node v16.6.0 `lib/path.js`.
- The Unpack constructor's cwd line and the `ReadEntry` constructor's path
  line are applied as written in each tag. `entry_path_input = raw` skips
  the `ReadEntry` line, as a sensitivity check.
- Inputs: the 19 fixture entries and the 396-name corpus (415 names: 207
  posix, 208 win32). That gives 1,660 (version, platform, name) cases with
  `ReadEntry` (8 combos: 4 versions x 2 platforms), plus 830 `raw` ones
  (6.1.8/6.1.9 x 2 platforms), 2,490 requests in total.
- Validation before any comparison (`scripts/differential.py`): the oracle
  output must be a list with exactly one result per request, each echoing
  the request `id` in order; every expected combo must be present with
  exactly 207 (posix) or 208 (win32) cases and no extra combo. An empty,
  truncated, extra, reordered or partial output raises `OracleError` and
  no summary is written (`tests/test_oracle.py::OracleValidation`).
- Earlier versions of this file said 22 fixture entries, 2,484 and 828
  cases; those numbers were wrong. The CSVs themselves are unchanged.

Result (`differential_summary.csv`):
- With `ReadEntry` applied, the port and the original agree in every case on
  the decision, the stripped root, `entry.path` and `entry.absolute`.
- Without it (`raw`), 13 win32 v6.1.8 cases differ, only in `entry.path`.
  These are accepted names with backslashes and no stripped root. The
  absolute path and the decision are unaffected, because win32 `resolve`
  treats `\` and `/` alike.
- Before this check, the port did not apply the `ReadEntry` line. That was
  the only gap found. It changed `entry_path` in `results/scenarios.json`;
  no outcome changed.

Scope:
- This checks the port against the original code text, not against an
  installed package or an extraction.
- `Parse`/header/pax handling, `mkdir` and `fs` are outside it.
- No result here is attributed to a new CVE.

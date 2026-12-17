# cortex9-node-tar-path-sanitization-model

[Español](README.es.md) · [Practice guide](PRACTICE.md) · [CI](https://github.com/federiconbaez/cortex9-node-tar-path-sanitization-model/actions/workflows/ci.yml)

A pure-Python port of the entry-name sanitisation in node-tar's
`Unpack[CHECKPATH]` at four tags, **v6.1.0, v6.1.1, v6.1.8 and v6.1.9**, and
of the Node.js `path` functions it calls (Node v16.6.0). It shows, string by
string, what each version would decide for an archive entry name, for
**CVE-2021-32804** (repeated absolute roots) and **CVE-2021-37713**
(drive-relative names on Windows).

**Nothing is extracted.** No tar file is read or written, no directory is
created, nothing on disk is resolved or followed, and no Node.js or node-tar
code runs. The extraction directory is a string. See
[LIMITATIONS.md](LIMITATIONS.md).

## What is ported

| Piece | Source (see [SOURCES.md](SOURCES.md)) | Module |
|---|---|---|
| `normalizeString`, `win32.isAbsolute`, `win32.parse` (root), `win32.resolve`, `posix.isAbsolute`, `posix.resolve` | Node v16.6.0 `lib/path.js` | `nodepath.py` |
| `stripAbsolutePath` before (inline, one pass), at 1f036ca (loop) and at 875a37e (loop on `parsed.root`, keeps `//?/C:/`) | node-tar `lib/strip-absolute-path.js`, `lib/unpack.js` | `checkpath.strip_absolute_path` |
| `..` check: regex (v6.1.0/6.1.1), `normPath().split('/')` (v6.1.8), plus `/^[a-z]:\.\.$/i` on Windows (v6.1.9) | `lib/unpack.js` `[CHECKPATH]` | `checkpath.check_path` |
| `normPath`, `winchars.encode`, the cwd-replace check (v6.1.8+) and the escape check (v6.1.9) | `lib/normalize-windows-path.js`, `lib/winchars.js`, `lib/unpack.js` | `checkpath.check_path` |
| `this.path = normPath(header.path)` in the `ReadEntry` constructor (v6.1.8/v6.1.9; v6.1.0/v6.1.1 keep `header.path`) | `lib/read-entry.js` line 50 / 49 | `checkpath.check_path` |

`process.cwd()` and `process.env['=C:']` are never read; a scenario passes
them explicitly (`process_cwd`, `drive_cwds`).

## Outcomes

| Outcome | Meaning |
|---|---|
| `REJECT_DOTDOT` | node-tar warns `path contains '..'` and skips the entry. |
| `REJECT_ESCAPED` | v6.1.9 defence-in-depth check: resolved path is not under the cwd. |
| `REJECT_CWD_REPLACE` | v6.1.8+: a non-directory would replace the extraction directory. |
| `WRITE_INSIDE` / `WRITE_CWD` / `WRITE_OUTSIDE` | The entry is accepted; this is where the model says the resolved path lands. `lands` is the model's judgement (both sides canonicalised with the platform `resolve`, case-insensitive on win32), not node-tar code. |

## Hand-derived scenarios (`fixtures/`)

In the tables, INSIDE/OUTSIDE stand for WRITE_INSIDE/WRITE_OUTSIDE.

| Scenario | v6.1.0 | v6.1.1 | v6.1.8 | v6.1.9 |
|---|---|---|---|---|
| 01 POSIX `////etc/passwd` | WRITE_OUTSIDE (strips `/`) | INSIDE (strips `////`) | INSIDE | INSIDE |
| 02 win32 `C:../x/y/z` (875a37e test) | OUTSIDE (`C:\x\y\z`) | OUTSIDE | OUTSIDE | REJECT_DOTDOT |
| 02 win32 `Y:foo` (875a37e test) | OUTSIDE (`Y:\foo`) | OUTSIDE | OUTSIDE | INSIDE (strips `Y:`) |
| 03 POSIX `C:../foo` | INSIDE (literal name) | INSIDE | INSIDE | REJECT_ESCAPED |
| 05 POSIX `a\..\..\x` | REJECT_DOTDOT | REJECT_DOTDOT | INSIDE (literal name) | INSIDE |
| 06 win32 `c:\c:\c:\c:\\d:\e/f/g` (1f036ca test) | OUTSIDE | INSIDE | INSIDE | INSIDE |
| 07 POSIX `.` as File | WRITE_CWD | WRITE_CWD | REJECT_CWD_REPLACE | REJECT_CWD_REPLACE |
| 08 win32 `C:foo`, `=C:` = `C:\work` | OUTSIDE (`C:\work\foo`) | OUTSIDE | OUTSIDE | INSIDE |

All 19 entries across 8 scenarios are in `fixtures/expected.json`, derived by
hand (see the note in that file). The unit tests also include the upstream
`test/strip-absolute-path.js` vectors and the Node `path` test vectors.

## Corpus (`results/corpus.csv`)

396 names = 22 prefixes × 9 tails × {POSIX `/srv/out`, win32
`D:\safety\land`}, built from two lists in `scenario.py`. They are **not**
copied from E or from any test suite. The outcomes are computed, not
hand-checked; `summary.csv` counts them and `transitions.csv` lists every
change between consecutive versions. The tests check two properties on it:
v6.1.9 never yields `WRITE_OUTSIDE`, and the older versions do.

## Difference from E (`cortex9-archive-path-escape-validator`)

E and this repo answer different questions:

- **E is a policy validator.** It reads a name under a POSIX or Windows
  profile and rejects anything absolute, drive-relative, UNC or with an
  escaping `..`. It does not change the name.
- **This repo is a port of one extractor.** node-tar does not reject
  absolute names; it **strips** roots and keeps going. It also applies win32
  root rules on POSIX. The result depends on the exact version.

The table was produced once by running E at commit 27b90fc locally. It is
documentation only; E is not a dependency and does not run in CI.

| Name | E posix | E windows | node-tar POSIX 6.1.8 / 6.1.9 | node-tar win32 6.1.8 / 6.1.9 |
|---|---|---|---|---|
| `////etc/passwd` | REJECT ABSOLUTE | REJECT UNC | INSIDE / INSIDE | INSIDE / INSIDE |
| `C:../foo` | CONTAINED_LEXICALLY | REJECT DRIVE_RELATIVE | INSIDE / REJECT_ESCAPED | OUTSIDE / REJECT_DOTDOT |
| `Y:foo` | CONTAINED_LEXICALLY | REJECT DRIVE_RELATIVE | INSIDE / INSIDE | OUTSIDE / INSIDE |
| `a\..\..\x` | CONTAINED_LEXICALLY | REJECT DOTDOT_ESCAPE | INSIDE / INSIDE | REJECT_DOTDOT / REJECT_DOTDOT |
| `\../x` | CONTAINED_LEXICALLY | REJECT ROOT_RELATIVE | OUTSIDE / REJECT_ESCAPED | REJECT_DOTDOT / REJECT_DOTDOT |

The last row shows why E warns that "the extractor's own parsing" is outside
what a string check can see. E's POSIX profile treats `\` as a filename
character. The ported node-tar strips `\` as a win32 root even on POSIX, and
that leaves `../x`.

## Model observation (cross-checked against the original code, not against an extraction)

In the corpus, v6.1.8 on **POSIX** gives `WRITE_OUTSIDE` for 4 names:
`\../x`, `C:\../x`, `\\?\C:\../x` and `\\srv\share\../x`. On POSIX
`normPath` does nothing, so `\..` is not a `..` part and the check passes.
`stripAbsolutePath` then strips a win32 root, which leaves a leading `..`.
In v6.1.9 the escape check rejects all four.

**Cross-check against the original code (inert strings).** In
`tools/oracle/oracle.js`, node-tar's own `[CHECKPATH]` method text,
`strip-absolute-path.js`, `normalize-windows-path.js` and `winchars.js` run
on Node v16.6.0 `lib/path.js`, all vendored verbatim in `tools/oracle/src`
with hashes. They run inside a `vm` context that has no `fs` and blocks every
`require`. The `ReadEntry` line is applied as well. For all 1,660
(version, platform, name) cases with `ReadEntry` applied, the original code gives the same decision,
stripped root, `entry.path` and `entry.absolute` as the port, including these
4 names (`review/oracle/`, `scripts/differential.py`, `tests/test_oracle.py`).

What this does **not** show:
- No installed node-tar package was run, and nothing was extracted.
- Header, pax and `Parse` handling, `mkdir`, path reservations and `fs` are
  still not modelled. `WRITE_OUTSIDE` means "`entry.absolute` is outside the
  cwd after `CHECKPATH`"; it does not mean a file was written.

v6.1.8 is already inside the affected range of GHSA-5955-9wpr-37jh
(`>= 6.0.0, < 6.1.9`). That advisory says CVE-2021-37713 "only affects
users of node-tar on Windows systems". The 875a37e message calls the new
check "believed ... redundant". This repo does **not** claim a new
vulnerability, a new CVE, or a contradiction of either. It is listed only as
an exercise (PRACTICE level 6).

## Usage

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m node_tar_path_model check --platform win32 'C:../x/y/z' 'Y:foo'
PYTHONPATH=src python3 -m node_tar_path_model scenario fixtures/scenarios/01_cve_2021_32804_repeated_root.json
python3 scripts/gen_results.py /tmp/out && diff -r results /tmp/out
```

Python ≥ 3.10, standard library only. License: Apache-2.0.

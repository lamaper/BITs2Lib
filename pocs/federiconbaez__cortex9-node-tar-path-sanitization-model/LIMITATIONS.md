# Limitations

- **No extraction, no filesystem.** Only the string logic of
  `[CHECKPATH]` is ported. Symlinks, hardlinks, existing files,
  `path-reservations`, `mkdir` and the directory cache (the subjects of
  CVE-2021-32803, 37701 and 37712) are not modelled.
- **Before CHECKPATH, only the `ReadEntry` constructor line is modelled**
  (`normPath(header.path)` at v6.1.8/v6.1.9). Header, pax and `Parse`
  handling are not, so the model takes the header name as given.
- **Options fixed.** `strip` = 0 and `preservePaths` = false. `filter` and
  `onentry` are absent.
- **Four tags only.** v6.1.2–v6.1.7 and the 3.x/4.x/5.x lines were not read.
- **`process.cwd()` and the per-drive cwd are inputs.** The default
  `process_cwd` is the extraction cwd. With no `drive_cwds` entry, Node falls
  back to the drive root, and that is modelled exactly.
- **`lands` is a judgement of the model.** node-tar's own escape check (v6.1.9) is
  ported exactly (case-sensitive `indexOf(cwd + '/')`). The `WRITE_*` labels
  canonicalise with `resolve` and compare case-insensitively on win32. Real
  Windows also has short names, ADS and reserved device names; none are
  modelled.
- **Corpus outcomes are computed, not hand-checked.** Only the 19 entries in
  `fixtures/expected.json` were derived by hand.
- **The POSIX v6.1.8 observation was checked only against the original code
  text.** `tools/oracle` runs node-tar's `[CHECKPATH]` and Node v16.6.0
  `path.js` on strings. It was never checked against an extraction or an
  installed package. It is not a finding.
- **The oracle needs `node`.** `tests/test_oracle.py` skips the differential
  when `node` is missing. It uses the box's Node v24 engine, but runs the
  vendored v16.6.0 `path.js`, not v24's own `path`.
- **CI** runs the unit tests on Python 3.10–3.13 and checks that `results/`
  regenerates byte for byte. The differential test runs only if the runner
  has `node`.

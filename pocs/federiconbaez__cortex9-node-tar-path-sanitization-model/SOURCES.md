# Sources

Local copies under `security-research-45/sources/next/` (not in this repo), read with `gh api` (read-only):

| Source | Used for | SHA-256 of copy |
|---|---|---|
| node-tar commit 1f036ca diff ("fix: strip absolute paths more comprehensively") | v6.1.1 `stripAbsolutePath` loop and its test vectors | 0e33946cf1240a86a6e15db18744dde5dddc41ef738b519b0baad887608fe64d |
| node-tar commit 875a37e diff ("fix: prevent path escape using drive-relative paths") | v6.1.9 loop, drive `..` check, escape check, test vectors (scenario 02) | 14e98e71b8efe02a78680b1b9b8e3d4cf35660ae570f69107b316146e50749a5 |
| node-tar `lib/unpack.js` at v6.1.0 (`[CHECKPATH]` at line 201) | v6.1.0 inline strip, regex `..` check | d7d5116e86c73b5b4107346715630e56d394f849d945ab41556c2697ab7bf35a |
| node-tar `lib/unpack.js` at v6.1.1 (line 202) | v6.1.1 `[CHECKPATH]` | a78b0750c613eb083bd6b3819985998718b271e68611f3b94319bcb285b0d0f5 |
| node-tar `lib/unpack.js` at v6.1.8 (line 212) | `normPath` split check, cwd-replace check, order of encoding | e18db3b0d9eba7a1f4672d2c2889713e81d668b3eef5a7890aedb9f809cf1d8f |
| node-tar `lib/unpack.js` at v6.1.9 (line 232) | v6.1.9 `[CHECKPATH]` | 1dc527a73aa3892b5d22f359795c7cc51b5bdfa2107995cf3d578f5a04a461d3 |
| node-tar `lib/strip-absolute-path.js` at v6.1.1 and v6.1.8 (identical) | loop | 57c2fe84ac8dcf7035449c351858ad97de236b1d4f9c7c3673ac451ed350990a |
| node-tar `lib/strip-absolute-path.js` at v6.1.9 | loop on `parsed.root` | 910b3fafb10bae4401b38ca58f4b34adf9d73ea0c3382d696e7513140ca7ed8c |
| node-tar `lib/normalize-windows-path.js` at v6.1.8 and v6.1.9 (identical) | `normPath` | d585da94804cf3c623eda666c6068bc513b5f3bed1fa44e0f15bcc98b38fbdd2 |
| node-tar `lib/winchars.js` at v6.1.9 | `wc.encode` | 5cb97674101a0d79920df164ba402c8da0941960823daab3a16c8b06a12a1aed |
| node-tar `lib/read-entry.js` at v6.1.0 and v6.1.1 (identical; `this.path = header.path`, line 49) | v6.1.0/v6.1.1 keep the raw name | 6daa4947f9168fdba40922a2f12f92c4dc3d99d134150a1f85ee0ee0ad21fce4 |
| node-tar `lib/read-entry.js` at v6.1.8 and v6.1.9 (identical; `this.path = normPath(header.path)`, line 50) | `ReadEntry` normalisation in `check_path` | 598210a4d08360456c0b75a09fcbdfe87e9bab9bc2420ea706c8ba6e7f8bdcda |
| node-tar `lib/winchars.js` at v6.1.0, v6.1.1, v6.1.8 | checked identical to v6.1.9 | 5cb97674101a0d79920df164ba402c8da0941960823daab3a16c8b06a12a1aed |
| node-tar `LICENSE` at v6.1.9 (ISC) | licence of the files vendored in `tools/oracle/src` | 4ec3d4c66cd87f5c8d8ad911b10f99bf27cb00cdfcff82621956e379186b016b |
| Node.js `lib/path.js` at v16.6.0 | every ported `path` function (line numbers in `nodepath.py`) | 5dd11d486f0fc6c20ed13a546571ace39c544044532ce90902c3ec2e966a4a24 |
| Node.js `test/parallel/test-path-resolve.js` at v16.6.0 | resolve vectors in tests | dbfd7e81cb4fac3b6df3443ce34e98db2265da1edc35bd35ebd8db0108c19c0d |
| Node.js `test/parallel/test-path-isabsolute.js` at v16.6.0 | isAbsolute vectors | 08a508f0392e255f3b42c435b384fdc35af70ae0c64ab63e279c78f10823c8a0 |
| Node.js `test/parallel/test-path-parse-format.js` at v16.6.0 | parse root vectors | 325adb8c8d9a46c6dbbbd5d2de0533ae340e5db21c7dc57eff5d7040a98fd815 |
| GHSA-3jfq-g458-7qm9 (CVE-2021-32804) | description, affected ranges (< 3.2.2, 4.4.14, 5.0.6, 6.1.1) | ddd630628957e3f7e4332820b3c0b7cceb0f29098030c1716d4c2a6a0947c50d |
| GHSA-5955-9wpr-37jh (CVE-2021-37713) | description, "only affects ... Windows", ranges (< 4.4.18, 5.0.10, 6.1.9) | 5d1883fd55ec46fd137d43a337273b73b9a0a042bd9cd5c9fe44e9c759133c00 |

The `read-entry.js`, older `winchars.js` and `LICENSE` copies were fetched read-only from
`raw.githubusercontent.com/npm/node-tar/<tag>/...`. `tools/oracle/src` holds verbatim
copies of the node-tar and Node.js files the oracle runs, with `tools/oracle/SHA256SUMS`.
Node.js `lib/path.js` carries its MIT header; node-tar files are under the ISC licence above.

Choices made by this repo, not taken from a source:

- Node v16.6.0 is used for `path`: a Node 16 tag committed 2021-07-29, between
  the two fixes (commit dates 1f036ca 2021-07-23 and 875a37e 2021-08-19, UTC).
  Other Node versions were not compared.
- The 4.x and 5.x release lines (fixes 52b09e3, 82eac95 for CVE-2021-37713)
  were not read or ported.

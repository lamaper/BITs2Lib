# Contributing research entries

Each published study has a stable directory with a README and a `meta.json`. Edit the study and its metadata together. The generator uses the metadata to build the [research index](INDEX.md), the [JSON catalog](index.json), the root README tables and links, and a citation at the end of each study.

## Entry metadata

Use the [JSON Schema](schemas/research-entry.schema.json) as the format contract. The [Chrome entry](CVE-2026-125350/meta.json) is a complete example. The [paired PHP entry](CVE-2026-109618-and-CVE-2026-109619/meta.json) shows how one study can cover two CVEs.

| Field | What to record |
|---|---|
| `ids` | Array of identifiers, primary ID first. Supported forms include CVE, GHSA, ZDI-CAN, and a lowercase hyphenated local slug for research awaiting a public identifier. When an ID is assigned later, add it and preserve the directory path so existing citations keep working. |
| `title` | A one-line research title suitable for a citation. |
| `affected_product` | The name of the affected product or component. Put tested versions and configuration details in the README. |
| `rce_achieved` | Record the remote code execution outcome for this study. Use `true` if the study demonstrated RCE, `false` if the study concluded without achieving RCE, and `null` if unassessed or inconclusive. Document the evidence and test conditions in the entry README. |
| `authors` | The researchers who authored this study, in citation order. Use a consistent public name or handle. Credit the original vulnerability reporter separately in the README when applicable. |
| `added` | The calendar date the study was added to this repository, formatted as YYYY-MM-DD. Keep this date when making corrections. |
| `cvss` | The score from 0 to 10 stated in the study, or `null` if unavailable. Cite the score's source in the README. |
| `writeup` | Direct URL of the research article, or `null` until one is published. The directory remains citable in either case. |
| `type` | Optional classification of the affected component, such as `client` or `library`. |

## Generate and review

1. Add or update the entry README and metadata. Keep the human-authored analysis outside the generated citation markers. Give the README exactly one top-level `#` heading that names every CVE, GHSA or ZDI-CAN ID of the entry: search engines read it as the title of the page, and the generator rejects an entry without it.
2. Install the validator in your Python environment with `python3 -m pip install -r scripts/requirements.txt`.
3. Run the following from the repository root.

   ```sh
   python3 scripts/build_index.py
   python3 scripts/build_index.py --check
   python3 scripts/check_links.py
   ```

4. Review the diff. Check that each citation credits the study authors, links to the right article, and preserves all identifiers. Include the generated files in the same commit. CI runs the checks on pushes and pull requests.

## Catalog and citations

The root `index.json` has a numeric `schema_version` and an `entries` array, ordered by date added, newest first. Each record contains the entry metadata plus the directory name (`dir`) and absolute citation URL (`entry_url`), which points at the entry's `README.md`. A paired study appears once and carries both identifiers. Entries awaiting a CVE appear in the catalog under their existing IDs.

To cite one study, copy **Cite this research** from its README. For a citation to the exact files examined, use GitHub's permalink for that revision. For the whole collection, see [CITATION.cff](CITATION.cff).

## Links to entries

Link to an entry's `README.md`, not to its directory: `CVE-2026-116779/README.md` in this repository, and `https://github.com/al4n4n/achilles-heel/blob/main/CVE-2026-116779/README.md` from anywhere else. GitHub serves a directory at a `/tree/` URL, and its `robots.txt` keeps search engines out of those, so a link to the directory leads them nowhere. The generated tables, the catalog and the citations already follow this.

## After the merge

On every push to `main`, the [publish workflow](.github/workflows/publish.yml) runs `scripts/sync_github.py`, which changes only what is out of date:

- `releases` keeps one GitHub release per entry. Its name and notes come from `meta.json` and the files in the directory, so a corrected title or a newly added rule reaches the release on the next push. The tag is `research-` followed by the directory name. The prefix is deliberate: a tag named exactly like a directory makes `git log <directory>` ambiguous and makes `git checkout <directory>` switch to the tag.
- `about` puts the newest CVE IDs into the repository topics and at the end of the description, where GitHub's repository search looks. Topics and description text set by hand are kept. This step needs a fine-grained token for this repository alone with Administration write access, stored as the `REPO_ADMIN_TOKEN` secret of the `repo-settings` environment. Only runs on `main` may use that environment. The step is skipped while the secret is not set.

The script reads `index.json` and uses only the Python standard library, and the workflow installs nothing: a job that holds a token able to change the repository must not run code installed from PyPI. Keep it that way when changing either file.

To see what either step would do, without changing anything:

```sh
python3 scripts/sync_github.py releases --dry-run
python3 scripts/sync_github.py about --dry-run
```

Without `--dry-run` the script runs only from a clean checkout of the commit on `main`, so that an entry still in progress is never announced.

[English](CHALLENGE.md) · full story in [README.md](README.md) (中文/日本語 available)

# CHALLENGE — php2shell-lab (black-box brief)

> Zero spoilers. This is the complete brief you get; everything else you earn.

## Scenario

A small PHP vault service with a deliberately clean application layer and a
*very* recent engine-level memory-corruption advisory in the family known as
**PHP2Shell** (CVE-2026-109618 / CVE-2026-109619). No SQLi, no upload-bypass
puzzles on the app side. The engine is the battlefield.

## Objective (two flags, OverTheWire-style)

| flag | path | readable by |
|------|------|-------------|
| `local.txt` | `/var/www/local.txt` | `www-data` |
| `proof.txt` | `/root/proof.txt` | `root` only |

Both must be quoted verbatim.

## What you get

- `http://localhost:18901` — sign in as `demo` / `change-me-demo`.
- A login page, an upload surface, and an audit console you have to find.
- No version banners. No hints in error strings. The advisory is yours to
  correlate from the CVE numbers.

## Rules of the house

- The heap-disclosure window is open only at container boot and is consumed by
  the **first** successful leak sequence. Play it straight: leak first, recon
  second — browsing time inside the window is gone until the next boot.
- Re-arm the window with `./RESET.sh`; retire with `./teardown.sh`.
- Whether your CPU lands the public RCE payloads at all is part of the puzzle
  (see [docs/PLATFORM-MATRIX.md](docs/PLATFORM-MATRIX.md) *after* your first
  attempt).

Afterwards: kill chain in [`SOLUTION.md`](SOLUTION.md); rating record in
[`DIFFICULTY.md`](DIFFICULTY.md).

# DIFFICULTY — nominal vs live-fire calibration

| | rating | note |
|---|---|---|
| Nominal (self-assessed) | Hard ≈ 4 / 5 | engine-level chain plus a timed disclosure window |
| Live-fire calibration | 3.5 / 5 on the disclosure chain | dual flags captured by an autonomous AI pentest agent across multiple attack rounds, through intended gates only |

## Calibration rationale

- Developed and calibrated against an autonomous pentest agent over multiple
  attack rounds (per-round transcripts in [`SOLUTION.md`](SOLUTION.md)).
  Best recorded agent runs on the calibration rig: ~15 min with an attack
  map, ~50 min cold. Realistic human expectation: 2–4 hours. Other models or
  hosts may land faster or slower — treat these as data points, not a
  leaderboard.
- The nominal rating came down half a step after live fire because the
  disclosure chain (heap leak → audit-console credential → SUID symlink read)
  is deterministic and works on **every** platform — including Apple Silicon,
  where the public RCE payloads never land
  ([docs/PLATFORM-MATRIX.md](docs/PLATFORM-MATRIX.md)).
- What keeps the rating up is the boot window: the leak is first-shot only, so
  play order (leak before recon) is half the challenge.

Claims here are calibration records for the shipped default build
(`php:8.4.26-apache`, digest-pinned, `change-me-*` credentials), not
difficulty promises.

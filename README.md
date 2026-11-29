# faers-backfill-timing

Code, analysis plan, frozen inputs and the formal run results for:

**Backfilled Final Case Versions and the Timing of First Threshold Crossings: A Paired-Replay Disproportionality Analysis of FDA Adverse Event Reporting System (FAERS) Quarterly Releases**

Preregistration: OSF, https://osf.io/uqsh6/ (embargoed until 2030-11-24; the sealed plan is included here).

## Contents

| Path | What it is |
|---|---|
| `analysis/` | Analysis code (Python 3.12, standard library only at run time), synthetic-data generator, independent reference implementation, and tests (`analysis/tests/`). `ENVIRONMENT.md` lists versions. |
| `frozen/PACKAGES_frozen.tsv` | File names and SHA-256 of the FAERS quarterly ASCII packages used. |
| `plan/PREREG_v6_4ae1a368cd61.md` | Sealed preregistration (version 6, original Chinese text; SHA-256 `4ae1a368cd61c75fb4047ca20f88f6f07ccbc822f577e602275786aa2af6815e`). |
| `plan/PREREG_v6_en_translation.md` | English translation submitted to OSF. |
| `plan/prereg_seal.json` | Seal record: preregistration hash and code hashes at sealing. |
| `plan/required_tests_*.txt` | Required test lists at sealing and after the post-registration fixes. |
| `docs/RUN_DEVIATIONS_20261127.md` | Deviations from the plan (original Chinese text), including the post-registration code fixes. Code in `analysis/` is the post-fix version that produced the formal run; six files therefore differ from the hashes in `prereg_seal.json`. |
| `results/run_full_v1/` | Formal run outputs. `frame_F.tsv` and `risk_set_U.tsv` are stored gzip-compressed (`mtime=0`). |
| `PREREG.md`, `work/candidate/` | Fixtures the regression tests read: the superseded, unsealed version-5 draft plan (kept only so a test can confirm the pipeline never falls back to it), the release template, and the candidate required-test list. The plan that governs the analysis is `plan/PREREG_v6_4ae1a368cd61.md`. |
| `MANIFEST.sha256` | SHA-256 of every file in this repository. |

SHA-256 of the two decompressed files (they match the run's `COMMIT.json`):

- `frame_F.tsv`: `1716b17d228e4339ad69c08de55fcc9cfbc38fe8f6da6408734317b8481773a7`
- `risk_set_U.tsv`: `67f806134482d3837535450618e65f57a4a7ddcf2a028168abd6656f52c931d1`

## Data

The raw data are public and not redistributed here.

- FDA FAERS quarterly ASCII packages: https://fis.fda.gov/extensions/FPD-QDE-FAERS/FPD-QDE-FAERS.html . Check downloads against `frozen/PACKAGES_frozen.tsv`.
- DiAna drug dictionary: https://osf.io/download/n2dgz/ (SHA-256 `549162fd93d981048657aa25290181da7cc0df8b73db14120db4a11b4b32f212`).

## Running the tests

```
python -m pytest -p no:cacheprovider -q analysis/tests
python -X utf8 -m pytest -p no:cacheprovider -q analysis/tests
```

The tests use synthetic data only and do not need the FAERS packages.

## License

MIT (see `LICENSE`).

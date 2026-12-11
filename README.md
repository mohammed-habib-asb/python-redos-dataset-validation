# Python ReDoS Dataset and Supplementary Dynamic Validation

This repository contains the 432-pattern dataset used in the study and the supplementary, label-blind dynamic validation conducted after the original static-analysis tool evaluation.

## Repository contents

- `dataset/regex3(4).csv` — the dataset used in the study. It contains 432 unique Python-compatible regular expressions and their original binary labels (`1` = vulnerable; `0` = non-vulnerable): 129 vulnerable and 303 non-vulnerable patterns.
- `dynamic_validation/regex3_4_uniform_screen_v3.py` — driver script for the supplementary dynamic validation.
- `dynamic_validation/redos_dynamic_validation.py` — helper functions for parsing regular-expression structures and generating candidate input units.
- `dynamic_validation/results/` — pattern-level outcomes, per-attempt execution log, generated candidates, label/status cross-tabulation, and runtime metadata from the validation run.

## Supplementary dynamic validation

The dynamic validation was performed independently of the original static-analysis experiment. Candidate generation and input selection were label-blind: the original `Label` values were not consulted while generating candidates or running the matching attempts. The labels were joined to the results only after testing.

The validation used CPython's standard-library `re.Pattern.search` operation. It examined repeat counts of 8, 12, 16, 20, 24, 32, 48, and 64. Each matching attempt was isolated in a separate Python process and subject to a 0.5-second wall-clock timeout. A completed matching operation taking at least 0.05 seconds was recorded as an operational indication of runtime slowdown. The 0.05-second cutoff is specific to this screening procedure; it is not a universal definition of ReDoS. A timeout is a censored observation and does not represent an exact execution time.

The run recorded 2,411 matching attempts: 2,394 completed and 17 timed out. In the post-hoc comparison with the original labels, all 129 positive-labelled patterns showed either observable slowdown or timeout behavior. Among the 303 negative-labelled patterns, 136 showed no clear slowdown within the tested range, 53 did not yield a suitable failing-input candidate under the bounded generator, and 114 had no identified repetition node and were not included in the repetition-focused runtime test.

These are bounded empirical observations, not a proof of asymptotic exponential complexity. In particular, failure to observe slowdown for a finite set of generated inputs does not prove that a pattern is safe for all possible inputs.

### Runtime environment for the supplementary validation

- CPython 3.13.5
- Linux x86_64 (`Linux-6.18.64-x86_64-with-glibc2.41`)
- AMD EPYC 9V74 processor; 3 logical CPUs visible to the process
- Approximately 5.95 GB visible memory
- Python standard-library `re` engine

**Important:** this is the environment recorded for the supplementary dynamic validation. It is not the historical Google Colab environment used for the original nine-tool static-analysis experiment.

## Re-running the supplementary validation

The scripts use the Python standard library and CPython's internal `re._parser` interface. The recorded validation was performed with CPython 3.13.5. To reproduce the supplementary validation from the repository root, run:

```bash
python dynamic_validation/regex3_4_uniform_screen_v3.py
```

The script reads `dataset/regex3(4).csv` and writes new outputs under `dynamic_validation/regex3_4_uniform_dynamic_validation_v3/`.

## Scope of this release

This release provides the dataset and the supplementary dynamic-validation artifacts. It should not be interpreted as a complete reconstruction of the original nine static-analysis tool runs. Historical package versions and the complete original tool-execution logs/harness were not included in the available validation package and should be added separately if recovered. Likewise, per-pattern source URLs for every initially collected regular expression should be documented separately where available.

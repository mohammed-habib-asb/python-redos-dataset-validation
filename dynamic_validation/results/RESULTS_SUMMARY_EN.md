# Summary of Supplementary Dynamic Validation

- Dataset: `regex3(4).csv`
- Patterns: 432 (432 unique; no duplicates)
- Original labels: 129 vulnerable and 303 non-vulnerable
- Python compilation: all 432 patterns compiled successfully in the validation environment
- Matching attempts: 2,411 (2,394 completed; 17 timeouts)

## Pattern-level outcomes

- Original vulnerable labels (129): 112 showed a completed matching operation of at least 0.05 seconds; 15 reached the 0.5-second per-attempt timeout; 2 timed out during seed validation.
- Original non-vulnerable labels (303): 136 showed no clear slowdown within the tested range; 53 did not yield a suitable failing-input candidate under the bounded generator; 114 had no identified repetition node and were not included in the repetition-focused dynamic test.

## Interpretation

The 0.05-second value is an operational screening cutoff, not a universal ReDoS threshold. A timeout means that an operation exceeded the 0.5-second limit; its exact runtime is censored. The bounded candidate-generation process is not exhaustive fuzzing and does not prove an asymptotic complexity class. No clear slowdown in the tested finite input set does not prove that a regular expression is safe for every possible input.

Original dataset labels were preserved unchanged. The label column was not used to generate candidates or select test inputs; labels were joined only after the dynamic tests.

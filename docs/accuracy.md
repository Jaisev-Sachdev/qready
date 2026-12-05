# Accuracy

No precision numbers have been measured yet. This page explains how they will be measured, and the table below gets filled from real labels, never estimates.

## Method

1. Scan a frozen list of public repositories pinned by commit SHA (`qready batch` on `lists/*.yaml` after `qready batch freeze`).
2. Label findings by hand in `testdata/labels.jsonl`, one JSON object per line:
   ```json
   {"fingerprint":"3f2a…","label":"TP","reason":"rsa.GenerateKey for session tokens","labeller":"js","repo":"owner__name","rule_id":"QR110"}
   ```
   `label` is `TP`, `FP` or `unclear`. The fingerprint is the finding's stable `fingerprint` field, so labels survive line moves.
3. Stratify the sample by tier (AST vs lexical) and by seed-repo category, with at least 300 labels before publishing.
4. Compute the table:
   ```sh
   qready precision --labels testdata/labels.jsonl dataset.jsonl
   ```
   Precision is TP / (TP + FP) per rule family and tier. `unclear` labels and unlabelled findings are counted and shown, never folded into either side.

## Targets (goals, not results)

- AST tier (Go, Python, Java): **≥ 90% precision**. If that is not met after two tuning rounds, the real number gets published with that statement.
- Lexical tier: reported as measured, with no target.

Recall is not measured in v0.1. There is no ground-truth inventory of real repositories. The fixture suites (`testdata/fixtures/`) test known positives and negatives, including PQ code that must not be flagged.

## Results

| Rule family | Tier | TP | FP | Unclear | Unlabelled | Precision |
|---|---|---:|---:|---:|---:|---:|
| *not yet measured* | | | | | | |

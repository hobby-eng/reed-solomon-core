# AUD-023: programs of the audit

AUD-023 read commit `a735ca18b9480828dbbb4ca4d7e6573906ecab01` with the change that takes secret-protection-core `ba299ff`, tree `9e96c2e8e169ee5dbd6d5d0e006dbfbfe45da44d`, and led to version 0.5.1. It ran the programs of [AUD-019](../../0.5.0/AUD-019/README.md), [AUD-020](../../0.5.0/AUD-020/README.md), [AUD-021](../../0.5.0/AUD-021/README.md) and [AUD-022](../../0.5.0/AUD-022/README.md) again. One program is new.

`planted.py` belongs to the findings AUD-023-ARC001, AUD-023-ARC002 and AUD-023-ARC003, and to AUD-023-ARC005 and AUD-023-ARC006 of the checks of their fixes: rules of the crate that could be left out without a test that failed. It copies the crate to `target/planted/`, runs the unit tests, the suite and the full-heap test on the copy as it is, and then once for each of 35 faults, planted alone. It needs Linux on x86-64 or AArch64, Python 3, Rust 1.100.1 and the crate's dependencies, and uses synthetic data only. From the repository root:

```sh
python3 docs/audits/harnesses/0.5.1/AUD-023/planted.py
```

Expected, in about 25 minutes: exit code 0, the first line `as it is: every test passes`, then 35 lines that begin with `caught` and name the tests that failed. Two halves can run side by side with the arguments `0 2` and `1 2`.

On the audited tree the first 16 faults, with the unit tests and the suite, gave exit code 1: none of them was caught. 15 of them are those of the findings; `cyclic-field`, the field in the fingerprint of a cyclic plan, was found with the fixes. The twelve from `plan-indexes` on are those of AUD-023-ARC005, the seven from `group-number-secret` on those of AUD-023-ARC006.

# Audits

One record per version holds every audit of that version: the audits in order, the register of every finding with its fix and its verification, and each audit's report. Each record has a JSON twin in [json](json/), beside the inventories some audits made, and the scripts the audits ran are in [harnesses](harnesses/), by version and audit. Each audit's own evidence (`AUD-NNN-evidence/`) stays local and is not committed.

Reports keep the paths of the day they were written: an `AUD-NNN-<date>.md` report and its JSON are now a section of its version's record and a round of its JSON, the register of this index is now each record's, `<version>.json` and the inventories are in `json/`, and `AUD-NNN-harnesses/` is now `harnesses/<version>/AUD-NNN/`.

| Audit | Version | Completed (UTC) | Reviewed commit | Audit verdict | Findings now |
| --- | --- | --- | --- | --- | --- |
| [AUD-001](0.1.0.md#aud-001) | [0.1.0](0.1.0.md) | 2026-11-15 | `4969ec8` | NOT RECORDED | All 16 fixed; 1 verified |
| [AUD-002](0.1.0.md#aud-002) | [0.1.0](0.1.0.md) | 2026-11-15 | `73771bf` + working tree `0d6de2c` | NOT RECORDED | All 26 fixed; 24 verified |
| [AUD-003](0.1.0.md#aud-003) | [0.1.0](0.1.0.md) | 2026-11-15 | `73771bf` + working-tree diff `158b257` | NOT RECORDED | All 6 fixed and verified |
| [AUD-004](0.1.0.md#aud-004) | [0.1.0](0.1.0.md) | 2026-11-16 | `73771bf` + working-tree diff `c2777f0` | NOT RECORDED | All 3 fixed and verified |
| [AUD-005](0.1.0.md#aud-005) | [0.1.0](0.1.0.md) | 2026-11-16 | `73771bf` + working-tree diff `2d41af8` | NOT RECORDED | All 3 fixed |
| [AUD-006](0.2.0.md#aud-006) | [0.2.0](0.2.0.md) | 2026-11-24 | `b097143` + working-tree diff `38d896b` | NOT RECORDED | All 15 fixed; 14 verified |
| [AUD-007](0.2.0.md#aud-007) | [0.2.0](0.2.0.md) | 2026-11-24 | `b16c64f` | NOT RECORDED | All 4 fixed; 3 verified |
| [AUD-008](0.2.0.md#aud-008) | [0.2.0](0.2.0.md) | 2026-11-24 | `23968f4` + README-only `15643f2` | NOT RECORDED | All 2 fixed; 1 verified, 1 withdrawn |
| [AUD-009](0.2.0.md#aud-009) | [0.2.0](0.2.0.md) | 2026-11-26 | `4ababf9` + working tree `f479115` | FAIL | All 8 fixed; 2 verified |
| [AUD-010](0.2.0.md#aud-010) | [0.2.0](0.2.0.md) | 2026-11-26 | `4ababf9` + working tree `3f25525` | FAIL | All 6 fixed; 2 verified |
| [AUD-011](0.3.0.md#aud-011) | [0.3.0](0.3.0.md) | 2026-11-30 | `8671e17` | FAIL | All 3 fixed and verified |
| [AUD-012](0.3.0.md#aud-012) | [0.3.0](0.3.0.md) | 2026-11-30 | `17b044d` | INCOMPLETE | No findings |
| [AUD-013](0.3.0.md#aud-013) | [0.3.0](0.3.0.md) | 2026-11-30 | `3b41d4e` | NOT RECORDED | Fixed |
| [AUD-014](0.4.0.md#aud-014) | [0.4.0](0.4.0.md) | 2026-12-06 | `2e86902` | INCOMPLETE | All 12 fixed; 11 verified |
| [AUD-015](0.4.0.md#aud-015) | [0.4.0](0.4.0.md) | 2026-12-06 | `d3d5011` | FAIL | All 12 fixed; 10 verified |
| [AUD-016](0.4.0.md#aud-016) | [0.4.0](0.4.0.md) | 2026-12-06 | `1ff6f1c` | INCOMPLETE | All 5 fixed; 4 verified |
| [AUD-017](0.4.0.md#aud-017) | [0.4.0](0.4.0.md) | 2026-12-06 | `1ff6f1c` | INCOMPLETE | All 2 fixed and verified |
| [AUD-018](0.4.0.md#aud-018) | [0.4.0](0.4.0.md) | 2026-12-06 | `2988073` | INCOMPLETE | Fixed |
| [AUD-019](0.5.0.md#aud-019) | [0.5.0](0.5.0.md) | 2026-12-22 | `25c792f` + edits | INCOMPLETE | 20 of 21 verified; BLD001 fixed |
| [AUD-020](0.5.0.md#aud-020) | [0.5.0](0.5.0.md) | 2026-12-22 | `a328cdd` | FAIL | All 12 fixed and verified |
| [AUD-021](0.5.0.md#aud-021) | [0.5.0](0.5.0.md) | 2026-12-22 | `a328cdd` + edits | INCOMPLETE | All 3 fixed and verified |
| [AUD-022](0.5.0.md#aud-022) | [0.5.0](0.5.0.md) | 2026-12-26 | `2740342` | FAIL | All 8 fixed and verified |
| [AUD-023](0.5.1.md#aud-023) | [0.5.1](0.5.1.md) | 2026-12-30 | `a735ca1` + edits | INCOMPLETE | All 7 fixed and verified |
| [AUD-023-R1](0.5.1.md#aud-023-r1) | [0.5.1](0.5.1.md) | 2026-12-30 | `a735ca1` + edits | PASS | 5 new, all fixed and verified |
| [AUD-023-R2](0.5.1.md#aud-023-r2) | [0.5.1](0.5.1.md) | 2026-12-30 | `a735ca1` + edits | PASS | 2 new, both fixed and verified |
| [AUD-023-R3](0.5.1.md#aud-023-r3) | [0.5.1](0.5.1.md) | 2026-12-30 | `a735ca1` + edits | PASS | No new finding |
| [AUD-024](0.5.1.md#aud-024) | [0.5.1](0.5.1.md) | 2026-12-31 | `8e15485` | INCOMPLETE | All 8 fixed and verified |
| [AUD-024-R1](0.5.1.md#aud-024-r1) | [0.5.1](0.5.1.md) | 2026-12-31 | `55ca5ef` + edits | PASS | 3 new, all fixed and verified |
| [AUD-024-R2](0.5.1.md#aud-024-r2) | [0.5.1](0.5.1.md) | 2026-12-31 | `55ca5ef` + edits | PASS | No new finding |
| [AUD-024-R3](0.5.1.md#aud-024-r3) | [0.5.1](0.5.1.md) | 2026-12-31 | `55ca5ef` + edits | PASS | No new finding |

[Test coverage](../COVERAGE.md) holds the measurement of the latest release, made before it; an audit that measured coverage records it for the tree it reviewed. A report's own verdict describes the snapshot it reviewed; each record's register says where each finding stands now.

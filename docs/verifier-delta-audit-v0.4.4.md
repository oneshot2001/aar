# Verifier delta audit — v0.4.3 → v0.4.4 (D-91 and the fixes since the tag)

Gate for the v0.4.4 re-pin (the D-83 part 8 method). Every signed verdict
changes bytes because the verifier version and build identity are signed, so
the audit diffs decoded fields, not bytes.

**Scope.** Everything in `v0.4.3..3eee0e5` that touched a verifier, the corpus
or the spec, not only D-91:

| Commit | Change | Can change a signed verdict |
|---|---|---|
| `ec24406` (GB-2) | pyref no longer crashes on a long run of CBOR tag heads | yes, pyref (it signed none) |
| `6abbba6` (GB-1) | decoded CBOR can no longer pass for the harness's internal failure record; 2 rows | yes, harness |
| `3f22d53` (GB-6) | pyref compares a range proof's `tree_size` with the manifest's `leaf_count` | yes, pyref |
| `53bfc0f` (GB-5) | the harness gives an undecodable COSE item `cbor/malformed` | yes, harness |
| `2aa65b0` (D-82 amendment ar) | spec text: an array or map as a map key is `cbor/malformed` | no, both already did this |
| `aab2fec`, `ee5153e` | order of names in a harness usage message; the trust-policy label in pyref's printed report | no |
| `3eee0e5` (D-91) | five checks on references, status lists and `complete`; 15 rows | yes, both |

The other commits that touched `harness/` or `pyref/` changed tests, fixture
helpers, the KAT runners and their reports, the fuzz tool or the examiner
package.

**Method.** Old side: both verifiers at the tag `v0.4.3` (`f1b51b4`), run from
their own checkout. New side: both verifiers at the v0.4.4 build. Each side
evaluated every row of its own `pyref.kat` enumeration (594 and 611 rows) with
the row's own inputs (`KAT_EVALUATION_TIME`, the row's prior and replay state,
or its relying-party inputs sidecar). The verdict payloads were decoded,
flattened and diffed field by field, and result, reason and first failing step
compared. Rows are paired by path. Both verifiers were diffed old against new,
each under its own identity. The 17 rows v0.4.4 adds were also run through both
v0.4.3 verifiers.

## The 594 existing rows

The counts are the same for pyref and for the harness.

| Measure | Count |
|---|---:|
| Rows evaluated (498 nonconformant, 91 conformant, 5 indeterminate) | 594 |
| `verifier.version` changed (`v0.4.3` → `v0.4.4`) | 594 |
| `verifier.build_digest` changed (the new documented preimage) | 594 |
| `verdict_id` changed (derived from the fields above) | 594 |
| Result, reason or first failing step changed | **0** |
| Bundle bytes changed | **0** |
| Any other payload field changed | **0** |

Rows by directory: `negative` 460 (`negative/stateful` included),
`positive` 64 (`positive/stateful` included), `relying-party` 38,
`class-boundary` 19, `evidence-commit` 6, `countersign` 4, `terminal-state` 3.

On each side the two verifiers agree on result, reason, step and every payload
field outside their own identity (`verifier.product`, `verifier.build_digest`,
`verifier.config_digest`, and the `verdict_id` derived from them).

## The 17 rows v0.4.4 adds

Old codes are what each v0.4.3 verifier returns for the same bytes (no prior
state, empty replay state; evaluation time `1735689800`).

| Row | v0.4.3 harness | v0.4.3 pyref | v0.4.4 (both) |
|---|---|---|---|
| `negative/gb1-forged-failure-bundle` | **conformant**, signed with reason `none` | `schema/unknown-field`@3 | `schema/unknown-field`@3 |
| `negative/gb1-forged-failure-payload` | **conformant**, signed with reason `none` | `schema/unknown-field`@6 | `schema/unknown-field`@6 |
| `negative/d91-prompt-manifest-digest-31-bytes` | conformant | conformant | `schema/digest-size`@6 |
| `negative/d91-prompt-manifest-null` | conformant | conformant | `schema/bad-type`@6 |
| `negative/d91-retrieval-manifest-absent` | conformant | conformant | `schema/missing-field`@6 |
| `negative/d91-retrieval-manifest-digest-text` | conformant | conformant | `schema/bad-type`@6 |
| `negative/d91-tool-transcript-manifest-digest-absent` | conformant | conformant | `schema/missing-field`@6 |
| `negative/d91-status-snapshot-ids-absent` | conformant | conformant | `schema/missing-field`@6 |
| `negative/d91-status-snapshot-ids-map` / `-null` / `-text` | conformant | conformant | `schema/bad-type`@6 |
| `negative/d91-complete-predecessor-uncarried` | conformant | conformant | `bundle/coverage-overclaim`@18 |
| `negative/d91-complete-epoch-unranged` | conformant | conformant | `bundle/coverage-overclaim`@18 |
| `negative/d91-complete-epoch-manifest-uncarried` | conformant | conformant | `bundle/coverage-overclaim`@18 |
| `positive/d91-complete-early-window-no-predecessor` | conformant | conformant | conformant |
| `positive/d91-complete-later-epoch-outside-window` | conformant | conformant | conformant |
| `positive/d91-complete-window-starts-at-open` | conformant | conformant | conformant |

## Changes no corpus row shows

GB-2, GB-5 and GB-6 have a harness test each and no corpus row, so the tables
above cannot show them. Their inputs were run through the same four verifiers.

| Input | v0.4.3 harness | v0.4.3 pyref | v0.4.4 (both) |
|---|---|---|---|
| GB-2: 5,000 one-byte or 3,000 two-byte tag heads, then `00` | `cbor/tag-forbidden`@2 | crash (`RecursionError`), no verdict | `cbor/tag-forbidden`@2 |
| GB-2: 5,000 tag heads, then nothing | `cbor/malformed`@2 | crash (`RecursionError`), no verdict | `cbor/malformed`@2 |
| GB-2: 5,000 tag heads, then `9f` | `cbor/indefinite-length`@2 | crash (`RecursionError`), no verdict | `cbor/indefinite-length`@2 |
| GB-5: a COSE item that does not decode under the profile (3 inputs) | `cose/bad-structure`@6 | `cbor/malformed`@6 | `cbor/malformed`@6 |
| GB-6: a wrong proof `tree_size` in `negative/bundle-range-boundary` (5 inputs) | `bundle/range-proof-invalid`@18 | `bundle/range-boundary`@18 | `bundle/range-proof-invalid`@18 |
| GB-6: one entry's proof `tree_size` off by one in `positive/d91-complete-window-starts-at-open` (17 of 20 such edits; in the other 3 all four answer as the harness does) | `bundle/range-proof-invalid`@18 | **conformant** | `bundle/range-proof-invalid`@18 |

So a v0.4.3 `conformant` can differ under v0.4.4 for a pyref verdict on a bundle
with a wrong proof size, for a harness verdict on the GB-1 shapes, and for either
verifier on the D-91 shapes.

A bundle that was already nonconformant can also report a different first failure.
A D-91 reference or status-list defect now fires at step 6, before `origins` and
before any later step. A D-91 coverage defect now fires at step 18 before
`bundle/selected-receipt-missing` and `bundle/artifact-out-of-scope`.

Corpus after re-pin: 611 rows (`pyref/results-c2.json`), 611 matched, 611
deterministic, 0 divergences.

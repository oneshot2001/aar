# Profile ruling of 2026-12-06 ("design C"): governing text and trial measurements

**Status: ruled, not spec text.** Matthew ruled on 2026-12-06, on Claude's recommendation, and confirmed the ruling as written after the trial build the same day. Nothing under `spec/` or `kats/` has changed and there is no D-number. Until the Claude spec pass writes it into `spec/`, the quoted text below governs two v1.0 freeze blockers in `BACKLOG.md`: "a status snapshot selects its own age and lease limits", and part (a) of "the verdict's profile and scope are not derived from the signed receipts". Where a summary anywhere else differs from the quoted text, the quoted text wins.

## Where it came from

Two rulings on the same problems were written blind on 2026-12-06, each probed, then compared: **A**, by Claude Fable 5.2 (a bundle whose unsigned `claimed_profile` asks for more than its signed labels support fails), and **B**, by Gemini 4 Carbon (it passes, with a lowered `evaluated_profile`). A third reader, Codex `gpt-6.2-astra`, read both rulings, their probes and the code, and returned a third design, **C**. Claude recommended C over its own ruling A. The working files are in the vault under `08-Agent-Output/2026-12-03-aar-carbon-review/solve/` (`COMPARISON.md` first; the third read is `codex-pair-2a/CODEX-VERDICT.md`).

## The design's text

Quoted from the third reader's verdict, section "Changes to the winning design". The only change is that the source citations at the end of each clause are removed, because they point into the reader's working copy. **E** is the evaluated profile.

> 1. **Steps 6 and 8.** Validate the closed credential `profile_limits` map and its literal constants as B specifies. At step 8, keep the existing all-snapshot content pass, then the dangling-reference passes. For each snapshot take the strictest numeric age and lease bounds from its label, its resolved subject credential, and every recognized signed decision citing it. Exclude the wrapper. Preserve lease-before-staleness precedence and use-time revocation.
>
> 2. **Step 13, per act.** Keep the agreed enum and undispatched-permit checks. Apply D-66 at its current position within each dispatch, selected solely by its permitting decision. Preserve the life-safety exception. Emit `refused_pre_dispatch` only when that refused attempt has one `authorized_by` parent resolving to an AAR-3 decision and its signed `authorization_id` and `decision_commitment` match. A refusal lacking that linkage remains eligible to pass with no AAR-3 observation.
>
> 3. **End of step 13, in receipt order.** For every AAR-2A or AAR-3 authorization whose label contributes to the verdict, including a deny, require a cited snapshot for the **exact credential** resolved for that receipt at step 6. No such citation yields `credential/status-missing`. Then require the EP credential and at least one such cited snapshot to declare the tight AAR-2A/3 limits, else `profile/unsupported`. A fresh AAR-1 snapshot alone consequently fails even at 100 seconds: the issuer committed to the loose status regime. AAR-2A and AAR-3 status labels both suffice because their wire limits are identical. The delegation separately controls the exact permitted action profile. This is an explicit v1.0 interpretation of those labels.
>
> 4. **Bundle result.** After those checks, compute E as the minimum validated signed decision profile across all carried authorizations, or AAR-1 if none, using `1 < 2 < 2A < 3` for this comparison. If the wrapper request exceeds E, return `nonconformant`, `profile/unsupported` at step 13. Otherwise continue. On eventual success sign `requested_profile = claimed_profile` and `evaluated_profile = E`. On any failure retain `below_AAR-1`. Define E as the level supported across the carried decisions in the signed scope. Print both fields beside `Result` in both CLIs.
>
> 5. **Freeze gate.** Pin signed-byte comparisons for under- and overrequests, mixed decisions, no decisions, wrong-subject and uncited snapshots, a fresh loose-label snapshot, and an unrelated high-tier decision beside a refusal. Rebuild the wrapper-only journal fixtures with genuine signed AAR-3 decisions. Staple status in demo S1 and S3. B’s 594-row sweep found zero result/reason/expected-step changes and 12 lowered profiles. A’s demo run found both goldens fail when coverage is enabled. Neither measurement establishes cross-implementation verdict-byte equality for C. Use the existing gate with matched verifier identity and caller inputs.

## The two parts the text takes by reference

Clause 1 says "as B specifies" and clause 2 says "the agreed enum and undispatched-permit checks". They are:

- **Step 6.** At step 6, after the credential's `path` and before its fixed-size IDs, check `profile_limits` in this order. Require a map (`schema/bad-type`), reject unlisted keys (`schema/unknown-field`), then reject missing keys (`schema/missing-field`). Require `profile` to be text (`schema/bad-type`) and one of the four profiles (`schema/enum-unknown`). Check `status_max_age_s`, `lease_max_s` and `anchor_max_cadence_s` in that order for unsigned-integer type (`schema/bad-type`), then for equality to the selected profile's CDDL literals (`schema/enum-unknown`). Relying-party verifier credentials inherit this check. Neither verifier reads inside it today, and a credential labelled AAR-2A with 86,400 s numbers verifies conformant.
- **Step 13.** Validate a dispatched permit's `decision.profile` and every entry of its embedded delegation's `scope.allowed_profiles` against the four profiles (`delegation/scope`). After the undispatched eligible attempts, check the remaining authorizations in receipt order: for `permit` and `permit_with_approval`, first require a matching embedded delegation (`graph/dominator-missing`), then a valid allowed-profile list that contains the decision profile (`delegation/scope`); for `deny`, validate the decision profile (`delegation/scope`). A decision labelled `AAR-9` verifies conformant today.

Clause 3 amends D-75 for decisions labelled AAR-2A or AAR-3. `profile/unsupported` is a new reason code.

## Confirmed after the trial

The trial put a cost or a consequence on three points of the text. Matthew kept the text on each (2026-12-06, on Claude's recommendation):

1. **A bundle that carries no authorization is AAR-1** (clause 4). The other default, "it takes the request", was run as a variant: only the 7 wrapper-only AAR-3 rows below change, but a bundle with no decision that asks for AAR-3 gets a signed conformant verdict with `evaluated_profile: AAR-3`.
2. **A retained earlier bundle gets no exemption from the request comparison.** D-87 already holds each retained bundle to steps 1 to 19 (`spec/CONFORMANCE.md:1255-1256`). Exempting them was run as a second variant: no row is refused and 24 rows change instead of 33.
3. **The AAR-3 decision behind `refused_pre_dispatch` may be a deny** (clause 2 says "AAR-3 decision"). A refusal whose only AAR-3 decision is its linked deny, under a delegation that allows only AAR-2A, is reported as refused before dispatch by both verifiers, with equal bytes. Of the three, this is the one to look at again in the spec pass.

## Trial build, measured 2026-12-06

Design C was built in both verifiers on a local trial branch. The branch is not in this repository; nothing under `spec/` or `kats/` was edited and no committed result file was rewritten. The runs, the builder's report and the gate ruling are in the vault under `08-Agent-Output/2026-12-06-aar-design-c-trial/` (`GATE.md` first).

**Agreement.** The 594 corpus rows of `pyref/results-c2.json` supplied 556 distinct evaluated inputs. With matched verifier identity and caller inputs, both verifiers produced equal signed verdict bytes on 584 row comparisons and refused the other 10 with the same caller-input message. For 32 standalone rows the cross-verifier comparison used a shared containing bundle. The comparison against each standalone pin used Python's standalone evaluation. Of 68 trial cases, 64 carry an expectation and meet it in both verifiers with equal bytes; the other 4 record the two verifier disagreements filed in `BACKLOG.md` on the same day, which exist on `main` and are not passes. The corpus numbers were reproduced by Claude and, twice, by a Codex finding pass.

**What changes against the committed pins.** 33 of the 594 rows; 561 are byte-identical.

| Cause | Rows | What happens |
|---|---|---|
| The request says AAR-3 over decisions signed AAR-2A | 7 | 4 conformant vectors fail `profile/unsupported` at step 13; 3 journal negatives fail for a different reason |
| No authorization, request AAR-2A | 16 | 7 conformant vectors fail `profile/unsupported` at step 13; 9 negatives fail there before their intended failure at step 19 or 20 |
| A retained earlier bundle with no authorization and request AAR-2A | 10 | both verifiers refuse the caller's prior state and sign no verdict; 4 of these rows were conformant, 6 nonconformant |

So 15 conformant vectors stop being conformant.

**The three journal negatives.** As committed (request AAR-3, decisions AAR-2A) they no longer reach `journal/uncommitted-dispatch`: `journal-uncommitted-dispatch` fails `profile/unsupported`, `journal-array-order-uncommitted-first` fails `delegation/scope`, and `d90-order-journal-before-later-refused-dispatch` fails `graph/dominator-missing`, each at step 13. Rebuilt with decisions signed AAR-3, each fails `journal/uncommitted-dispatch` at step 13 again.

**The 26 decision-free rows.** Lowering only the unsigned `claimed_profile` to AAR-1, in 17 bundles and 10 prior-state files (one row needs both), with nothing re-signed, restores the expected result and reason on all 26 rows, with equal signed bytes in both verifiers. Failure steps match the sidecar where supplied and the committed pin for the seven rows whose sidecars omit the step. Their verdict pins change: the request and the digest of the supplied retained bundles are both part of the signed verdict.

**The 7 wrapper-only AAR-3 vectors whose pins change.** Five were rebuilt in the trial with decisions signed AAR-3 and give the result their sidecars expect again: the three journal negatives, `journal-life-safety-degraded` and `journal-refusal-conformant`. `origin-aar3-refused-and-untrusted` and `repair-d69-anchor-basis-same-operator` carry Merkle material (the second also an anchor and an epoch manifest), need the fixture generators, and were not rebuilt. No committed vector carries a decision signed AAR-3 today: 996 of the 998 authorization decisions in the 541 bundle files under `kats/` are signed AAR-2A.

**Existing suites on the trial branch.** 31 tests fail there and none on `main`, each on a corpus row or demo bundle the ruling changes on purpose; none reports the two verifiers disagreeing. `pyref.schema_kat` stops when a retained bundle is refused as caller input. The differential fuzz driver stops at its corpus baseline because the trial outcomes differ from the committed pins. The demo's golden S1 and S3 bundles fail `credential/status-missing` at step 13, because the demo signs AAR-3 decisions and staples no status snapshot (clause 5).

**Size.** Both pinned verifier files shrink (`harness/verifier.ts` 138,150 to 136,080 bytes, `pyref/verifier.py` 120,749 to 118,611), with the new logic in two new modules on each side.

**Implementation details and consequences observed in the trial:**

- A decision is "recognized" at step 8 when it sits in an authorization receipt, cites the snapshot, and names one of the four profiles. A decision naming an unknown profile adds no bound at step 8 and fails at step 13.
- Clause 3 checks each AAR-2A or AAR-3 authorization, including a deny, in receipt order. It checks coverage and then limits before moving to the next qualifying authorization.
- E counts a deny: an AAR-1 deny beside an AAR-2A permit makes the bundle AAR-1.

## Owed before spec text

1. **Fixtures.** Lower the request in the 17 bundles and 10 prior-state files. Rebuild all nine wrapper-only AAR-3 fixtures with signed AAR-3 decisions. Seven change against the committed pins. The other two are `journal-life-safety-unbound`, whose signed rebuild retained `receipt/hazard-class-unbound` at step 10 in the trial, and `d90-life-safety-degraded-under-deny`, whose stated test premise is an AAR-3 degraded dispatch. The two fixtures carrying Merkle material need their generators. Regenerate the pins.
2. **Demo.** Staple status snapshots for the AAR-3 decisions in S1 and S3.
3. **Spec.** Text for steps 6, 8 and 13; a reason-code row for `profile/unsupported`; the D-75 amendment; a D-number. v1.0 allows the fixed numbers only, so the CDDL comment "A shorter value may be issued, never a longer one" (`spec/aar-core.cddl:745-746`) is deleted or reworded: the literals beside it already forbid a shorter value.
4. **Vectors.** The freeze-gate list of clause 5, pinned as signed-byte comparisons. KAT candidates from B's probes: five snapshot cases and seven malformed-`profile_limits` cases, under `carbon-core/` in the first vault folder above. One control the finding pass asked for and ran: the case where a citing decision supplies the tight bound, with its citations cleared. As built it fails `credential/status-missing` at step 13; a verifier that applied every decision's bound to every snapshot would fail `credential/status-stale` at step 8.
5. **The two verifier disagreements** are tracked as v1.0 freeze blockers in `BACKLOG.md`. On the trial, TypeScript signed `evaluated_profile: AAR-2A` for the committed-seed authorization case and `evaluated_profile: AAR-3` for the variant with signed AAR-3 decisions. Python rejected both at step 10.
6. **Command-line output.** Both tools print the requested and the evaluated profile beside the result (clause 4). The TypeScript tool prints neither today.

Not carried over: the trial's comparison scripts did not pass review as a gate (a verifier broken on purpose could still print a pass), and they are not proposed for this repository.

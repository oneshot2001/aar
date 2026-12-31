// D-91: inference manifest references and a decision's status_snapshot_ids are typed at step 6, and
// complete coverage is refused when a carried owner's first epoch names an uncarried predecessor and
// opens after the window starts, a carried epoch with an entry in the window has no range, or a carried
// receipt in the window belongs to an epoch whose manifest is not carried. Every row and order case runs through both verifiers.
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { CborValue, encodeCbor, equalBytes, toHex } from "./cbor";
import { deterministicId } from "./crypto";
import { keepReceipts, Obj } from "./mutate";
import { makeCompleteRange } from "./mutate-graph";
import { base, buildStrictRefsFixtures, buildStrictRefsPositiveFixtures, completeFrom, dropSelectedLeaf, editDecisions, editInference, foreignReceipt, manifestOf, nextEpoch, predecessorGap, secondOwner, setWindow, shortDigest } from "./strict-refs-fixtures";
import { verifyBundle } from "./verifier";

const root = join(import.meta.dir, "..");
const AT = 1_735_689_800;
type Outcome = [result: string, code: string | null, step: number | null];
const PASS: Outcome = ["conformant", null, null];
const fail = (code: string, step: number): Outcome => ["nonconformant", code, step];

const ROWS: Record<string, Outcome> = {
  "d91-prompt-manifest-digest-31-bytes": fail("schema/digest-size", 6),
  "d91-retrieval-manifest-digest-text": fail("schema/bad-type", 6),
  "d91-tool-transcript-manifest-digest-absent": fail("schema/missing-field", 6),
  "d91-prompt-manifest-null": fail("schema/bad-type", 6),
  "d91-retrieval-manifest-absent": fail("schema/missing-field", 6),
  "d91-status-snapshot-ids-text": fail("schema/bad-type", 6),
  "d91-status-snapshot-ids-null": fail("schema/bad-type", 6),
  "d91-status-snapshot-ids-map": fail("schema/bad-type", 6),
  "d91-status-snapshot-ids-absent": fail("schema/missing-field", 6),
  "d91-complete-predecessor-uncarried": fail("bundle/coverage-overclaim", 18),
  "d91-complete-epoch-unranged": fail("bundle/coverage-overclaim", 18),
  "d91-complete-epoch-manifest-uncarried": fail("bundle/coverage-overclaim", 18),
  "d91-complete-window-starts-at-open": PASS,
  "d91-complete-early-window-no-predecessor": PASS,
  "d91-complete-later-epoch-outside-window": PASS,
};

const both42and43 = (bundle: Obj): void => makeCompleteRange(bundle, [manifestOf(bundle, 42), manifestOf(bundle, 43)]);
// Receipts 1 and 2 are dropped: nothing selected in a later window reaches them.
const FOREIGN_AT = 1_735_689_703;
function foreignWindow(bundle: Obj, window: { committed_from?: number; committed_until?: number }): void {
  foreignReceipt(bundle);
  if (window.committed_from !== undefined) keepReceipts(bundle, (receipt) => ![1, 2].includes((receipt.binding as Obj).epoch_seq as number));
  setWindow(bundle, window); makeCompleteRange(bundle);
}
const only43 = (bundle: Obj): void => makeCompleteRange(bundle, [manifestOf(bundle, 43)]);

const CASES: [name: string, expected: Outcome, mutation: (bundle: Obj) => void][] = [
  ["the third reference's 31-byte digest before an unknown origin", fail("schema/digest-size", 6),
    (b) => editInference(b, (body) => { shortDigest(body, "tool_transcript_manifest"); body.origins = ["nonsense"]; })],
  ["a null retrieval reference before a 31-byte tool transcript digest", fail("schema/bad-type", 6),
    (b) => editInference(b, (body) => { body.retrieval_manifest = null; shortDigest(body, "tool_transcript_manifest"); })],
  ["no model and a 31-byte prompt digest: not an inference body", fail("receipt/kind-body-mismatch", 10),
    (b) => editInference(b, (body) => { delete body.model; shortDigest(body, "prompt_manifest"); })],
  ["no conclusion and no prompt reference: not an inference body", fail("receipt/kind-body-mismatch", 10),
    (b) => editInference(b, (body) => { delete body.conclusion; delete body.prompt_manifest; })],
  ["an unknown decision before a text status list", fail("schema/enum-unknown", 6),
    (b) => editDecisions(b, (decision) => { decision.decision = "hold"; decision.status_snapshot_ids = "none"; })],
  ["the predecessor gap before a missing selected receipt", fail("bundle/coverage-overclaim", 18), (b) => { predecessorGap(b); dropSelectedLeaf(b); }],
  ["the same missing selected receipt with no gap", fail("bundle/selected-receipt-missing", 18), (b) => { completeFrom(b, 1); dropSelectedLeaf(b); }],
  ["valid_subset with the same gap", PASS, (b) => { predecessorGap(b); b.coverage = "valid_subset"; b.ranges = []; }],
  ["a later epoch whose predecessor is carried, both ranged", PASS, (b) => { nextEpoch(b); both42and43(b); }],
  ["a second owner's first epoch names an uncarried predecessor; it has no entry in the window and no range", fail("bundle/coverage-overclaim", 18), (b) => {
    setWindow(b, { committed_until: nextEpoch(b, { carried: false, owner: secondOwner(b), predecessor: deterministicId("d91:uncarried-predecessor") }) });
    makeCompleteRange(b, [manifestOf(b, 42)]);
  }],
  ["nothing missing, but an epoch with entries in the window has no range", fail("bundle/coverage-overclaim", 18), (b) => { nextEpoch(b); only43(b); }],
  ["an unranged epoch before a missing selected receipt", fail("bundle/coverage-overclaim", 18), (b) => { nextEpoch(b); dropSelectedLeaf(b); makeCompleteRange(b, [manifestOf(b, 42)]); }],
  ["the missing receipt with both epochs ranged", fail("bundle/selected-receipt-missing", 18), (b) => { nextEpoch(b); dropSelectedLeaf(b); both42and43(b); }],
  ["the missing receipt and the unranged epoch under valid_subset", PASS, (b) => { nextEpoch(b); dropSelectedLeaf(b); only43(b); b.coverage = "valid_subset"; }],
  ["an unranged epoch whose only entry in the window is committed at committed_from", fail("bundle/coverage-overclaim", 18), (b) => {
    nextEpoch(b);
    setWindow(b, { committed_from: Math.max(...((manifestOf(b, 42).receipt_index as Obj).entries as Obj[]).map((entry) => entry.committed_at as number)) });
    only43(b);
  }],
  ["a receipt whose epoch manifest is not carried, under valid_subset", PASS, (b) => { foreignReceipt(b); }],
  ["that receipt, with another epoch of the same owner carried", fail("bundle/coverage-overclaim", 18), (b) => {
    setWindow(b, { committed_until: nextEpoch(b, { carried: false, owner: foreignReceipt(b), predecessor: null }) });
    makeCompleteRange(b, [manifestOf(b, 42)]);
  }],
  ["that receipt committed at committed_from", fail("bundle/coverage-overclaim", 18), (b) => foreignWindow(b, { committed_from: FOREIGN_AT })],
  ["that receipt committed one second before committed_from", PASS, (b) => foreignWindow(b, { committed_from: FOREIGN_AT + 1 })],
  ["that receipt committed one second before committed_until", fail("bundle/coverage-overclaim", 18), (b) => foreignWindow(b, { committed_until: FOREIGN_AT + 1 })],
  ["that receipt committed at committed_until, and unreachable", fail("bundle/artifact-out-of-scope", 18), (b) => foreignWindow(b, { committed_until: FOREIGN_AT })],
  ["that receipt before a missing selected receipt", fail("bundle/coverage-overclaim", 18), (b) => { foreignReceipt(b); dropSelectedLeaf(b); makeCompleteRange(b); }],
];

const PYREF = `
import json, sys
from pyref.verifier import evaluate
for line in sys.stdin:
    r = evaluate(bytes.fromhex(line), evaluated_at=int(sys.argv[1]))
    print(json.dumps([r.result, None if r.reason == "none" else r.reason, r.report["first_failure_step"]]))
`;

// One line per bundle and verifier, so a failure names each one that differs.
function outcomes(bundles: [name: string, bytes: Uint8Array][]): string[] {
  const run = Bun.spawnSync(["python3", "-E", "-B", "-c", PYREF, String(AT)], { cwd: root, stdin: new TextEncoder().encode(bundles.map(([, bytes]) => `${toHex(bytes)}\n`).join("")) });
  if (run.exitCode !== 0) throw new Error(run.stderr.toString());
  const python = run.stdout.toString().trimEnd().split("\n");
  return bundles.flatMap(([name, bytes], index) => {
    const result = verifyBundle(bytes, { evaluationTime: AT });
    return [line(name, "harness", result.ok ? PASS : [result.result, result.reason, result.step]), line(name, "pyref", JSON.parse(python[index]!))];
  });
}
const line = (name: string, verifier: string, outcome: Outcome): string => `${name} | ${verifier} | ${JSON.stringify(outcome)}`;
const both = ([name, outcome]: [string, Outcome]): string[] => [line(name, "harness", outcome), line(name, "pyref", outcome)];

test("every D-91 row is the committed fixture and ends as written here in both verifiers", () => {
  const rows = [...buildStrictRefsFixtures(), ...buildStrictRefsPositiveFixtures()];
  for (const { filename, bytes, descriptor } of rows) {
    const path = join(root, "kats", "expected_step" in descriptor ? "negative" : "positive", filename);
    expect(equalBytes(readFileSync(`${path}.cbor`), bytes), filename).toBe(true);
    expect(JSON.parse(readFileSync(`${path}.json`, "utf8")), filename).toEqual(descriptor);
    expect([descriptor.expected_result, descriptor.expected_code, "expected_step" in descriptor ? descriptor.expected_step : null] as unknown, filename).toEqual(ROWS[filename]);
  }
  expect(outcomes(rows.map(({ filename, bytes }) => [filename, bytes]))).toEqual(Object.entries(ROWS).flatMap(both));
}, 180_000);

test("the D-91 checks run in their stated order and leave their neighbours alone, in both verifiers", () => {
  const bundles = CASES.map(([name, , mutation]): [string, Uint8Array] => { const bundle = base(); mutation(bundle); return [name, encodeCbor(bundle)]; });
  expect(outcomes(bundles)).toEqual(CASES.flatMap(([name, expected]) => both([name, expected])));
}, 180_000);

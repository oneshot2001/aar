// The D-91 rows (inference manifest references and a decision's status_snapshot_ids are
// typed at step 6; at step 18 complete coverage is refused when the first carried epoch
// names an uncarried predecessor and opens after the window starts, when a carried epoch with
// an index entry in the window has no range, or when a carried receipt in the window belongs
// to an epoch whose manifest is not carried), written by generate-negative.ts. Kept out of negative-fixtures.ts, which the size ratchet pins.
// Rows start from bundle-valid-subset; receipt edits cascade through rewriteD78Receipts.
import { CborValue, decodeCbor, encodeCbor } from "./cbor";
import { deterministicId, domainHash, hash, id16, signDetached } from "./crypto";
import { buildFixtures } from "./fixtures";
import { promotedRoot } from "./merkle";
import { artifacts, clone, contentType, keepReceipts, mutateArtifact, Obj, payload, rebuildManifest, recalcSelector, receiptList, resign, sortArtifacts, withoutField } from "./mutate";
import { makeCompleteRange, reindexCarried, rewriteD78Receipts } from "./mutate-graph";
import type { NegativeFixture } from "./negative-fixtures";
import { TEST_KEYS, TestKeyName } from "./testkeys";

export const base = (): Obj => decodeCbor(buildFixtures().kats.find((item) => item.filename === "bundle-valid-subset")!.bytes, { strict: true }) as Obj;

export function editInference(bundle: Obj, mutation: (body: Obj) => void): void {
  rewriteD78Receipts(bundle, (receipt) => { if (receipt.kind === "inference") mutation(receipt.body as Obj); });
  reindexCarried(bundle);
}
export function editDecisions(bundle: Obj, mutation: (decision: Obj) => void): void {
  rewriteD78Receipts(bundle, (receipt) => {
    if (receipt.kind !== "authorization") return;
    const decision = (receipt.body as Obj).decision as Obj;
    mutation(decision);
    decision.decision_commitment = domainHash("AAR-DECISION-RECORD-v1", withoutField(decision, "decision_commitment"));
  });
  reindexCarried(bundle);
}
export const shortDigest = (body: Obj, name: string): void => { const reference = body[name] as Obj; reference.digest = (reference.digest as Uint8Array).slice(0, 31); };

// The one carried manifest and its open event name an epoch the bundle leaves out.
export function namePredecessor(bundle: Obj): void {
  const predecessor = deterministicId("d91:uncarried-predecessor");
  mutateArtifact(bundle, "epoch_events", (event) => event.event === "open", (event) => { (event.body as Obj).predecessor_manifest_digest = predecessor; });
  rebuildManifest(bundle, (manifest) => { manifest.predecessor_manifest_digest = predecessor; }, true);
}
// Complete coverage over a window starting `early` seconds before the carried epoch opens.
export function completeFrom(bundle: Obj, early: number): void {
  (bundle.selector as Obj).committed_from = (payload((artifacts(bundle).epoch_manifests as CborValue[])[0]!).opened_at as number) - early;
  recalcSelector(bundle);
  makeCompleteRange(bundle);
}
export function predecessorGap(bundle: Obj): void { namePredecessor(bundle); completeFrom(bundle, 1); }
export const dropSelectedLeaf = (bundle: Obj): void => keepReceipts(bundle, (receipt) => !(receipt.kind === "action_attempt" && (receipt.body as Obj).disposition === "not_dispatched"));

export const manifestOf = (bundle: Obj, epochId: number): Obj => (artifacts(bundle).epoch_manifests as CborValue[]).map(payload).find((manifest) => manifest.epoch_id === epochId)!;
export function setWindow(bundle: Obj, window: { committed_from?: number; committed_until?: number }): void { Object.assign(bundle.selector as Obj, window); recalcSelector(bundle); }

// Carry epoch 43: it opens when epoch 42 closes, closes 60 seconds later, and lists one receipt of its
// own, a root observation committed 10 seconds in, which the bundle carries unless `carried` is false.
// Epoch 42's owner holds it and chains it to epoch 42 unless told otherwise; `predecessor: null` names none.
export function nextEpoch(bundle: Obj, { carried = true, owner = "ep_signing", predecessor }: { carried?: boolean; owner?: TestKeyName; predecessor?: Uint8Array | null } = {}): number {
  const { epoch_manifests, epoch_events } = artifacts(bundle) as Record<string, CborValue[]>;
  const manifestEnvelope = epoch_manifests![0]!; const last = payload(manifestEnvelope);
  const opened = last.closed_at as number; const committedAt = opened + 10;
  const own: Obj = { epoch_id: 43, epoch_owner_kid: TEST_KEYS[owner].kid };
  const link: Obj = predecessor === null ? {} : { predecessor_manifest_digest: predecessor ?? hash((manifestEnvelope as Uint8Array[])[0]!) };

  const source = receiptList(bundle).find((envelope) => payload(envelope).kind === "observation" && payload(envelope).root !== undefined)!;
  const receipt = clone(payload(source));
  Object.assign(receipt.binding as Obj, own, { epoch_seq: 0 });
  Object.assign(receipt.emission as Obj, { issuer_seq: 120, committed_at: committedAt });
  (receipt.freshness as Obj).nonce = id16("d91:next-epoch-nonce"); // same request, so the same invocation
  const signed = resign(source, receipt, true);
  if (carried) { receiptList(bundle).push(signed); sortArtifacts(bundle, "receipts"); }

  const index = last.receipt_index as Obj;
  const template = (index.entries as Obj[]).find((entry) => entry.epoch_seq === (payload(source).binding as Obj).epoch_seq)!;
  const entry: Obj = { ...template, leaf_index: 0, receipt_id: payload(signed).receipt_id!, issuer_seq: 120, epoch_seq: 0, committed_at: committedAt };
  const manifest: Obj = { ...clone(last), ...own, ...link, opened_at: opened, closed_at: opened + 60, anchor_deadline: opened + 60 + 86_400, item_count: 1, sequence_span: { first: 0, last: 0 },
    receipt_index: { ...index, leaf_count: 1, entries: [entry], root: promotedRoot([domainHash("AAR-MANIFEST-INDEX-LEAF-v1", entry)], "AAR-MANIFEST-INDEX-NODE-v1") } };
  manifest.manifest_id = domainHash("AAR-EPOCH-MANIFEST-ID-v1", withoutField(manifest, "manifest_id"));
  epoch_manifests!.push(signDetached(manifest, contentType(manifestEnvelope), owner).envelope);
  sortArtifacts(bundle, "epoch_manifests");

  const eventOf = (name: string): CborValue => epoch_events!.find((envelope) => payload(envelope).event === name)!;
  const sign = (envelope: CborValue, changes: Obj, body: Obj): Uint8Array[] => {
    const event: Obj = { ...clone(payload(envelope)), ...own, ...changes };
    Object.assign(event.body as Obj, body);
    event.event_id = domainHash("AAR-EPOCH-EVENT-ID-v1", withoutField(event, "event_id"));
    return signDetached(event, contentType(envelope), owner).envelope as Uint8Array[];
  };
  const open = sign(eventOf("open"), { occurred_at: opened }, link);
  const close = sign(eventOf("close"), { occurred_at: opened + 60, previous_event_digest: hash(open[0]!) }, { manifest_id: manifest.manifest_id!, item_count: 1, last_epoch_seq: 0, anchor_deadline: manifest.anchor_deadline! });
  epoch_events!.push(open, close);
  sortArtifacts(bundle, "epoch_events");
  return committedAt;
}

// The root issues a second owner's credential, so that owner can sign an epoch.
export function secondOwner(bundle: Obj): TestKeyName {
  const owner = "d77_outsider";
  const credentials = artifacts(bundle).credentials as CborValue[];
  const credential: Obj = { ...clone(credentials.map(payload).find((p) => p.key_usage === "ep_signing")!), subject_kid: TEST_KEYS[owner].kid, public_key: TEST_KEYS[owner].spki };
  credential.credential_id = domainHash("AAR-CREDENTIAL-ID-v1", withoutField(credential, "credential_id"));
  credentials.push(signDetached(credential, "application/aar-credential+cbor;v=0.2", "credential_issuing").envelope);
  sortArtifacts(bundle, "credentials");
  return owner;
}

// The observation the selected inference read (epoch_seq 3) belongs to a second owner's epoch 42, and that
// owner's manifest is not carried; the first owner's manifest no longer lists it.
export function foreignReceipt(bundle: Obj): TestKeyName {
  const owner = secondOwner(bundle);
  rewriteD78Receipts(bundle, (receipt) => { const binding = receipt.binding as Obj; if (binding.epoch_seq === 3) binding.epoch_owner_kid = TEST_KEYS[owner].kid; });
  reindexCarried(bundle);
  rebuildManifest(bundle, (manifest) => {
    const index = manifest.receipt_index as Obj;
    const entries = (index.entries as Obj[]).filter((entry) => entry.epoch_seq !== 3).map((entry, leaf_index) => ({ ...entry, leaf_index }));
    manifest.item_count = entries.length;
    manifest.receipt_index = { ...index, leaf_count: entries.length, entries, root: promotedRoot(entries.map((entry) => domainHash("AAR-MANIFEST-INDEX-LEAF-v1", entry)), "AAR-MANIFEST-INDEX-NODE-v1") };
  }, true);
  return owner;
}

export function buildStrictRefsFixtures(): NegativeFixture[] {
  const row = (name: string, code: string, step: number, description: string, mutation: (bundle: Obj) => void): NegativeFixture => {
    const bundle = base(); mutation(bundle);
    return { filename: name, bytes: encodeCbor(bundle), descriptor: { name, expected_code: code, mutation_description: description, expected_result: "nonconformant", expected_step: step } };
  };
  const reference = (name: string, code: string, description: string, mutation: (body: Obj) => void) => row(name, code, 6, `The inference body's ${description} (receipts re-identified, re-signed, re-indexed).`, (b) => editInference(b, mutation));
  const statusIds = (label: string, code: string, value: CborValue | undefined) => row(`d91-status-snapshot-ids-${label}`, code, 6,
    `Every authorization decision's status_snapshot_ids is ${label} (commitments recomputed and carried); it must be an array.`,
    (b) => editDecisions(b, (decision) => { if (value === undefined) delete decision.status_snapshot_ids; else decision.status_snapshot_ids = value; }));
  return [
    reference("d91-prompt-manifest-digest-31-bytes", "schema/digest-size", "prompt_manifest.digest is 31 bytes", (body) => shortDigest(body, "prompt_manifest")),
    reference("d91-retrieval-manifest-digest-text", "schema/bad-type", "retrieval_manifest.digest is text", (body) => { (body.retrieval_manifest as Obj).digest = "digest"; }),
    reference("d91-tool-transcript-manifest-digest-absent", "schema/missing-field", "tool_transcript_manifest has no digest", (body) => { delete (body.tool_transcript_manifest as Obj).digest; }),
    reference("d91-prompt-manifest-null", "schema/bad-type", "prompt_manifest is null", (body) => { body.prompt_manifest = null; }),
    reference("d91-retrieval-manifest-absent", "schema/missing-field", "retrieval_manifest is absent", (body) => { delete body.retrieval_manifest; }),
    statusIds("text", "schema/bad-type", "none"),
    statusIds("null", "schema/bad-type", null),
    statusIds("map", "schema/bad-type", {}),
    statusIds("absent", "schema/missing-field", undefined),
    row("d91-complete-predecessor-uncarried", "bundle/coverage-overclaim", 18,
      "Complete coverage from one second before the only carried epoch opens, while its signed manifest names a predecessor the bundle leaves out.", predecessorGap),
    row("d91-complete-epoch-unranged", "bundle/coverage-overclaim", 18,
      "Complete coverage with two carried epochs and a range over the second only; the first epoch's signed index lists a receipt in the window that the bundle does not carry.",
      (b) => { nextEpoch(b); dropSelectedLeaf(b); makeCompleteRange(b, [manifestOf(b, 43)]); }),
    row("d91-complete-epoch-manifest-uncarried", "bundle/coverage-overclaim", 18,
      "Complete coverage with a range over the only carried manifest; one carried receipt in the window belongs to a second owner's epoch, whose manifest the bundle does not carry.",
      (b) => { foreignReceipt(b); makeCompleteRange(b); }),
  ];
}

export function buildStrictRefsPositiveFixtures() {
  const row = (filename: string, description: string, mutation: (bundle: Obj) => void) => {
    const bundle = base(); mutation(bundle);
    return { filename, bytes: encodeCbor(bundle), descriptor: { name: filename, object_type: "bundle" as const, expectation: "conformant" as const, expected_result: "conformant" as const, expected_code: null, mutation_description: description } };
  };
  return [
    row("d91-complete-window-starts-at-open", "Complete coverage from the second the only carried epoch opens; its manifest names an uncarried predecessor, which the window does not reach.", (b) => { namePredecessor(b); completeFrom(b, 0); }),
    row("d91-complete-early-window-no-predecessor", "Complete coverage from one second before the only carried epoch opens; its manifest names no predecessor, so no epoch is left out.", (b) => completeFrom(b, 1)),
    row("d91-complete-later-epoch-outside-window", "Complete coverage with a range over the first carried epoch only; the second epoch's one index entry is committed at committed_until, outside the half-open window, so it needs no range.",
      (b) => { setWindow(b, { committed_until: nextEpoch(b, { carried: false }) }); makeCompleteRange(b, [manifestOf(b, 42)]); }),
  ];
}

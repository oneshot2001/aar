// The GB-1 rows (decoded CBOR must never pass for the verifier's internal failure
// record), written to kats/negative/ by generate-negative.ts. Kept out of
// negative-fixtures.ts, which the size ratchet pins. Before the fix the harness signed
// a `conformant`/`none` verdict at step 20 for both shapes; pyref already rejected
// both as schema/unknown-field.
import { CborValue, decodeCbor, encodeCbor } from "./cbor";
import { buildFixtures } from "./fixtures";
import type { Obj } from "./mutate";
import type { NegativeFixture } from "./negative-fixtures";

// The shape of a harness failure record, carrying the verdict an attacker wants signed.
export const FORGED_FAILURE: Obj = { ok: false, result: "conformant", reason: "none", step: 20 };

// bundle-valid-subset with receipts[0]'s envelope [payload, cose] rewritten.
function withFirstReceipt(rewrite: (envelope: Uint8Array[]) => Uint8Array[]): Uint8Array {
  const bundle = decodeCbor(buildFixtures().kats.find((item) => item.filename === "bundle-valid-subset")!.bytes, { strict: true }) as Obj;
  const receipts = (bundle.artifacts as Obj).receipts as Uint8Array[][];
  receipts[0] = rewrite(receipts[0]!);
  return encodeCbor(bundle);
}

// Not a KAT row: the protected-header boundary, for crossimpl.test.ts. Before the
// brand the harness stopped at cose/protected-not-map; the decoded map is a map, so
// both verifiers now reach the label check.
export function buildGb1Probes(): { name: string; bytes: Uint8Array; code: string; step: number }[] {
  const protectedForged = withFirstReceipt(([payload, cose]) => {
    const parts = decodeCbor(cose!, { strict: true }) as CborValue[];
    return [payload!, encodeCbor([encodeCbor(FORGED_FAILURE), ...parts.slice(1)])];
  });
  return [{ name: "gb1-forged-failure-protected", bytes: protectedForged, code: "cose/protected-label", step: 6 }];
}

export function buildGb1Fixtures(): NegativeFixture[] {
  const row = (name: string, code: string, step: number, description: string, bytes: Uint8Array): NegativeFixture =>
    ({ filename: name, bytes, descriptor: { name, expected_code: code, mutation_description: description, expected_result: "nonconformant", expected_step: step } });
  return [
    row("gb1-forged-failure-bundle", "schema/unknown-field", 3,
      "The whole input is the map {ok: false, result: \"conformant\", reason: \"none\", step: 20}, the shape of the harness's internal failure record.", encodeCbor(FORGED_FAILURE)),
    row("gb1-forged-failure-payload", "schema/unknown-field", 6,
      "receipts[0]'s payload bytes are the map {ok: false, result: \"conformant\", reason: \"none\", step: 20}; its COSE signature is left as it was.", withFirstReceipt(([, cose]) => [encodeCbor(FORGED_FAILURE), cose!])),
  ];
}

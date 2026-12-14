// GB-1: decoded CBOR shaped like the harness's internal failure record must never
// become the verdict. Before the brand (harness/failure.ts) both rows below came back
// as a signed `conformant`/`none` verdict at step 20; pyref rejected both.
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { decodeCbor, equalBytes } from "./cbor";
import { verifySigned } from "./crypto";
import { buildGb1Fixtures, buildGb1Probes } from "./gb1-fixtures";
import { TEST_KEYS } from "./testkeys";
import { verifyBundle } from "./verifier";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const AT = 1_735_689_800;

describe("GB-1: decoded data never passes for an internal failure", () => {
  test("both forged-failure rows sign the expected nonconformant verdict, not the attacker's", () => {
    const fixtures = buildGb1Fixtures();
    expect(fixtures).toHaveLength(2);
    for (const fixture of fixtures) {
      const { name, expected_code, expected_step } = fixture.descriptor;
      expect(equalBytes(readFileSync(join(root, "kats", "negative", `${fixture.filename}.cbor`)), fixture.bytes), name).toBe(true);
      expect(JSON.parse(readFileSync(join(root, "kats", "negative", `${fixture.filename}.json`), "utf8")), name).toEqual(fixture.descriptor);
      const result = verifyBundle(fixture.bytes, { evaluationTime: AT });
      if (result.ok !== false) throw new Error(`${name}: ok is ${String(result.ok)}, not false`); // narrows result to B1Failure
      const got: unknown[] = [result.result, result.reason, result.step];
      expect(got, name).toEqual(["nonconformant", expected_code, expected_step]);
      expect(verifySigned(result.verdictEnvelope!, TEST_KEYS.verifier_signing), name).toBe(true);
      const signed = decodeCbor((decodeCbor(result.verdictEnvelope!, { strict: true }) as Uint8Array[])[0]!, { strict: true }) as Record<string, unknown>;
      expect([signed.result, signed.reason], name).toEqual(["nonconformant", expected_code]);
    }
  });

  test("the forged map as a protected header is a map with bad labels, not a failure", () => {
    for (const probe of buildGb1Probes()) {
      const result = verifyBundle(probe.bytes, { evaluationTime: AT });
      if (result.ok !== false) throw new Error(`${probe.name}: ok is ${String(result.ok)}, not false`); // narrows result to B1Failure
      const got: unknown[] = [result.result, result.reason, result.step];
      expect(got, probe.name).toEqual(["nonconformant", probe.code, probe.step]);
    }
  });
});

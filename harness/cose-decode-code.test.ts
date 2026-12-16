import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { decodeCbor, encodeCbor, fromHex } from "./cbor";
import { verifyBundle } from "./verifier";

const root = join(import.meta.dir, "..");
const PYREF = `
import sys
from pyref.verifier import evaluate

try:
    result = evaluate(sys.stdin.buffer.read(), evaluated_at=1735689800)
except Exception as exc:
    print(type(exc).__name__)
else:
    if result.reason is None:
        print(result.result)
    else:
        print(f"{result.result} {result.reason}@{result.report['first_failure_step']}")
`;

test("both verifiers distinguish undecodable COSE from a decoded item with bad structure", () => {
  const fixture = readFileSync(join(root, "kats", "positive", "bundle-valid-subset.cbor"));
  const inputs = [
    ["unchanged"],
    ["credential unsafe integer", "credentials", "3b001fffffffffffff"],
    ["credential compound map key", "credentials", "a18000"],
    ["receipt unsafe unprotected integer", "receipts", "8440a1013b001fffffffffffff" + "f640"],
    ["credential empty array", "credentials", "80"],
  ] as const;
  const rows = inputs.map(([name, kind, hex]) => {
    const bundle = decodeCbor(fixture, { strict: true }) as Record<string, any>;
    if (kind !== undefined) bundle.artifacts[kind][0][1] = fromHex(hex);
    const bytes = encodeCbor(bundle);
    const result = verifyBundle(bytes, { evaluationTime: 1_735_689_800 });
    const harness = result.ok ? result.result : `${result.result} ${result.reason}@${result.step}`;
    const proc = Bun.spawnSync(["python3", "-B", "-c", PYREF], { cwd: root, stdin: bytes });
    const pyref = `${proc.stdout.toString().trim()} exit ${proc.exitCode}`;
    return [name, harness, pyref];
  });
  expect(rows).toEqual([
    ["unchanged", "conformant", "conformant exit 0"],
    ["credential unsafe integer", "nonconformant cbor/malformed@6", "nonconformant cbor/malformed@6 exit 0"],
    ["credential compound map key", "nonconformant cbor/malformed@6", "nonconformant cbor/malformed@6 exit 0"],
    ["receipt unsafe unprotected integer", "nonconformant cbor/malformed@6", "nonconformant cbor/malformed@6 exit 0"],
    ["credential empty array", "nonconformant cose/bad-structure@6", "nonconformant cose/bad-structure@6 exit 0"],
  ]);
});

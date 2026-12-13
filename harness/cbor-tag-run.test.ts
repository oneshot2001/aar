import { expect, test } from "bun:test";
import { join } from "node:path";
import { fromHex } from "./cbor";
import { verifyBundle } from "./verifier";

const root = join(import.meta.dir, "..");
const PYREF = `
import sys
from pyref.verifier import evaluate

try:
    result = evaluate(sys.stdin.buffer.read(), evaluated_at=int(sys.argv[1]))
except Exception as exc:
    print(type(exc).__name__)
else:
    print(f"{result.reason}@{result.report['first_failure_step']}")
`;

test("CBOR tag runs preserve the first failure in both verifiers", () => {
  const tags = "c0".repeat(5000);
  const inputs = [
    ["short", "c0".repeat(20) + "00"],
    ["long", tags + "00"],
    ["two-byte tags", "d818".repeat(3000) + "00"],
    ["truncated", tags],
    ["indefinite array", tags + "9f"],
  ] as const;
  const rows = inputs.map(([name, hex]) => {
    const bytes = fromHex(hex);
    const result = verifyBundle(bytes, { evaluationTime: 1_800_000_000 });
    const harness = result.ok ? result.result : `${result.reason}@${result.step}`;
    const proc = Bun.spawnSync(["python3", "-B", "-c", PYREF, "1800000000"], { cwd: root, stdin: bytes });
    const pyref = `${proc.stdout.toString().trim()} exit ${proc.exitCode}`;
    return [name, harness, pyref];
  });
  expect(rows).toEqual([
    ["short", "cbor/tag-forbidden@2", "cbor/tag-forbidden@2 exit 0"],
    ["long", "cbor/tag-forbidden@2", "cbor/tag-forbidden@2 exit 0"],
    ["two-byte tags", "cbor/tag-forbidden@2", "cbor/tag-forbidden@2 exit 0"],
    ["truncated", "cbor/malformed@2", "cbor/malformed@2 exit 0"],
    ["indefinite array", "cbor/indefinite-length@2", "cbor/indefinite-length@2 exit 0"],
  ]);
});

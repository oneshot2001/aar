import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { decodeCbor, encodeCbor } from "./cbor";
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
    print(f"{result.reason}@{result.report['first_failure_step']}")
`;

test("range and boundary proofs must match the manifest's leaf count", () => {
  const fixture = readFileSync(join(root, "kats", "negative", "bundle-range-boundary.cbor"));
  const inputs = [
    ["unchanged"],
    ["entry 0 size 11", 0, 11],
    ["entry 0 size 9", 0, 9],
    ["entry 3 size 11", 3, 11],
    ["left size 10", 0, 10, "left_boundary"],
    ["left size 11", 0, 11, "left_boundary"],
    ["right size 11", 3, 11, "right_boundary"],
  ] as const;
  const rows = inputs.map(([name, index, size, boundary]) => {
    const bundle = decodeCbor(fixture, { strict: true }) as Record<string, any>;
    const range = bundle.ranges[0];
    if (index !== undefined) {
      const entry = range.entries[index];
      const target = boundary ? structuredClone(entry) : entry;
      target.inclusion.tree_size = size;
      if (boundary) range[boundary] = target;
    }
    const bytes = encodeCbor(bundle);
    const result = verifyBundle(bytes, { evaluationTime: 1_735_689_800 });
    const harness = result.ok ? result.result : `${result.reason}@${result.step}`;
    const proc = Bun.spawnSync(["python3", "-B", "-c", PYREF], { cwd: root, stdin: bytes });
    const pyref = `${proc.stdout.toString().trim()} exit ${proc.exitCode}`;
    return [name, harness, pyref];
  });
  expect(rows).toEqual([
    ["unchanged", "bundle/range-boundary@18", "bundle/range-boundary@18 exit 0"],
    ["entry 0 size 11", "bundle/range-proof-invalid@18", "bundle/range-proof-invalid@18 exit 0"],
    ["entry 0 size 9", "bundle/range-proof-invalid@18", "bundle/range-proof-invalid@18 exit 0"],
    ["entry 3 size 11", "bundle/range-proof-invalid@18", "bundle/range-proof-invalid@18 exit 0"],
    ["left size 10", "bundle/range-boundary@18", "bundle/range-boundary@18 exit 0"],
    ["left size 11", "bundle/range-proof-invalid@18", "bundle/range-proof-invalid@18 exit 0"],
    ["right size 11", "bundle/range-proof-invalid@18", "bundle/range-proof-invalid@18 exit 0"],
  ]);
}, 180_000);

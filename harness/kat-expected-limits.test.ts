import { expect, test } from "bun:test";
import { copyFileSync, cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";

const root = join(import.meta.dir, "..");
const declaring = [
  "d87-late-for-epoch-not-selecting",
  "d87-retained-superset",
  "d87-retained-unretained-epoch",
  "d87-retained-zero-receipts",
];
const fixtures = [
  ["positive", "bundle-valid-subset"],
  ["class-boundary", "time-boot-bound-satisfied"],
  ["terminal-state", "outcome-terminal-ranked-after-unknown"],
  ["evidence-commit", "journal-refusal-conformant"],
  ["countersign", "mediator-countersign-valid"],
  ["negative", "cose-bad-structure"],
  ["positive/stateful", "identity-issuer-sequence-rollback"],
  ["negative/stateful", "identity-reuse"],
  ["relying-party", "rp-usage-status-issuer"],
  ...declaring.map(name => ["positive/stateful", name] as const),
] as const;

function copyCorpus(cwd: string) {
  for (const [family, name] of fixtures) {
    const source = join(root, "kats", family);
    const target = join(cwd, "kats", family);
    mkdirSync(target, { recursive: true });
    for (const file of readdirSync(source)) {
      if (file.startsWith(name + ".")) copyFileSync(join(source, file), join(target, file));
    }
  }
  const key = "kats/relying-party/rp-verifier.key";
  copyFileSync(join(root, key), join(cwd, key));
}

function flipLimits(cwd: string) {
  const flip: Record<string, string> = {
    all_receipts_listed: "not_established",
    not_established: "all_receipts_listed",
  };
  for (const name of declaring) {
    const path = join(cwd, "kats/positive/stateful", name + ".json");
    const sidecar = JSON.parse(readFileSync(path, "utf8"));
    const value = sidecar.expected_limits.retained_manifest_membership;
    if (typeof value !== "string" || !Object.hasOwn(flip, value)) {
      throw new Error(`${path}: unexpected retained_manifest_membership`);
    }
    sidecar.expected_limits.retained_manifest_membership = flip[value];
    writeFileSync(path, JSON.stringify(sidecar));
  }
}

type Fields = Record<string, unknown>;
function field(row: Fields, key: string) {
  return Object.hasOwn(row, key) ? row[key] : "absent";
}

function run(flipped: boolean) {
  const cwd = mkdtempSync(join(tmpdir(), "aar-kat-limits-"));
  try {
    const pyref = join(cwd, "pyref");
    cpSync(join(root, "pyref"), pyref, {
      recursive: true,
      filter: path => !["__pycache__", "results-c1.json", "results-c2.json"].includes(basename(path)),
    });
    copyCorpus(cwd);
    if (flipped) flipLimits(cwd);
    const result = Bun.spawnSync(["python3", "-E", "-B", "-m", "pyref.kat", "--slice", "c2"], {
      cwd, env: { ...process.env, NO_COLOR: "1" },
    });
    const mismatches = result.stdout.toString().match(/^mismatches: \d+$/m)?.[0];
    const output: {
      fixtures: (Fields & { fixture: string })[];
      divergences: { fixture: string, expected: Fields, produced: Fields }[];
    } = JSON.parse(readFileSync(join(pyref, "results-c2.json"), "utf8"));
    const selected = ["kats/positive/bundle-valid-subset.cbor",
      ...declaring.map(name => `kats/positive/stateful/${name}.bundle.cbor`)];
    const rows = output.fixtures.filter(row => selected.includes(row.fixture)).map(row =>
      [row.fixture, row.matched, field(row, "expected_limits"), field(row, "produced_limits")]);
    const divergences = output.divergences.map(row =>
      [row.fixture, field(row.expected, "limits"), field(row.produced, "limits")]);
    const lines = readFileSync(join(pyref, "DIVERGENCES.md"), "utf8").split("\n");
    return [result.exitCode, mismatches, rows, divergences, lines.filter(line => line.includes('"limits": ')).length];
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
}

test("pyref.kat C2 compares each declared expected_limits value with the signed verdict and names the limit when they differ", () => {
  const subset = "kats/positive/bundle-valid-subset.cbor";
  const late = "kats/positive/stateful/d87-late-for-epoch-not-selecting.bundle.cbor";
  const superset = "kats/positive/stateful/d87-retained-superset.bundle.cbor";
  const unretained = "kats/positive/stateful/d87-retained-unretained-epoch.bundle.cbor";
  const zero = "kats/positive/stateful/d87-retained-zero-receipts.bundle.cbor";
  const expected = [
    [0, "mismatches: 0", [
      [subset, true, "absent", "absent"],
      [late, true, { retained_manifest_membership: "not_established" }, { retained_manifest_membership: "not_established" }],
      [superset, true, { retained_manifest_membership: "all_receipts_listed" }, { retained_manifest_membership: "all_receipts_listed" }],
      [unretained, true, { retained_manifest_membership: "not_established" }, { retained_manifest_membership: "not_established" }],
      [zero, true, { retained_manifest_membership: "not_established" }, { retained_manifest_membership: "not_established" }],
    ], [], 0],
    [1, "mismatches: 4", [
      [subset, true, "absent", "absent"],
      [late, false, { retained_manifest_membership: "all_receipts_listed" }, { retained_manifest_membership: "not_established" }],
      [superset, false, { retained_manifest_membership: "not_established" }, { retained_manifest_membership: "all_receipts_listed" }],
      [unretained, false, { retained_manifest_membership: "all_receipts_listed" }, { retained_manifest_membership: "not_established" }],
      [zero, false, { retained_manifest_membership: "all_receipts_listed" }, { retained_manifest_membership: "not_established" }],
    ], [
      [late, { retained_manifest_membership: "all_receipts_listed" }, { retained_manifest_membership: "not_established" }],
      [superset, { retained_manifest_membership: "not_established" }, { retained_manifest_membership: "all_receipts_listed" }],
      [unretained, { retained_manifest_membership: "all_receipts_listed" }, { retained_manifest_membership: "not_established" }],
      [zero, { retained_manifest_membership: "all_receipts_listed" }, { retained_manifest_membership: "not_established" }],
    ], 8],
  ];
  expect([run(false), run(true)]).toEqual(expected);
}, 180_000);

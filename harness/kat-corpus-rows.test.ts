import { expect, test } from "bun:test";
import { copyFileSync, cpSync, mkdirSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";

const root = join(import.meta.dir, "..");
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

test("pyref.kat refuses an incomplete corpus before reporting a slice", () => {
  const expected = [
    ["c1", "complete", "", 0, "C1 fixtures checked: 5", "", ["results-c1.json"]],
    ["c1", "missing", "kats/terminal-state", 1, "", "ValueError: kats/terminal-state: no *.cbor fixtures", []],
    ["c1", "empty", "kats/countersign", 1, "", "ValueError: kats/countersign: no *.cbor fixtures", []],
    ["c2", "complete", "", 0, "C2 fixtures evaluated: 9", "", ["results-c2.json"]],
    ["c2", "missing", "kats/class-boundary", 1, "", "ValueError: kats/class-boundary: no *.cbor fixtures", []],
    ["c2", "missing", "kats/negative", 1, "", "ValueError: kats/negative: no *.cbor fixtures", []],
    ["c2", "missing", "kats/negative/stateful", 1, "", "ValueError: kats/negative/stateful: no *.bundle.cbor fixtures", []],
    ["c2", "missing", "kats/relying-party", 1, "", "ValueError: kats/relying-party: no *.inputs.json fixtures", []],
  ] as const;

  const actual = expected.map(([slice, change, directory]) => {
    const cwd = mkdtempSync(join(tmpdir(), "aar-kat-"));
    try {
      const pyref = join(cwd, "pyref");
      cpSync(join(root, "pyref"), pyref, {
        recursive: true,
        filter: path => !["__pycache__", "results-c1.json", "results-c2.json"].includes(basename(path)),
      });
      copyCorpus(cwd);
      if (change !== "complete") {
        rmSync(join(cwd, directory), { recursive: true });
        if (change === "empty") mkdirSync(join(cwd, directory));
      }
      const run = Bun.spawnSync(["python3", "-E", "-B", "-m", "pyref.kat", "--slice", slice], {
        cwd, env: { ...process.env, NO_COLOR: "1" },
      });
      const count = run.stdout.toString().match(/^C[12] fixtures (?:checked|evaluated): \d+$/m)?.[0] ?? "";
      const lastError = run.stderr.toString().trimEnd().split("\n").at(-1);
      const reports = readdirSync(pyref).filter(file => /^results-.*\.json$/.test(file)).sort();
      return [slice, change, directory, run.exitCode, count, lastError, reports];
    } finally {
      rmSync(cwd, { recursive: true, force: true });
    }
  });
  expect(actual).toEqual(expected);
}, 180_000);

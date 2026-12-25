import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { copyFileSync, cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";

const root = join(import.meta.dir, "..");
const fixtures = {
  "kats/positive": "bundle-valid-subset",
  "kats/class-boundary": "time-boot-bound-satisfied",
  "kats/terminal-state": "outcome-terminal-ranked-after-unknown",
  "kats/evidence-commit": "journal-refusal-conformant",
  "kats/countersign": "mediator-countersign-valid",
  "kats/positive/stateful": "identity-issuer-sequence-rollback",
  "kats/negative/stateful": "identity-reuse",
  "kats/relying-party": "rp-positive-strict-subset",
};

function copyCorpus(cwd: string) {
  for (const [directory, name] of Object.entries(fixtures)) {
    const source = join(root, directory);
    const target = join(cwd, directory);
    mkdirSync(target, { recursive: true });
    for (const file of readdirSync(source)) {
      if (file.startsWith(name + ".")) copyFileSync(join(source, file), join(target, file));
    }
  }
  const key = "kats/relying-party/rp-verifier.key";
  copyFileSync(join(root, key), join(cwd, key));
}

const probe = `
from collections import Counter
from pyref.schema_kat import corpus
groups = Counter(label.split("/")[1] if label.startswith("kats/") else label.split()[0]
                 for label, _, _, _ in corpus())
print("corpus", *(f"{group}={groups[group]}" for group in sorted(groups)))
`;

type Row = ["complete" | "missing" | "empty" | "descriptor deleted", keyof typeof fixtures | "", number, string, string];

test("pyref.schema_kat requires descriptors in every corpus directory", () => {
  const expected: Row[] = [
    ["complete", "", 0, "corpus class-boundary=2 countersign=2 demo=4 evidence-commit=2 positive=4 relying-party=3 terminal-state=2\n", ""],
    ["missing", "kats/positive", 1, "", "ValueError: kats/positive: no *.json fixtures"],
    ["missing", "kats/terminal-state", 1, "", "ValueError: kats/terminal-state: no *.json fixtures"],
    ["empty", "kats/countersign", 1, "", "ValueError: kats/countersign: no *.json fixtures"],
    ["descriptor deleted", "kats/class-boundary", 1, "", "ValueError: kats/class-boundary: no *.json fixtures"],
    ["missing", "kats/positive/stateful", 1, "", "ValueError: kats/positive/stateful: no *.bundle.cbor fixtures"],
    ["empty", "kats/negative/stateful", 1, "", "ValueError: kats/negative/stateful: no *.bundle.cbor fixtures"],
    ["missing", "kats/relying-party", 1, "", "ValueError: kats/relying-party: no rp-*.json fixtures"],
    ["descriptor deleted", "kats/relying-party", 1, "", "ValueError: kats/relying-party: no rp-*.json fixtures"],
  ];

  const actual = expected.map(([change, directory]): Row => {
    const cwd = mkdtempSync(join(tmpdir(), "aar-schema-kat-"));
    try {
      cpSync(join(root, "pyref"), join(cwd, "pyref"), {
        recursive: true,
        filter: path => basename(path) !== "__pycache__",
      });
      for (const name of ["spec", "demo"]) symlinkSync(join(root, name), join(cwd, name));
      copyCorpus(cwd);
      if (change === "descriptor deleted" && directory) {
        rmSync(join(cwd, directory, fixtures[directory] + ".json"));
      } else if (change === "missing" || change === "empty") {
        rmSync(join(cwd, directory), { recursive: true });
        if (change === "empty") mkdirSync(join(cwd, directory));
      }
      const run = Bun.spawnSync(["python3", "-E", "-B", "-c", probe], {
        cwd, env: { ...process.env, NO_COLOR: "1", TMPDIR: cwd },
      });
      const stderr = run.stderr.toString();
      const lastError = run.exitCode === 0 ? stderr : stderr.trimEnd().split("\n").at(-1) ?? "";
      return [change, directory, run.exitCode, run.stdout.toString(), lastError];
    } finally {
      rmSync(cwd, { recursive: true, force: true });
    }
  });
  expect(actual).toEqual(expected);
}, 180_000);

const statefulProbe = `
import hashlib, json
from pyref.schema_kat import CORE, VERDICT, corpus
schemas = {CORE: "aar-core.cddl", VERDICT: "CONFORMANCE.md"}
print(json.dumps([[label, schemas[schema], root, hashlib.sha256(blob).hexdigest()]
                  for label, schema, root, blob in corpus() if "/stateful/" in label]))
`;

test("pyref.schema_kat reads the conformant stateful rows and the verdicts C2 signs for them", () => {
  const rows = [
    ["d86-history-exact-represent", "evaluated"],
    ["d86-history-full-reobservation", "evaluated"],
    ["d86-history-only-conflict", "evaluated"],
    ["d86-partial-history-epoch-rollback", "evaluated"],
    ["d86-phase-b-issuer-outranks-epoch-rollback", "evaluated"],
    ["d87-late-for-epoch-not-selecting", "not_evaluated"],
    ["d87-retained-superset", "evaluated"],
    ["d87-retained-unretained-epoch", "evaluated"],
    ["d87-retained-zero-receipts", "evaluated"],
    ["identity-epoch-sequence-rollback", "evaluated"],
    ["identity-issuer-sequence-rollback", "evaluated"],
  ].map(([name, state]) => [`kats/positive/stateful/${name}.bundle.cbor`, state]);
  // pyref.kat --slice c2 writes this file: one record per row, with its verdict hash and whether a prior state was evaluated.
  const c2 = JSON.parse(readFileSync(join(root, "pyref/results-c2.json"), "utf8")) as {
    fixtures: { fixture: string; stateful_properties: string; verdict_sha256: string }[];
  };
  const records = c2.fixtures.filter(({ fixture }) => fixture.startsWith("kats/positive/stateful/"));
  const objects = rows.flatMap(([row]) => [
    [row, "aar-core.cddl", "aar-wire-object", createHash("sha256").update(readFileSync(join(root, row))).digest("hex")],
    [`${row} verdict`, "CONFORMANCE.md", "verdict-envelope", records.find(({ fixture }) => fixture === row)?.verdict_sha256 ?? "not in results-c2.json"],
  ]);

  const run = Bun.spawnSync(["python3", "-E", "-B", "-c", statefulProbe], {
    cwd: root, env: { ...process.env, NO_COLOR: "1" },
  });
  const actual = run.exitCode === 0 ? JSON.parse(run.stdout.toString()) : run.stderr.toString();
  expect({ c2: records.map(record => [record.fixture, record.stateful_properties]), oracle: actual }).toEqual({ c2: rows, oracle: objects });
}, 180_000);

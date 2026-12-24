import { expect, test } from "bun:test";
import { copyFileSync, cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";

const root = join(import.meta.dir, "..");
const fixtures = [
  ["positive", "bundle-valid-subset"],
  ["class-boundary", "time-boot-bound-satisfied"],
  ["terminal-state", "outcome-terminal-ranked-after-unknown"],
  ["evidence-commit", "journal-refusal-conformant"],
  ["countersign", "mediator-countersign-valid"],
  ["negative", "cose-bad-structure"],
  ["positive/stateful", "identity-issuer-sequence-rollback"],
  ["relying-party", "rp-usage-status-issuer"],
] as const;
const reuse = "kats/negative/stateful/identity-reuse";
const superset = "kats/positive/stateful/d87-retained-superset";
const names = [
  "requested_profile", "evaluated_profile", "maximum_time_class", "maximum_provenance_class",
  "maximum_outcome_level", "technical_integrity", "source_authenticity", "custody_continuity",
  "discovery_completeness", "legal_admissibility", "input_origin_ancestry", "control_path_completeness",
  "retained_manifest_membership", "typo_limit", "", "\ud800",
] as const;
const failureNames = [
  "requested_profile", "evaluated_profile", "maximum_time_class", "maximum_provenance_class",
  "maximum_outcome_level", "technical_integrity", "discovery_completeness", "input_origin_ancestry",
  "control_path_completeness", "retained_manifest_membership",
];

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

  for (const [stem, result, code] of [[reuse, null, "identity/reuse"], [superset, "conformant", null]] as const) {
    const source = join(root, stem);
    const sidecar = JSON.parse(readFileSync(source + ".json", "utf8"));
    if (!(sidecar !== null && typeof sidecar === "object" && !Array.isArray(sidecar)
      && sidecar.name === basename(stem)
      && (sidecar.expected_result ?? null) === result
      && (sidecar.expected_code ?? null) === code)) {
      throw new Error(`${stem}.json: unexpected fixture identity`);
    }
    mkdirSync(join(cwd, dirname(stem)), { recursive: true });
    for (const [index, name] of names.entries()) {
      const target = join(cwd, `${stem}-limit-${String(index).padStart(2, "0")}`);
      for (const suffix of [".bundle.cbor", ".prior.json"]) copyFileSync(source + suffix, target + suffix);
      writeFileSync(target + ".json", JSON.stringify({ ...sidecar, expected_limits: { [name]: "wrong-value" } }));
    }
  }
}

function markdownLines(report: string) {
  const lines = report.split(/\r?\n/);
  const heading = lines.indexOf("## C2 verdict/reason divergences");
  if (heading < 0) throw new Error("Missing C2 verdict/reason divergences heading");
  const markdown: string[] = [];
  for (const line of lines.slice(heading + 1)) {
    if (line.startsWith("## ")) break;
    if (line === "  > First failure wins. No verifier may continue to a later step and substitute its reason for an earlier failure.") continue;
    if (line.startsWith("### ") || line.startsWith("- Ambiguity hypothesis: ") || line.startsWith("  > ")) {
      markdown.push(line);
    }
  }
  return markdown;
}

function run() {
  const cwd = mkdtempSync(join(tmpdir(), "aar-kat-limit-diagnostics-"));
  try {
    const pyref = join(cwd, "pyref");
    cpSync(join(root, "pyref"), pyref, {
      recursive: true,
      filter: path => !["__pycache__", "results-c1.json", "results-c2.json"].includes(basename(path)),
    });
    copyCorpus(cwd);
    const result = Bun.spawnSync(["python3", "-E", "-B", "-m", "pyref.kat", "--slice", "c2"], {
      cwd, env: { ...process.env, NO_COLOR: "1" },
    });
    const stderr = result.stderr.toString();
    const mismatchLines = result.stdout.toString().match(/^mismatches:.*$/gm);
    try {
      const output: {
        fixtures: { fixture: string, matched: boolean, expected_limits: unknown, produced_limits: unknown }[];
        divergences: {
          fixture: string, expected: { limits: unknown }, produced: { limits: unknown },
          spec_sentence: string, ambiguity_hypothesis: string,
        }[];
      } = JSON.parse(readFileSync(join(pyref, "results-c2.json"), "utf8"));
      const rows = output.fixtures.filter(row => row.fixture.includes("-limit-")).map(row =>
        [row.fixture, row.matched, row.expected_limits, row.produced_limits]);
      const divergences = output.divergences.map(row =>
        [row.fixture, row.expected.limits, row.produced.limits, row.spec_sentence, row.ambiguity_hypothesis]);
      const markdown = markdownLines(readFileSync(join(pyref, "DIVERGENCES.md"), "utf8"));
      return [result.exitCode, result.signalCode ?? null, stderr, mismatchLines, rows, divergences, markdown];
    } catch (error) {
      throw new Error(`Cannot read C2 diagnostics: ${error}\nPython stderr: ${stderr}`);
    }
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
}

const d87 = "`retained_manifest_membership` (D-87) is `all_receipts_listed` only when the " +
  "prior state carried `retained_epochs`, the bundle carries at least one " +
  "receipt, and every carried receipt's `binding` names a retained epoch whose " +
  "index lists it; otherwise, and on every failure verdict, `not_established`.";
const ancestry = "Over the union of slots across all attempts, set `limits.input_origin_ancestry` " +
  "to `not_evaluated` when there are no slots, `declared_only` when every slot is " +
  "declared, `not_declared` when none is, otherwise `partially_declared`.";
const d82 = "A `nonconformant` or `indeterminate` verdict is populated by this table and nothing else (D-82).";
const schema = "The `verdict-limits` schema of spec/CONFORMANCE.md defines each signed limit name " +
  "and the values it may take.";

function specInventory() {
  const spec = readFileSync(join(root, "spec/CONFORMANCE.md"), "utf8");
  const lines = spec.split(/\r?\n/);
  const start = lines.indexOf("verdict-limits = {");
  const end = lines.indexOf("}", start + 1);
  if (start < 0 || end < 0 || lines.slice(start, end).includes("```")) {
    throw new Error("Missing verdict-limits schema delimiters");
  }
  const schemaNames: string[] = [];
  for (const line of lines.slice(start + 1, end)) {
    const field = line.match(/^\s*([^\s:]+)\s*:/);
    if (field) schemaNames.push(field[1]!);
  }

  const header = lines.indexOf("| Field | Population on a failure verdict |");
  if (header < 0) throw new Error("Missing failure-verdict table");
  const fields: string[] = [];
  for (const line of lines.slice(header + 1)) {
    if (!line.startsWith("|")) break;
    const ids = Array.from(line.split("|")[1]!.matchAll(/`([^`]+)`/g), match => match[1]!);
    for (const id of ids) {
      if (id.startsWith("limits.")) fields.push(id.slice("limits.".length));
      else if (ids[0]?.startsWith("limits.") && !id.includes(".")) fields.push(id);
    }
  }
  const text = spec.replace(/\s+/g, " ");
  return [schemaNames.sort(), fields.sort(), [text.includes(d87), text.includes(ancestry), text.includes(d82)]];
}

function citation(stem: string, name: string): [string, string] {
  const prefix = "Result, code and observations agree. The fixture and pyref disagree on ";
  if (stem === reuse && failureNames.includes(name)) {
    return [d82, prefix + `\`${name}\` under the failure-verdict table.`];
  }
  if (stem === superset && name === "retained_manifest_membership") {
    return [d87, prefix + "whether the D-87 conditions for `retained_manifest_membership` are satisfied, " +
      "including the nonempty-receipt requirement."];
  }
  if (stem === superset && name === "input_origin_ancestry") {
    return [ancestry, prefix + "`input_origin_ancestry` over the union of slots."];
  }
  return [schema, prefix + `the declared limit \`${JSON.stringify(name)}\`.`];
}

test("pyref.kat C2 cites the rule each declared limit falls under, with the signed value, in both writers", () => {
  // Signed values by fixture, in path order.
  const signed: Record<typeof names[number], [string | null, string | null]> = {
    requested_profile: ["AAR-2A", "AAR-2A"],
    evaluated_profile: ["below_AAR-1", "AAR-2A"],
    maximum_time_class: ["not_evaluated", "asserted"],
    maximum_provenance_class: ["not_evaluated", "self_asserted"],
    maximum_outcome_level: ["not_evaluated", "device_acknowledged"],
    technical_integrity: ["not_satisfied", "satisfied"],
    source_authenticity: ["not_established", "not_established"],
    custody_continuity: ["not_established", "not_established"],
    discovery_completeness: ["not_established", "not_established"],
    legal_admissibility: ["not_established", "not_established"],
    input_origin_ancestry: ["not_evaluated", "not_declared"],
    control_path_completeness: ["not_established", "not_established"],
    retained_manifest_membership: ["not_established", "all_receipts_listed"],
    typo_limit: [null, null],
    "": [null, null],
    "\ud800": [null, null],
  };
  const rows = [];
  const divergences = [];
  const markdown = [];
  for (const [stem, column] of [[reuse, 0], [superset, 1]] as const) {
    for (const [index, name] of names.entries()) {
      const fixture = `${stem}-limit-${String(index).padStart(2, "0")}.bundle.cbor`;
      const declared = { [name]: "wrong-value" };
      const produced = { [name]: signed[name][column] };
      const [sentence, hypothesis] = citation(stem, name);
      rows.push([fixture, false, declared, produced]);
      divergences.push([fixture, declared, produced, sentence, hypothesis]);
      markdown.push(`### ${divergences.length}. \`${fixture}\``, `  > ${sentence}`, `- Ambiguity hypothesis: ${hypothesis}`);
    }
  }
  const expected = [
    [1, null, "", ["mismatches: 32"], rows, divergences, markdown],
    [names.slice(0, 13).sort(), [...failureNames].sort(), [true, true, true]],
  ];
  expect([run(), specInventory()]).toEqual(expected);
}, 180_000);

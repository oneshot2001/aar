import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { decodeCbor, encodeCbor } from "./cbor";
import { parsePin } from "./relying-party-inputs";

// `pyref verify --trust-policy FILE` pins the trust inputs a bundle carries. trust-policy-pin.test.ts starts the command
// line on chosen differences. This test tries 115 one-place changes to a pin whose lists hold three entries or more, on
// one run of each result and step that pyref compares: conformant, nonconformant at each step from 6 to 20, and
// indeterminate at steps 6, 17 and 20 (from step 6 on, no other step raises that). Four more runs add --prior-state or --policy.
const root = join(import.meta.dir, "..");
const AT = 1735689800;
const SITES = ["e1071febe64adbd6af516ebeecb30a4c", "ee".repeat(16), "fe".repeat(16)];
const pinRoot = (id: string, kid: string, allowed_key_usages: string[]) =>
  ({ root_id: id, root_kid: kid, tenant_id: "ef511ce53f21869db6c815bb236d41b4", allowed_sites: SITES, allowed_key_usages });
const head = (target_id: string) =>
  ({ target_id, observed_at: 1735689782, tree_size: 4, root: "1b2ea69bd529693533594e2a1bd9a67b9aa8e7d84d1b302353c3e8e05502949e" });
const PIN = {
  trust_store: {
    digest: "2346be47e3fb3a903c2baae64e96047a05bd5a0d84d9fb779e7e99fd6d1807f9",
    snapshot_id: "d272a65c96990b0708aebd823179564154c74081f27bf3eab5014d8b0b073396",
    created_at: 1735686000,
    roots: [
      pinRoot("4bd1ca9f8953b6f989c40b65d86f5d9ab40cbef40caef7e27a377a95db33ba4e", "8449111985c4e015d12e2c0b4847278c9d9e5f84a383fd4056a6d89bab795c5d",
        ["ep_signing", "agent_signing", "anchor_signing", "status_signing", "outcome_signing", "approver_signing", "authority_signing", "credential_issuing"]),
      pinRoot("ee".repeat(32), "ee".repeat(32), ["ep_signing", "agent_signing", "anchor_signing"]),
      pinRoot("ff".repeat(32), "ff".repeat(32), ["status_signing", "outcome_signing", "approver_signing"]),
    ],
  },
  expected_anchor_heads: [head("7806c5aa4cddcc9e13b9c3fff5c3039e"), head("ee".repeat(16)), head("ff".repeat(16))],
  verifier_policy_digest: "b37611a60f32d6faeb5c124d112fc6465aef9390a47b67f42c566f361191bead",
  life_safety_action_names: ["camera.ptz.preset", "camera.stream.view", "camera.stream.zoom"],
};
// The same pin without the head of the log that the VALID bundle uses, which is then missing at step 17.
const OTHER_HEAD = { ...PIN, expected_anchor_heads: [head("dd".repeat(16)), ...PIN.expected_anchor_heads.slice(1)] };

// The changes: one value differs, one list entry is left out, or a list has one entry more, at each position. A number goes
// up by one, a key usage becomes verifier_signing, and any other text gets another last character. An added entry is the
// last one with each of its texts changed, but an added site is one that keeps the sites in order: pyref may come to refuse
// an unsorted list while reading the file, and would then not compare it. A full list of eight key usages gets no ninth.
const other = (text: string) => /_(signing|issuing)$/.test(text) ? "verifier_signing" : text.slice(0, -1) + (text.endsWith("0") ? "1" : "0");
const splice = (list: any[], at: number, remove: number, ...items: any[]) => [...list.slice(0, at), ...items, ...list.slice(at + remove)];
function changes(value: any, path = ""): [string, any][] {
  if (typeof value === "number") return [[`${path} differs`, value + 1]];
  if (typeof value === "string") return [[`${path} differs`, other(value)]];
  const inside = Object.entries(value).flatMap(([key, item]) => changes(item, `${path}/${key}`).map(([name, changed]): [string, any] =>
    [name, Array.isArray(value) ? splice(value, Number(key), 1, changed) : { ...value, [key]: changed }]));
  if (!Array.isArray(value)) return inside;
  const last = value.at(-1);
  const extra = (at: number) => value === SITES ? ["00", "ed", "f0", "ff"][at]!.repeat(16) : typeof last === "string" ? other(last)
    : Object.fromEntries(Object.entries(last).map(([key, item]) => [key, typeof item === "string" ? other(item) : item]));
  return [
    ...inside,
    ...value.map((_, index): [string, any] => [`${path}/${index} left out`, splice(value, index, 1)]),
    ...(value.length === 8 ? [] : [...value, last].map((_, index): [string, any] => [`${path}/${index} added`, splice(value, index, 0, extra(index))])),
  ];
}
const SMALL = { n: 1, texts: ["02", "0f"], maps: [{ a: "02", b: "0f", n: 1 }] };
const SMALL_CHANGES: [string, object][] = [
  ["/n differs", { ...SMALL, n: 2 }],
  ["/texts/0 differs", { ...SMALL, texts: ["00", "0f"] }],
  ["/texts/1 differs", { ...SMALL, texts: ["02", "00"] }],
  ["/texts/0 left out", { ...SMALL, texts: ["0f"] }],
  ["/texts/1 left out", { ...SMALL, texts: ["02"] }],
  ["/texts/0 added", { ...SMALL, texts: ["00", "02", "0f"] }],
  ["/texts/1 added", { ...SMALL, texts: ["02", "00", "0f"] }],
  ["/texts/2 added", { ...SMALL, texts: ["02", "0f", "00"] }],
  ["/maps/0/a differs", { ...SMALL, maps: [{ a: "00", b: "0f", n: 1 }] }],
  ["/maps/0/b differs", { ...SMALL, maps: [{ a: "02", b: "00", n: 1 }] }],
  ["/maps/0/n differs", { ...SMALL, maps: [{ a: "02", b: "0f", n: 2 }] }],
  ["/maps/0 left out", { ...SMALL, maps: [] }],
  ["/maps/0 added", { ...SMALL, maps: [{ a: "00", b: "00", n: 1 }, { a: "02", b: "0f", n: 1 }] }],
  ["/maps/1 added", { ...SMALL, maps: [{ a: "02", b: "0f", n: 1 }, { a: "00", b: "00", n: 1 }] }],
];
// One change in each part of a pin, which pyref also evaluates afresh on every run.
const AFRESH = ["/trust_store/digest differs", "/trust_store/roots/1/root_kid differs", "/expected_anchor_heads/1/root differs",
  "/verifier_policy_digest differs", "/life_safety_action_names/1 differs"];
// sha256 of the files of PIN and of OTHER_HEAD as written: each one's name, content and whether it is to be evaluated afresh.
const FILES = ["e1f72cacebdb05a982a70c4da29c066055dc0985f9ad8ba77a4eeba2cb428481", "e844f6b6de219ea0cc1855c7f9cae7574fc06ce160c3d2f86be37e703053776d"];

// Report lines of a matching file. The last ones say which --prior-state and --policy the verdict names: by default neither.
// How the report words the identity without --policy is an open question in BACKLOG.md, so that line is not compared.
const SHOWN = /^(?:Trust policy|Result|First failure): |^Verifier identity: relying-party policy \(digest |^    (?:prior_emissions|replay_state|retained_epochs|relying_party_policy)_digest: /;
const NONE = "00".repeat(32);
const NO_REPLAY = "b217149cd2c27124493cbbd074ffa3eb295bf2882121fb29b62b9577e345cf26";
const NO_EMISSIONS = "f8b20749c9cd6fe2849081aebd853e62e62eea4fc39b469d28f623a710da8066";
// sha256 of the deterministic CBOR of ["AAR-VERDICT-RETAINED-v1", { bundles: [] }] (D-87 part 6): no run here supplies retained_epochs.
const NO_RETAINED = "829f7eb0dc0c8d9f52cce38fda5f93c301f9556bc5cc17cd131a4b1bb762824b";
const POLICY_DIGEST = "b54d6682b6b49d545b876aae635c1fa4787989ff9fd9ade90565db86ecaf9f36";
const report = (exit: number, result: string, failure: string, { emissions = NONE, replay = NONE, retained = NONE, policy = NONE } = {}) => ({
  exit, stderr: "", stdout: [
    "Trust policy: externally pinned", `Result: ${result}`, `First failure: ${failure}`,
    ...(policy === NONE ? [] : [`Verifier identity: relying-party policy (digest ${policy})`]),
    `    prior_emissions_digest: ${emissions}`, `    replay_state_digest: ${replay}`, `    retained_epochs_digest: ${retained}`,
    `    relying_party_policy_digest: ${policy}`,
  ].sort(),
});
const VALID = "positive/bundle-valid-subset";
const PRIOR = ["--prior-state", "PRIOR"];
const POLICY = ["--policy", "kats/relying-party/rp-positive-strict-subset.policy.json", "--signing-key", "kats/relying-party/rp-verifier.key"];
const WITH_PRIOR = { emissions: NO_EMISSIONS, replay: NO_REPLAY, retained: NO_RETAINED };
const WITH_BOTH = { ...WITH_PRIOR, policy: POLICY_DIGEST };
const failing = (step: number, name: string, reason: string): [string, string, object, string[], object] =>
  [`step ${step}`, `negative/${name}`, PIN, [], report(1, "nonconformant", `step ${step} (${reason})`)];
// Run name, committed bundle that is given the pin's trust inputs, pin, further arguments, report when the file matches.
const RUNS: [string, string, object, string[], object][] = [
  ["conformant", VALID, PIN, [], report(0, "conformant", "none")],
  ["conformant, prior state", VALID, PIN, PRIOR, report(0, "conformant", "none", WITH_PRIOR)],
  ["conformant, policy", VALID, PIN, POLICY, report(0, "conformant", "none", { policy: POLICY_DIGEST })],
  ["conformant, prior state and policy", VALID, PIN, [...PRIOR, ...POLICY], report(0, "conformant", "none", WITH_BOTH)],
  ["step 7, prior state and policy", "negative/hash-mismatch", PIN, [...PRIOR, ...POLICY], report(1, "nonconformant", "step 7 (hash/mismatch)", WITH_BOTH)],
  failing(6, "sig-verify-failed", "sig/verify-failed"),
  failing(7, "hash-mismatch", "hash/mismatch"),
  failing(8, "credential-revoked", "credential/revoked"),
  failing(9, "identity-coordinate-equivocation", "identity/coordinate-equivocation"),
  failing(10, "receipt-kind-body-mismatch", "receipt/kind-body-mismatch"),
  failing(11, "replay-expired", "replay/expired"),
  failing(12, "graph-edge-illegal", "graph/edge-illegal"),
  failing(13, "delegation-scope", "delegation/scope"),
  failing(14, "epoch-fork", "epoch/fork"),
  failing(15, "manifest-index-gap", "manifest/index-gap"),
  failing(16, "merkle-root-mismatch", "merkle/root-mismatch"),
  failing(17, "anchor-submission-late", "anchor/submission-late"),
  failing(18, "bundle-selector-interval", "bundle/selector-interval"),
  failing(19, "evidence-time-class-unsatisfied", "evidence/time-class-unsatisfied"),
  ["step 20", "negative/stateful/d86-history-reuse-outranks-rollback.bundle", PIN, ["--prior-state", "kats/negative/stateful/d86-history-reuse-outranks-rollback.prior.json"],
    report(1, "nonconformant", "step 20 (identity/reuse)", { emissions: "8a74b7abb182957fe1274fbefc97336014a79e5e4397bd195f2829244070705d", replay: NO_REPLAY, retained: NO_RETAINED })],
  ["indeterminate at step 6", "negative/key-not-found", PIN, [], report(3, "indeterminate", "step 6 (key/not-found)")],
  ["indeterminate at step 17", VALID, OTHER_HEAD, [], report(3, "indeterminate", "step 17 (anchor/head-missing)")],
  ["indeterminate at step 20", "negative/repair-d82-verifier-key-not-found", PIN, [], report(3, "indeterminate", "step 20 (key/not-found)")],
];
// A changed file must stop the run at exit 2 with no report and one error line about the trust policy. The wording, and
// whether pyref refuses the file while reading it or by comparing it, are left open. A file refused while reading is not
// compared, so this test then says nothing about the comparison of that change.
const REFUSAL = /^python -m pyref verify: error: trust-policy[^\n]*\n$/;

// Runs the command line in one process. pyref also hands the pin to its evaluation, so each run is evaluated afresh for the
// matching file and for the AFRESH changes. The other changed files get the matching file's evaluation, to save time: on
// those, a change in how the evaluation treats the pin does not show. Each outcome says which files it belongs to and what
// was used: "real" for an evaluation, "kept" for the matching file's, nothing if pyref stopped before evaluating.
const DRIVER = `
import contextlib, io, json, sys
from pyref import cli
real, outcomes = cli.evaluate, []
def evaluate(raw, **given):
    global kept, used
    if afresh:
        used += "real"
        kept = real(raw, **given)
    else:
        used += "kept"
    return kept
cli.evaluate = evaluate
for bundle, arguments, pins in json.load(sys.stdin):
    for pin, afresh in pins:
        out, err, used = io.StringIO(), io.StringIO(), ""
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["verify", bundle, *arguments, "--trust-policy", pin])
        outcomes.append([bundle, pin, used, code, out.getvalue(), err.getvalue()])
json.dump(outcomes, sys.stdout)
`;

test("pyref verify --trust-policy refuses every one-place change to a pin, at every result and step it compares", () => {
  const dir = mkdtempSync(join(tmpdir(), "aar-trust-pin-changes-"));
  try {
    const file = (name: string, content: string | Uint8Array) => { writeFileSync(join(dir, name), content); return join(dir, name); };
    const prior = file("prior.json", JSON.stringify({ prior_emissions: [], entries: [] }));
    // For each pin: the matching file, every changed one, then the AFRESH ones again.
    const files = new Map([PIN, OTHER_HEAD].map((pin, at) => {
      const changed = changes(pin).map(([name, value], index): [string, string, boolean] => [name, file(`pin-${at}-${index}.json`, JSON.stringify(value)), false]);
      const afresh = changed.filter(([name]) => AFRESH.includes(name)).map(([name, path]): [string, string, boolean] => [`${name}, evaluated afresh`, path, true]);
      return [pin as object, [["matching", file(`pin-${at}.json`, JSON.stringify(pin)), true] as [string, string, boolean], ...changed, ...afresh]];
    }));
    const written = [...files.values()].map((list) => createHash("sha256")
      .update(JSON.stringify(list.map(([name, path, afresh]) => [name, readFileSync(path, "utf8"), afresh]))).digest("hex"));
    const jobs = RUNS.map(([, source, pin, more], index) => {
      const bundle = decodeCbor(readFileSync(join(root, "kats", `${source}.cbor`))) as any;
      const trust_inputs = { ...parsePin(pin), life_safety_action_names: PIN.life_safety_action_names, evaluation_time: AT };
      return { bundle: file(`bundle-${index}.cbor`, encodeCbor({ ...bundle, trust_inputs })), files: files.get(pin)!,
        more: ["--at", String(AT), ...more.map((argument) => argument === "PRIOR" ? prior : argument)] };
    });
    const run = Bun.spawnSync(["python3", "-E", "-B", "-c", DRIVER], { cwd: root,
      stdin: Buffer.from(JSON.stringify(jobs.map((job) => [job.bundle, job.more, job.files.map(([, path, afresh]) => [path, afresh])]))) });
    if (run.exitCode !== 0 || run.stderr.length) throw new Error(`The Python driver exited ${run.exitCode}: ${run.stderr.toString()}`);
    const outcomes: [string, string, string, number, string, string][] = JSON.parse(run.stdout.toString());
    if (!Array.isArray(outcomes) || !outcomes.every((outcome) => Array.isArray(outcome) && Number.isInteger(outcome[3])
      && outcome.map((member) => typeof member).join() === "string,string,string,number,string,string")) throw new Error("The Python driver wrote other data than outcomes.");
    const total = outcomes.length;
    const actual = RUNS.map(([name], index) => {
      const { bundle, files } = jobs[index]!;
      const [matching, ...rest] = files.map(([change, path, afresh]) => {
        const [ranBundle, ranPin, used, exit, stdout, stderr] = outcomes.shift() ?? ["", "", "", 0, "", ""];
        const own = ranBundle === bundle && ranPin === path && (used === (afresh ? "real" : "kept") || (used === "" && change !== "matching"));
        return { change, own, refused: own && exit === 2 && stdout === "" && REFUSAL.test(stderr),
          report: { exit, stderr, stdout: stdout.split("\n").filter((line) => SHOWN.test(line)).sort() } };
      });
      const wrong = rest.filter(({ refused }) => !refused);
      return JSON.stringify([name, { refused: rest.length - wrong.length, firstNotRefused: wrong.slice(0, 5).map(({ change }) => change),
        matching: matching!.own && matching!.report }]);
    });
    // 23 runs, each with the matching file, 115 changed files and 5 of them again.
    expect([total, ...written, JSON.stringify(changes(SMALL)), ...actual]).toEqual([23 * 121, ...FILES, JSON.stringify(SMALL_CHANGES),
      ...RUNS.map(([name, , , , matching]) => JSON.stringify([name, { refused: 120, firstNotRefused: [], matching }]))]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}, 600_000);

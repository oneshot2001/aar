import { expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { decodeCbor, encodeCbor } from "./cbor";

// `pyref verify --trust-policy FILE` pins the trust inputs a bundle carries. A file that differs from them
// must stop the run at exit 2 with no report, on conformant runs and on failures after step 5: the pin is checked
// after evaluation (D-83 part 7). On a failure at steps 1 to 5 it is not compared, and nothing here covers that.
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const AT = "1735689800";
const ZERO16 = "00".repeat(16);
const ZERO32 = "00".repeat(32);

// The trust inputs the committed bundles below carry, written out here instead of read from them.
const ROOT = {
  root_id: "4bd1ca9f8953b6f989c40b65d86f5d9ab40cbef40caef7e27a377a95db33ba4e",
  root_kid: "8449111985c4e015d12e2c0b4847278c9d9e5f84a383fd4056a6d89bab795c5d",
  tenant_id: "ef511ce53f21869db6c815bb236d41b4",
  allowed_sites: ["e1071febe64adbd6af516ebeecb30a4c"],
  allowed_key_usages: ["ep_signing", "agent_signing", "anchor_signing", "status_signing", "outcome_signing", "approver_signing", "authority_signing", "credential_issuing"],
};
const STORE = {
  digest: "d14f2bc6b289d8b2bfb462f2fe71cb0dd1ab527889ca6b4777c1006249fdb7b5",
  snapshot_id: "d272a65c96990b0708aebd823179564154c74081f27bf3eab5014d8b0b073396",
  created_at: 1735686000,
  roots: [ROOT],
};
const HEAD = {
  target_id: "7806c5aa4cddcc9e13b9c3fff5c3039e",
  observed_at: 1735689782,
  tree_size: 4,
  root: "1b2ea69bd529693533594e2a1bd9a67b9aa8e7d84d1b302353c3e8e05502949e",
};
const PIN = {
  trust_store: STORE,
  expected_anchor_heads: [HEAD],
  verifier_policy_digest: "b37611a60f32d6faeb5c124d112fc6465aef9390a47b67f42c566f361191bead",
};
const withStore = (change: object) => ({ ...PIN, trust_store: { ...STORE, ...change } });
const withRoot = (change: object) => withStore({ roots: [{ ...ROOT, ...change }] });
const withHead = (change: object) => ({ ...PIN, expected_anchor_heads: [{ ...HEAD, ...change }] });

const VALID = "kats/positive/bundle-valid-subset.cbor";
const BAD_SIGNATURE = "kats/negative/sig-verify-failed.cbor";
const NO_VERIFIER_KEY = "kats/negative/repair-d82-verifier-key-not-found.cbor";
const NAMED = "the VALID bundle with life_safety_action_names added";

const refused = (message: string) => ({ exit: 2, stdout: "", stderr: `python -m pyref verify: error: ${message}\n` });
const MISMATCH = refused("trust-policy does not exactly match the bundle trust_inputs (evaluation_time is supplied separately by --at)");
// The report lines the pin bears on. Their order is an open design call, so both sides are sorted, and the
// comparison of the other lines leaves these three out.
const SELECTED = /^(Trust policy|Result|First failure): /;
const report = (exit: number, policy: string, result: string, failure: string) => ({
  exit, stdout: [`Trust policy: ${policy}`, `Result: ${result}`, `First failure: ${failure}`].sort(), otherLinesAsUnpinned: true, stderr: "",
});

// Row name, bundle, trust-policy file (null: no flag), expected outcome.
const ROWS: [string, string, object | null, object][] = [
  ["conformant, no pin", VALID, null, report(0, "producer-declared only", "conformant", "none")],
  ["conformant, matching pin", VALID, PIN, report(0, "externally pinned", "conformant", "none")],
  ["trust store digest differs", VALID, withStore({ digest: ZERO32 }), MISMATCH],
  ["trust store snapshot_id differs", VALID, withStore({ snapshot_id: ZERO32 }), MISMATCH],
  ["trust store created_at differs", VALID, withStore({ created_at: 1735686001 }), MISMATCH],
  ["trust store created_at is one lower", VALID, withStore({ created_at: 1735685999 }), MISMATCH],
  ["one more root", VALID, withStore({ roots: [ROOT, { ...ROOT, root_id: ZERO32, root_kid: ZERO32 }] }), MISMATCH],
  ["root_id differs", VALID, withRoot({ root_id: ZERO32 }), MISMATCH],
  ["root_kid differs", VALID, withRoot({ root_kid: ZERO32 }), MISMATCH],
  ["root tenant_id differs", VALID, withRoot({ tenant_id: ZERO16 }), MISMATCH],
  ["root allowed_sites differs", VALID, withRoot({ allowed_sites: [ZERO16] }), MISMATCH],
  ["root allowed_key_usages has one fewer", VALID, withRoot({ allowed_key_usages: ROOT.allowed_key_usages.slice(1) }), MISMATCH],
  ["one more expected head", VALID, { ...PIN, expected_anchor_heads: [HEAD, { ...HEAD, target_id: ZERO16 }] }, MISMATCH],
  ["head target_id differs", VALID, withHead({ target_id: ZERO16 }), MISMATCH],
  ["head observed_at differs", VALID, withHead({ observed_at: 1735689783 }), MISMATCH],
  ["head observed_at is one lower", VALID, withHead({ observed_at: 1735689781 }), MISMATCH],
  ["head tree_size differs", VALID, withHead({ tree_size: 5 }), MISMATCH],
  ["head tree_size is one lower", VALID, withHead({ tree_size: 3 }), MISMATCH],
  ["head root differs", VALID, withHead({ root: ZERO32 }), MISMATCH],
  ["verifier_policy_digest differs", VALID, { ...PIN, verifier_policy_digest: ZERO32 }, MISMATCH],
  ["pin names a life-safety action, bundle does not", VALID, { ...PIN, life_safety_action_names: ["camera.ptz.preset"] }, MISMATCH],
  ["life-safety bundle, no pin", NAMED, null, report(0, "producer-declared only", "conformant", "none")],
  ["life-safety bundle, matching pin", NAMED, { ...PIN, life_safety_action_names: ["camera.ptz.preset"] }, report(0, "externally pinned", "conformant", "none")],
  ["bundle names a life-safety action, pin does not", NAMED, PIN, MISMATCH],
  ["life-safety action differs", NAMED, { ...PIN, life_safety_action_names: ["camera.stream.view"] }, MISMATCH],
  ["bad signature, no pin", BAD_SIGNATURE, null, report(1, "producer-declared only", "nonconformant", "step 6 (sig/verify-failed)")],
  ["bad signature, matching pin", BAD_SIGNATURE, PIN, report(1, "externally pinned", "nonconformant", "step 6 (sig/verify-failed)")],
  ["bad signature, pin differs", BAD_SIGNATURE, withHead({ root: ZERO32 }), MISMATCH],
  ["indeterminate, no pin", NO_VERIFIER_KEY, null, report(3, "producer-declared only", "indeterminate", "step 20 (key/not-found)")],
  ["indeterminate, matching pin", NO_VERIFIER_KEY, PIN, report(3, "externally pinned", "indeterminate", "step 20 (key/not-found)")],
  ["indeterminate, pin differs", NO_VERIFIER_KEY, withHead({ root: ZERO32 }), MISMATCH],
  ["unknown key in the pin file", VALID, { ...PIN, life_safety_action_name: [] }, refused("trust-policy: unknown life_safety_action_name")],
  ["missing key in the pin file", VALID, { trust_store: STORE, expected_anchor_heads: [HEAD] }, refused("trust-policy: missing verifier_policy_digest")],
  ["unknown key usage in the pin file", VALID, withRoot({ allowed_key_usages: ["root_signing"] }),
    refused("trust-policy.trust_store.roots[0].allowed_key_usages contains an invalid or duplicate usage")],
];

test("pyref verify --trust-policy refuses a pin that differs from the bundle's trust inputs, on conformant runs and failures after step 5", () => {
  const dir = mkdtempSync(join(tmpdir(), "aar-trust-pin-"));
  try {
    const bundle = decodeCbor(readFileSync(join(root, VALID))) as any;
    const named = join(dir, "named.cbor");
    writeFileSync(named, encodeCbor({ ...bundle, trust_inputs: { ...bundle.trust_inputs, life_safety_action_names: ["camera.ptz.preset"] } }));
    const unpinned = new Map<string, string>();
    const actual = ROWS.map(([name, file, pin]) => {
      const args = ["python3", "-E", "-B", "-m", "pyref", "verify", file === NAMED ? named : file, "--at", AT];
      if (pin !== null) {
        writeFileSync(join(dir, "pin.json"), JSON.stringify(pin));
        args.push("--trust-policy", join(dir, "pin.json"));
      }
      const run = Bun.spawnSync(args, { cwd: root });
      const stdout = run.stdout.toString();
      const stderr = run.stderr.toString();
      if (stdout === "") return JSON.stringify([name, { exit: run.exitCode, stdout, stderr }]);
      const lines = stdout.split("\n");
      const others = lines.filter((line) => !SELECTED.test(line)).join("\n");
      if (pin === null) unpinned.set(file, others);
      return JSON.stringify([name, {
        exit: run.exitCode, stdout: lines.filter((line) => SELECTED.test(line)).sort(),
        otherLinesAsUnpinned: others === unpinned.get(file), stderr,
      }]);
    });
    // One line of text per row, so a failure shows the row name beside the value that differs.
    expect(actual).toEqual(ROWS.map(([name, , , expected]) => JSON.stringify([name, expected])));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}, 180_000);

// Two more ways a pin could go unchecked: the bundle, not the file, carries one entry more, and a run that fails at a
// step from 7 to 19 (the rows above cover 6 and 20). The extra entry comes last, in ascending order, so comparing only as
// many entries as the file lists would miss it as well.
const TWO_HEADS = "the VALID bundle with a second expected head";
const TWO_NAMES = "the VALID bundle with two life_safety_action_names";
const BOTH_HEADS = { ...PIN, expected_anchor_heads: [HEAD, { ...HEAD, target_id: "ff".repeat(16) }] };
const NAMES = ["camera.ptz.preset", "camera.stream.view"];
const printed = (exit: number, policy: string, result: string, failure: string) => ({
  exit, stdout: [`Trust policy: ${policy}`, `Result: ${result}`, `First failure: ${failure}`].sort(), stderr: "",
});

// Failing step, committed bundle that carries the PIN trust inputs, reason.
const LATER_FAILURES: [number, string, string][] = [
  [7, "hash-mismatch", "hash/mismatch"],
  [8, "credential-revoked", "credential/revoked"],
  [9, "identity-coordinate-equivocation", "identity/coordinate-equivocation"],
  [10, "receipt-kind-body-mismatch", "receipt/kind-body-mismatch"],
  [11, "replay-expired", "replay/expired"],
  [12, "graph-edge-illegal", "graph/edge-illegal"],
  [13, "delegation-scope", "delegation/scope"],
  [14, "epoch-fork", "epoch/fork"],
  [15, "manifest-index-gap", "manifest/index-gap"],
  [16, "merkle-root-mismatch", "merkle/root-mismatch"],
  [17, "anchor-submission-late", "anchor/submission-late"],
  [18, "bundle-selector-interval", "bundle/selector-interval"],
  [19, "evidence-time-class-unsatisfied", "evidence/time-class-unsatisfied"],
];
const MORE_ROWS: [string, string, object | null, object][] = [
  ["two heads, no pin", TWO_HEADS, null, printed(0, "producer-declared only", "conformant", "none")],
  ["two heads, matching pin", TWO_HEADS, BOTH_HEADS, printed(0, "externally pinned", "conformant", "none")],
  ["bundle carries one more expected head", TWO_HEADS, PIN, MISMATCH],
  ["two life-safety actions, no pin", TWO_NAMES, null, printed(0, "producer-declared only", "conformant", "none")],
  ["two life-safety actions, matching pin", TWO_NAMES, { ...PIN, life_safety_action_names: NAMES }, printed(0, "externally pinned", "conformant", "none")],
  ["bundle carries one more life-safety action", TWO_NAMES, { ...PIN, life_safety_action_names: NAMES.slice(0, 1) }, MISMATCH],
  ...LATER_FAILURES.flatMap(([step, file, reason]): [string, string, object, object][] => [
    [`step ${step} failure, matching pin`, `kats/negative/${file}.cbor`, PIN, printed(1, "externally pinned", "nonconformant", `step ${step} (${reason})`)],
    [`step ${step} failure, pin differs`, `kats/negative/${file}.cbor`, withHead({ root: ZERO32 }), MISMATCH],
  ]),
];

test("pyref verify --trust-policy refuses a bundle that carries one more head or life-safety action, and a differing pin on failures at steps 7 to 19", () => {
  const dir = mkdtempSync(join(tmpdir(), "aar-trust-pin-more-"));
  try {
    const bundle = decodeCbor(readFileSync(join(root, VALID))) as any;
    const trust = bundle.trust_inputs;
    const twoHeads = join(dir, "two-heads.cbor");
    const twoNames = join(dir, "two-names.cbor");
    const second = { ...trust.expected_anchor_heads[0], target_id: new Uint8Array(16).fill(255) };
    writeFileSync(twoHeads, encodeCbor({ ...bundle, trust_inputs: { ...trust, expected_anchor_heads: [...trust.expected_anchor_heads, second] } }));
    writeFileSync(twoNames, encodeCbor({ ...bundle, trust_inputs: { ...trust, life_safety_action_names: NAMES } }));
    const actual = MORE_ROWS.map(([name, file, pin]) => {
      const args = ["python3", "-E", "-B", "-m", "pyref", "verify", file === TWO_HEADS ? twoHeads : file === TWO_NAMES ? twoNames : file, "--at", AT];
      if (pin !== null) {
        writeFileSync(join(dir, "pin.json"), JSON.stringify(pin));
        args.push("--trust-policy", join(dir, "pin.json"));
      }
      const run = Bun.spawnSync(args, { cwd: root });
      const stdout = run.stdout.toString();
      return JSON.stringify([name, {
        exit: run.exitCode, stdout: stdout === "" ? "" : stdout.split("\n").filter((line) => SELECTED.test(line)).sort(), stderr: run.stderr.toString(),
      }]);
    });
    expect(actual).toEqual(MORE_ROWS.map(([name, , , expected]) => JSON.stringify([name, expected])));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}, 180_000);

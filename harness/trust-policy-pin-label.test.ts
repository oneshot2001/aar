import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { decodeCbor, encodeCbor } from "./cbor";

// The report of `pyref verify --trust-policy FILE` says what was done with the file (ruled 2026-12-30). From step 6 on it was
// compared with the bundle and matches: "externally pinned". If a step from 1 to 5 fails it was not compared, and may differ:
// "pin supplied, not compared". trust-policy-pin.test.ts covers the runs that compare the file.
const root = join(import.meta.dir, "..");
const PIN = {
  trust_store: {
    digest: "d14f2bc6b289d8b2bfb462f2fe71cb0dd1ab527889ca6b4777c1006249fdb7b5",
    snapshot_id: "d272a65c96990b0708aebd823179564154c74081f27bf3eab5014d8b0b073396",
    created_at: 1735686000,
    roots: [{
      root_id: "4bd1ca9f8953b6f989c40b65d86f5d9ab40cbef40caef7e27a377a95db33ba4e",
      root_kid: "8449111985c4e015d12e2c0b4847278c9d9e5f84a383fd4056a6d89bab795c5d",
      tenant_id: "ef511ce53f21869db6c815bb236d41b4",
      allowed_sites: ["e1071febe64adbd6af516ebeecb30a4c"],
      allowed_key_usages: ["ep_signing", "agent_signing", "anchor_signing", "status_signing", "outcome_signing", "approver_signing", "authority_signing", "credential_issuing"],
    }],
  },
  expected_anchor_heads: [{
    target_id: "7806c5aa4cddcc9e13b9c3fff5c3039e",
    observed_at: 1735689782,
    tree_size: 4,
    root: "1b2ea69bd529693533594e2a1bd9a67b9aa8e7d84d1b302353c3e8e05502949e",
  }],
  verifier_policy_digest: "b37611a60f32d6faeb5c124d112fc6465aef9390a47b67f42c566f361191bead",
};
const LOWER = { ...PIN, trust_store: { ...PIN.trust_store, created_at: 1735685999 } };
const MISMATCH = "python -m pyref verify: error: trust-policy does not exactly match the bundle trust_inputs (evaluation_time is supplied separately by --at)\n";
const INCOMPLETE = "bundle-valid-subset without trust_inputs.verifier_policy_digest";

// First failure, bundle, exit, result, verdict_id without a file, then verdict_id and sha256 of the printed CBOR hex with
// one. The bundles of steps 3, 4 and 5 carry exactly the PIN trust inputs (evaluation time aside); those of steps 1 and 2
// cannot be read, and the one that ends indeterminate lacks one of them. No committed bundle ends indeterminate this early.
const EARLY: [string, string, number, string, string, string, string][] = [
  ["step 1 (resource/bundle-too-large)", "resource-bundle-too-large", 1, "nonconformant", "a3787825a9c19ecfceba284823c524a535f131ed3def5d3cf9d44c09dbd22148", "8c9d085d0994d4f399eb23b808270dcd157149ed0f5112510e4e35766fd0ce25", "f2ead1f4957d24261fad4fda6c2b1837f839ad2b6d0dde10740f4fc2233b0529"],
  ["step 2 (cbor/malformed)", "cbor-malformed", 1, "nonconformant", "1beb5b8903747423b4bb148a208840d80aab22c7c6855bb32e7fe756ba925efd", "b9b44f467a819154db2420f4f21433f6efa6980534ca5cab77bf235a3491fdd1", "c86da03de5d88a5798b6331b327f840c09b35c059aafd2e917980d17c0ef3aeb"],
  ["step 3 (schema/bad-type)", "schema-bad-type", 1, "nonconformant", "6260bd66510f8e8b7828b4a07cf31fdc7c625da44c905c89e93f44c1a931c860", "b7a829f156a24deca20a9ef0e9bbf7cc1a46bcadc5d57cb2ce2cf7bd1c3747bb", "4b103dfd21f80fd95b09d4e3b94923f05cce1b9679a678501ad28ea01eac7135"],
  ["step 3 (schema/missing-field)", INCOMPLETE, 3, "indeterminate", "f875a34cffff5205112b7724df2013b660bafc5eea3d4dae9ded75dbe94ddf0e", "31880155412b72b83686ef9079589e53525268da9387d08855e4b140c464f92b", "a3ae4a6d45d2894b1fca5fa6ac210f36ea81fa7b4e22bde2add92b15a8ad70b3"],
  ["step 4 (resource/node-count)", "resource-node-count", 1, "nonconformant", "545882d23cb45021a93dd1f8f46eca60406d237a592e3ae42610b7e885b0675b", "27abbd53716055abbbffbaa5543868a97ba2487be9add327298ee301ce76c3c7", "dea8744ae406013f55df3dd2fd6a9d1bb139f8b6603185546e1d7ce7cddae6d5"],
  ["step 5 (schema/out-of-range)", "repair-d70-evaluation-time", 1, "nonconformant", "f13368d5d9bcb0654fb5668c70d652b2e4b41b6ca9e94f9d0c34e1e7a4380516", "6e7dc07dbcbfcc6e56b52b8931604058f191257550d155df4c601615ea35a74b", "b03b4a46b0b58a42e5acca9017b77b58d1080370f854f038735b842195235d49"],
];
const STEP_6: [string, string, number, string, string] = ["step 6 (sig/verify-failed)", "sig-verify-failed", 1, "nonconformant", "c8dd4aa4788881353ed8dc49d700869237a867e5eb528fe78ffbba2a2b2c8c13"];

// Without a file: these four lines. With one: every line that is not the same, at the same place, as without a file, so each
// other line of the report is compared too. Both lists are sorted, because the order of the report's lines is an open call.
const alone = (failure: string, exit: number, result: string, id: string) =>
  ({ exit, stderr: "", lines: ["Trust policy: producer-declared only", `Result: ${result}`, `First failure: ${failure}`, `    verdict_id: ${id}`].sort() });
const changed = (exit: number, ...lines: string[]) => ({ exit, stderr: "", sameLength: true, changed: lines.sort() });
// Before step 5 has passed, the verdict takes these four values from the file (CONFORMANCE section 5).
const FROM_FILE = [
  `    trust_store_snapshot_id: ${PIN.trust_store.snapshot_id}`, `    trust_store_digest: ${PIN.trust_store.digest}`,
  `    verifier_policy_digest: ${PIN.verifier_policy_digest}`, "    anchor_heads_digest: 5ca48b46bcbb5f66190fd6483e14ca9d7022d18c1dc7280cd8743d5c26618ac7",
];
const EXPECTED = [
  ...EARLY.flatMap(([failure, , exit, result, id, pinnedId, hex]) => {
    const early = () => changed(exit, "Trust policy: pin supplied, not compared", `    verdict_id: ${pinnedId}`, `  CBOR hex, sha256: ${hex}`, ...FROM_FILE);
    return [[`${failure}, no file`, alone(failure, exit, result, id)], [`${failure}, PIN`, early()], [`${failure}, created_at one lower`, early()]];
  }),
  [`${STEP_6[0]}, no file`, alone(STEP_6[0], STEP_6[2], STEP_6[3], STEP_6[4])],
  [`${STEP_6[0]}, PIN`, changed(1, "Trust policy: externally pinned")],
  [`${STEP_6[0]}, created_at one lower`, { exit: 2, stderr: MISMATCH, stdout: "" }],
].map((row) => JSON.stringify(row));

test("pyref verify --trust-policy: the report says the pin was not compared when a step from 1 to 5 fails, and only then", () => {
  const dir = mkdtempSync(join(tmpdir(), "aar-trust-pin-label-"));
  try {
    const valid = decodeCbor(readFileSync(join(root, "kats/positive/bundle-valid-subset.cbor"))) as any;
    const { verifier_policy_digest: _, ...rest } = valid.trust_inputs;
    const incomplete = join(dir, "incomplete.cbor");
    writeFileSync(incomplete, encodeCbor({ ...valid, trust_inputs: rest }));
    const pins: [string, string | null][] = [["no file", null], ["PIN", join(dir, "pin.json")], ["created_at one lower", join(dir, "lower.json")]];
    writeFileSync(pins[1]![1]!, JSON.stringify(PIN));
    writeFileSync(pins[2]![1]!, JSON.stringify(LOWER));
    const actual = [...EARLY, STEP_6].flatMap(([failure, name]) => {
      let plain: string[] = [];
      return pins.map(([label, pin]) => {
        const bundle = name === INCOMPLETE ? incomplete : `kats/negative/${name}.cbor`;
        const run = Bun.spawnSync(["python3", "-E", "-B", "-m", "pyref", "verify", bundle, "--at", "1735689800", ...(pin === null ? [] : ["--trust-policy", pin])], { cwd: root });
        const exit = run.exitCode, stderr = run.stderr.toString(), stdout = run.stdout.toString();
        if (stdout === "") return JSON.stringify([`${failure}, ${label}`, { exit, stderr, stdout }]);
        const lines = stdout.split("\n").map((line) => line.replace(/^  CBOR hex: (.*)$/, (_line, hex) => `  CBOR hex, sha256: ${createHash("sha256").update(hex).digest("hex")}`));
        if (pin === null) {
          plain = lines;
          return JSON.stringify([`${failure}, ${label}`, { exit, stderr, lines: lines.filter((line) => /^(Trust policy|Result|First failure|    verdict_id): /.test(line)).sort() }]);
        }
        return JSON.stringify([`${failure}, ${label}`, { exit, stderr, sameLength: lines.length === plain.length, changed: lines.filter((line, at) => line !== plain[at]).sort() }]);
      });
    });
    // One line of text per run, so a failure shows the run's name beside the value that differs.
    expect(actual).toEqual(EXPECTED);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}, 180_000);

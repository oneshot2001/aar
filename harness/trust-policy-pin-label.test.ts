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
  ["step 1 (resource/bundle-too-large)", "resource-bundle-too-large", 1, "nonconformant", "4f3ad98eaa09fc408f4f0de0ba72629c3cd010fff811384c6a8cf66aa60ac863", "4927aba0b30e8f53156d8f21b547137d6322f3cdd3b910e789de4d745df25602", "237415c16ab96360e06ab9cd3e9c72e16a1678136077cde19d6c4ad2bb02de3c"],
  ["step 2 (cbor/malformed)", "cbor-malformed", 1, "nonconformant", "5ed2ea2fa0f0116eff3ea5c820fa827d75b1b4ae0ddbd83978e3bcad7229cb82", "cd2eeddf2b8e8406a4cdb994984dfdd3e1cd6bc541893073ce7bbe456cf97e8c", "91b8cf373b271155951ef7698ab812e5b7cacc8778c0c502fc5b842d30f6ed3d"],
  ["step 3 (schema/bad-type)", "schema-bad-type", 1, "nonconformant", "45e7de09c9d7bb7158f0aa0c7b519a94e0a8b5b3c3b7221d86607db9d4a34a3f", "e2ada5ca66aed4058dff693394fe6408ffda71a8d1f7ce04b3708b7a7312ae10", "1d56dcf7cf64db0336881fc64942d8c57ea1b1f5c0bab65068c3ad2090e080a5"],
  ["step 3 (schema/missing-field)", INCOMPLETE, 3, "indeterminate", "9eac841317a9617a5e4bfcf05ccfeaaa9293461fcc95f9820d8c22f8d8a86ad0", "4de10840782868d31870999edeb111a335790328d85d5be59531415a8006cc13", "5b86955abc205a78f50bc8d16c30addfea33f9c43f8434157a79cf610251eea5"],
  ["step 4 (resource/node-count)", "resource-node-count", 1, "nonconformant", "94ce9dfba505564524176098c55918df92721acdd77913a79a5910a0bb96ae5d", "e82794f3ca0551d50667a34e510cc51898e0d48488d2a7c45263a96c50eae3fe", "6e255f1d550d0e65a951ccab0b5753155b5be9a099114125215ec622bc75d4d4"],
  ["step 5 (schema/out-of-range)", "repair-d70-evaluation-time", 1, "nonconformant", "8f21602ef94db3dfb016504e5f9237d246fbed0de82761237c5e449b23f628dc", "b910d76819da1e9f8f7cf52812c02fbe2779b70843aab6bc604a711a475cb514", "7e398e563c45181a53fd85063e8b9fcc911ed4539562167b29d5f08e58d2dc54"],
];
const STEP_6: [string, string, number, string, string] = ["step 6 (sig/verify-failed)", "sig-verify-failed", 1, "nonconformant", "b8c8bc3244a63d8cd21e95d31a496de05137b533bc23eba008d9c115980f9b59"];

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

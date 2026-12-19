// Golden-digest guard for the RealNarrative byte-compatibility contract:
// with `narrative` omitted, buildDemoBundle must reproduce the pre-RealNarrative
// demo bundles byte-for-byte. Pinned inputs + pinned keys → pinned bundle hash.
// If this test breaks, either the compat contract broke (fix the code) or a
// deliberate wire-affecting demo change landed (re-pin BOTH digests and say so
// in the commit message).
import { describe, expect, test } from "bun:test";
import { fromHex, toHex } from "../../harness/cbor";
import { hash } from "../../harness/crypto";
import { EVALUATED_AT, goldenBundle } from "./golden";
import { verifyBundle } from "../../harness/verifier";

// Re-pinned under D-78: request consumption and inference now declare principal origin.
describe("RealNarrative byte-compatibility (golden digests)", () => {
  test("S1 dispatch bundle bytes unchanged with narrative omitted", async () => {
    expect(toHex(hash(await goldenBundle("S1")))).toBe("80c05a553adac7e0976d1b3954847528f4e7e6cbaf2c41f22038b111f242a4d0");
  });
  test("S3 refusal bundle bytes unchanged with narrative omitted", async () => {
    expect(toHex(hash(await goldenBundle("S3")))).toBe("04023e481e7a97087c7f1681b1c982173cac130e5aed85950d0d035eb2a71e7d");
  });
});

// D-73 closure: the demo bundles verify conformant through BOTH reference
// verifiers with identical signed verdict bytes (under pyref's verifier
// identity supplied to the harness, exactly as harness/crossimpl.test.ts does:
// this pins rule agreement, not an independent verifier identity). Before D-73 the harness
// rejected them at step 10 (canonical command) and step 14 (no epoch events)
// while pyref accepted them, and pyref skipped the D-58 step-20 verifier
// credential check the harness enforced — three demo-only divergences the
// KAT corpus never exercised (pyref/DIVERGENCES.md).
const PYREF = `import sys, json
from pyref.verifier import evaluate
r = evaluate(sys.stdin.buffer.read(), evaluated_at=int(sys.argv[1]), replay_state={"entries": []})
print(json.dumps({"result": r.result, "reason": r.reason, "hex": r.verdict_bytes.hex(), "product": r.verdict["verifier"]["product"], "version": r.verdict["verifier"]["version"], "build": r.verdict["verifier"]["build_digest"].hex(), "config": r.verdict["verifier"]["config_digest"].hex()}))`;
describe("demo bundles verify (D-73)", () => {
  for (const scenario of ["S1", "S3"] as const) {
    test(`${scenario} golden bundle is conformant through harness and pyref with identical verdict bytes`, async () => {
      const bytes = await goldenBundle(scenario);
      const proc = Bun.spawnSync(["python3", "-B", "-c", PYREF, String(EVALUATED_AT)], { cwd: new URL("../..", import.meta.url).pathname, stdin: bytes });
      expect(proc.exitCode, proc.stderr.toString()).toBe(0);
      const py = JSON.parse(proc.stdout.toString());
      expect(py.result).toBe("conformant");
      const ts = verifyBundle(bytes, { evaluationTime: EVALUATED_AT, replayState: [], product: py.product, version: py.version, buildDigest: fromHex(py.build), configDigest: fromHex(py.config) });
      expect(ts.ok ? ts.result : `${ts.reason}@${ts.step}`).toBe("conformant");
      expect(ts.verdictEnvelope === undefined).toBe(false);
      expect(toHex(ts.verdictEnvelope!)).toBe(py.hex);
    });
  }
});

test("golden.ts removes its anchor-log directory and still writes the pinned S1/S3 bytes", async () => {
  const { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const s1 = "80c05a553adac7e0976d1b3954847528f4e7e6cbaf2c41f22038b111f242a4d0";
  const s3 = "04023e481e7a97087c7f1681b1c982173cac130e5aed85950d0d035eb2a71e7d";
  const previous = process.env.TMPDIR;
  const restoreTmpdir = () => {
    if (previous === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = previous;
  };
  const root = mkdtempSync(join(tmpdir(), "aar-golden-test-"));
  try {
    const inProcess = join(root, "in-process");
    const cli = join(root, "cli");
    const out = join(root, "out");
    for (const dir of [inProcess, cli, out]) mkdirSync(dir);
    const expected = [inProcess, s1, s3, [], 0, [], ["S1.cbor", "S3.cbor"], s1, s3];

    process.env.TMPDIR = inProcess;
    const recorded = tmpdir();
    const digestS1 = toHex(hash(await goldenBundle("S1")));
    const digestS3 = toHex(hash(await goldenBundle("S3")));
    restoreTmpdir();

    const proc = Bun.spawnSync([process.execPath, "run", "demo/ep/golden.ts", out], {
      cwd: join(import.meta.dir, "../.."),
      env: { ...process.env, TMPDIR: cli },
    });
    const fileDigest = (name: string) => {
      const path = join(out, name);
      return existsSync(path) ? toHex(hash(readFileSync(path))) : "missing";
    };
    expect([
      recorded, digestS1, digestS3, readdirSync(inProcess).sort(),
      proc.exitCode, readdirSync(cli).sort(), readdirSync(out).sort(),
      fileDigest("S1.cbor"), fileDigest("S3.cbor"),
    ]).toEqual(expected);
  } finally {
    restoreTmpdir();
    rmSync(root, { recursive: true, force: true });
  }
});

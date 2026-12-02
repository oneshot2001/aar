import { mkdtemp, writeFile } from "node:fs/promises";
import { mkdir, symlink } from "node:fs/promises";
import { realpathSync } from "node:fs";
import { createHash } from "node:crypto";
import { rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test } from "bun:test";
import { canaryTransforms, sweepCanary } from "./hygiene-sweep";

test("hygiene sweep detects literal and transformed canaries", async () => {
  const root = await mkdtemp(join(tmpdir(), "aar-hygiene-"));
  const transforms = canaryTransforms({ canary: "p@ss word", digestUsername: "user", digestRealm: "realm" });
  expect(transforms.has("digest_ha1_sha256")).toBeTrue();
  await writeFile(join(root, "capture.log"), Buffer.from(transforms.get("digest_ha1")!));
  const hits = await sweepCanary({ canary: "p@ss word", roots: [root], digestUsername: "user", digestRealm: "realm" });
  expect(hits).toEqual([{ path: join(root, "capture.log"), transform: "digest_ha1" }]);
});

test("hashOnlyRoots skips reversible transforms so short literals do not false-match committed text", async () => {
  const artifactRoot = await mkdtemp(join(tmpdir(), "aar-hyg-artifact-"));
  const repoRoot = await mkdtemp(join(tmpdir(), "aar-hyg-repo-"));
  const secret = "ab12"; // 4-char literal, like the real camera password
  // Committed tree contains the 4-char literal by coincidence (common substring)
  // AND, hypothetically, a hashed form (a real leak signal).
  await writeFile(join(repoRoot, "spec.md"), "deadbeefab1234567890"); // literal substring present
  await writeFile(join(repoRoot, "leak.log"), Buffer.from(canaryTransforms({ canary: secret }).get("sha256_literal")!));
  // Generated artifact tree accidentally contains the literal secret (a real leak).
  await writeFile(join(artifactRoot, "bundle.txt"), `token=${secret}`);
  const hits = await sweepCanary({ canary: secret, roots: [artifactRoot], hashOnlyRoots: [repoRoot] });
  const paths = hits.map((hit) => `${hit.transform}:${hit.path.split("/").pop()}`).sort();
  // Reversible transforms caught in the artifact tree; sha256 caught in the
  // committed tree; the coincidental 4-char literal in spec.md is NOT reported.
  expect(paths).toEqual(["literal:bundle.txt", "percent_encoded:bundle.txt", "sha256_literal:leak.log"]);
});

test("cli reads the canary from stdin, never argv", async () => {
  const parent = await mkdtemp(join(tmpdir(), "aar-hyg-cli-"));
  try {
    const standIn = "stand-in pw $4f9a "; // stand-in, not a real credential; the trailing space and the `$` are part of it
    const cli = join(import.meta.dir, "hygiene-sweep.ts");
    const sha = (value: string): string => createHash("sha256").update(value, "utf8").digest("hex");
    const root = async (files: Record<string, string>): Promise<string> => {
      const dir = await mkdtemp(join(parent, "r-"));
      for (const [name, body] of Object.entries(files)) await writeFile(join(dir, name), body);
      return dir;
    };
    const hitRoot = await root({ "capture.log": sha(standIn) });
    const cleanRoot = await root({ "capture.log": "nothing here" });
    const secrets = [standIn.trim(), "bom-stand-in", "lf-stand-in", "cr-stand-in"];
    const checked = (code: number | null, stdout: string, stderr: string) => {
      for (const secret of secrets) expect(stdout + stderr).not.toContain(secret);
      return { code, stdout, stderr };
    };
    const sweep = (args: string[], stdin: string | Uint8Array, cwd?: string) => {
      const proc = Bun.spawnSync(["bun", "run", cli, ...args], { stdin: Buffer.from(stdin), timeout: 20000, cwd });
      return checked(proc.exitCode, proc.stdout.toString(), proc.stderr.toString());
    };
    const sweepStdinOpen = async (args: string[]) => {
      const proc = Bun.spawn(["bun", "run", cli, ...args], { stdin: "pipe", stdout: "pipe", stderr: "pipe", timeout: 10000 });
      proc.stdin.write(`${standIn}\n`); // never closed: a CLI that reads stdin here hangs and is killed
      const code = await proc.exited;
      return checked(code, await new Response(proc.stdout).text(), await new Response(proc.stderr).text());
    };

    // A canary on stdin, framed by at most one final LF.
    for (const stdin of [standIn, `${standIn}\n`]) {
      expect(sweep(["--root", hitRoot], stdin)).toEqual({ code: 1, stdout: "", stderr: `sha256_literal: ${join(hitRoot, "capture.log")}\n` });
      expect(sweep(["--root", cleanRoot], stdin)).toEqual({ code: 0, stdout: "secret hygiene sweep clean across 1 root(s)\n", stderr: "" });
    }
    // Reversible forms on the CLI path: the literal, Base64 and percent-encoded stand-in, each alone in its own file.
    // The same directory is swept twice: named with --root, and as the no-argument default (the child's cwd), so an
    // implicit root gets the same full scan as an explicit one.
    const reversible = realpathSync(await root({ "lit.log": standIn, "b64.log": Buffer.from(standIn, "utf8").toString("base64"), "pct.log": encodeURIComponent(standIn) }));
    for (const [args, cwd] of [[["--root", reversible], undefined], [[], reversible]] as const) {
      const rev = sweep([...args], `${standIn}\n`, cwd);
      expect({ ...rev, stderr: rev.stderr.split("\n").filter(Boolean).sort() }).toEqual({
        code: 1, stdout: "", stderr: [`base64: ${join(reversible, "b64.log")}`, `literal: ${join(reversible, "lit.log")}`, `percent_encoded: ${join(reversible, "pct.log")}`],
      });
    }
    // The documented multi-root Digest invocation: MD5 HA1 only in A, SHA-256 HA1 only in B.
    const md5 = (value: string): string => createHash("md5").update(value, "utf8").digest("hex");
    const rootA = await root({ [`a-${md5(`u:r:${standIn}`)}.log`]: md5(`u:r:${standIn}`) });
    const rootB = await root({ [`b-${sha(`u:r:${standIn}`)}.log`]: sha(`u:r:${standIn}`) });
    const digest = sweep(["--username", "u", "--realm", "r", "--root", rootA, "--root", rootB], `${standIn}\n`);
    expect({ ...digest, stderr: digest.stderr.split("\n").filter(Boolean).sort() }).toEqual({
      code: 1, stdout: "", stderr: [`digest_ha1: ${join(rootA, "a-[canary].log")}`, `digest_ha1_sha256: ${join(rootB, "b-[canary].log")}`].sort(),
    });
    // A leading U+FEFF is part of the secret; exactly one final LF is framing, so a secret ending in LF survives.
    for (const secret of ["﻿bom-stand-in", "lf-stand-in\n"]) {
      // The BOM-prefixed secret is also in its file name: redaction keeps the U+FEFF, so it is exactly one marker.
      const name = secret.startsWith("\uFEFF") ? `capture-${secret}.log` : "capture.log";
      const only = await root({ [name]: sha(secret) });
      expect(sweep(["--root", only], `${secret}\n`)).toEqual({ code: 1, stdout: "", stderr: `sha256_literal: ${join(only, name.replace(secret, "[canary]"))}\n` });
    }

    // No --root: the sweep covers the current directory. Only the final LF is framing, so a secret ending in CR keeps it.
    const cwdRoot = realpathSync(await root({ "capture.log": sha("cr-stand-in\r") }));
    expect(sweep([], "cr-stand-in\r\n", cwdRoot)).toEqual({ code: 1, stdout: "", stderr: `sha256_literal: ${join(cwdRoot, "capture.log")}\n` });

    // Usage errors: argv is validated before stdin is read or a root is walked; exit 2, empty stdout, fixed text.
    const usageText = sweep(["--canary", standIn], `${standIn}\n`).stderr;
    expect(usageText.startsWith("usage: ")).toBe(true);
    const refused = [
      ["--canary", standIn, "--root", hitRoot], ["--root", hitRoot, `--canary=${standIn}`], ["--root", "--username", "u"],
      ["--bogus", "--root", hitRoot], ["--root", hitRoot, "extra"], ["--root"], ["--root", hitRoot, "--realm"], ["--root", "--realm"],
      ["--root", ""], ["--root", hitRoot, "--username", "", "--realm", "r"], ["--root", hitRoot, "--username", "u", "--realm", ""],
      // Digest HA1 needs both: one alone would silently skip both HA1 checks.
      ["--root", hitRoot, "--username", "u"], ["--root", hitRoot, "--realm", "r"],
    ];
    for (const args of refused) {
      expect(sweep(args, `${standIn}\n`)).toEqual({ code: 2, stdout: "", stderr: usageText });
      expect(await sweepStdinOpen(args)).toEqual({ code: 2, stdout: "", stderr: usageText });
    }
    for (const stdin of ["", "\n", new Uint8Array([0xff, 0x0a])]) expect(sweep(["--root", hitRoot], stdin)).toEqual({ code: 2, stdout: "", stderr: usageText });

    // A terminal on stdin is refused before reading. script(1) gives the child a pseudo-terminal whose input stays
    // open for 10 s (a backgrounded sleep holds the pipe), so a CLI that reads first only returns after 10 s.
    // The paths travel in the environment, so a quote in the checkout path cannot break the inner command.
    const runner = process.platform === "darwin" ? 'script -q /dev/null bun run "$AAR_CLI" --root "$AAR_ROOT"' : 'script -qec \'exec bun run "$AAR_CLI" --root "$AAR_ROOT"\' /dev/null';
    const started = Date.now();
    const tty = Bun.spawnSync(["sh", "-c", `{ sleep 10 & } | ${runner}`], { stdin: "ignore", timeout: 30000, env: { ...process.env, AAR_CLI: cli, AAR_ROOT: hitRoot } });
    const ttyOut = checked(tty.exitCode, tty.stdout.toString(), tty.stderr.toString());
    expect(ttyOut.code).toBe(2);
    expect(Date.now() - started).toBeLessThan(6000);
    expect(ttyOut.stdout).toContain("usage: ");
    expect(ttyOut.stdout).not.toContain("sha256_literal");

    // A reported path that contains the canary is redacted, for a hit and for a filesystem error.
    // Every occurrence is redacted: the stand-in is in a parent directory name and in the leaf name.
    const named = await mkdtemp(join(parent, "r-"));
    // Base64, percent-encoded, MD5 and SHA-256 forms of the stand-in in a path are redacted too.
    const forms = [Buffer.from(standIn, "utf8").toString("base64"), encodeURIComponent(standIn), md5(standIn), sha(standIn)].join("-");
    await mkdir(join(named, `dir-${standIn}`, `enc-${forms}`), { recursive: true });
    await writeFile(join(named, `dir-${standIn}`, `enc-${forms}`, `capture-${standIn}.log`), sha(standIn));
    expect(sweep(["--root", named], `${standIn}\n`)).toEqual({ code: 1, stdout: "", stderr: `sha256_literal: ${join(named, "dir-[canary]", "enc-[canary]-[canary]-[canary]-[canary]", "capture-[canary].log")}\n` });
    // A filesystem error (a child path beneath a regular file: ENOTDIR) ends the sweep incomplete, both occurrences redacted.
    const plain = await root({ [`file-${standIn}`]: "not a directory" });
    const notDir = sweep(["--root", join(plain, `file-${standIn}`, `child-${standIn}-${forms}`)], `${standIn}\n`);
    expect(notDir.code).toBe(3);
    expect(notDir.stdout).toBe("");
    expect(notDir.stderr.startsWith("sweep incomplete: ENOTDIR")).toBe(true);
    expect(notDir.stderr).toContain(join(plain, "file-[canary]", "child-[canary]-[canary]-[canary]-[canary]-[canary]"));
    // A marker is never rescanned: with a stand-in that occurs inside "[canary]" ("can") and its Base64 ("Y2Fu") beside it,
    // each component becomes exactly one marker. Only the tail is compared: the temporary directory's name may hold "can".
    const tiny = await root({ file: "not a directory" });
    const rescan = sweep(["--root", join(tiny, "file", "p-can-Y2Fu")], "can\n");
    expect({ code: rescan.code, stdout: rescan.stdout, tail: rescan.stderr.endsWith("/file/p-[canary]-[canary]'\n") })
      .toEqual({ code: 3, stdout: "", tail: true });
    expect(rescan.stderr).not.toContain("Y2Fu");
    // Overlapping matches become one marker, adjacent ones stay separate. "s3cc" and its Base64 "czNjYw==" share a "c":
    // replacing the literal and resuming after it would print "[canary]zNjYw==", which gives the secret back.
    const overlap = sweep(["--root", join(tiny, "file", "p-s3cczNjYw==")], "s3cc\n");
    expect({ code: overlap.code, stdout: overlap.stdout, tail: overlap.stderr.endsWith("/file/p-[canary]'\n") })
      .toEqual({ code: 3, stdout: "", tail: true });
    expect(overlap.stderr).not.toContain("NjYw");
    const adjacent = sweep(["--root", join(tiny, "file", "q-canY2Fu")], "can\n");
    expect({ code: adjacent.code, stdout: adjacent.stdout, tail: adjacent.stderr.endsWith("/file/q-[canary][canary]'\n") })
      .toEqual({ code: 3, stdout: "", tail: true });

    // A missing root, or a dangling symlink beside a readable hit file, leaves the sweep incomplete, never clean.
    const missing = join(await mkdtemp(join(parent, "r-")), `gone-${standIn}`);
    const dangling = await root({ "capture.log": sha(standIn) });
    await symlink(join(dangling, "nowhere"), join(dangling, `dangling-${standIn}`));
    for (const [target, shown] of [[missing, "gone-[canary]"], [dangling, "dangling-[canary]"]] as const) {
      const incomplete = sweep(["--root", target], `${standIn}\n`);
      expect(incomplete.code).toBe(3);
      expect(incomplete.stdout).toBe("");
      expect(incomplete.stderr.startsWith("sweep incomplete: ")).toBe(true);
      expect(incomplete.stderr).toContain(shown);
    }
    // Roots are walked as supplied. A trailing "/" that ends the Base64 form ("stand-in?" is "c3RhbmQtaW4/") is printed
    // and redacted with the rest of the form, not dropped by normalization.
    const slash = sweep(["--root", `${join(tiny, "file")}/c3RhbmQtaW4/`], "stand-in?\n");
    expect({ code: slash.code, stdout: slash.stdout, tail: slash.stderr.endsWith("/file/[canary]'\n") }).toEqual({ code: 3, stdout: "", tail: true });
    expect(slash.stderr).not.toContain("c3RhbmQtaW4");
    // ".." is resolved by the filesystem: through a symlink it reaches the hit file, not the clean file a lexical
    // resolve would pick; and a missing component before ".." is incomplete, not a scan of the file after it.
    const dots = await root({ "target.log": "clean" });
    await mkdir(join(dots, "real", "inner"), { recursive: true });
    await writeFile(join(dots, "real", "target.log"), sha(standIn));
    await symlink(join(dots, "real", "inner"), join(dots, "link"));
    expect(sweep(["--root", `${dots}/link/../target.log`], `${standIn}\n`)).toEqual({ code: 1, stdout: "", stderr: `sha256_literal: ${dots}/link/../target.log\n` });
    const gone = sweep(["--root", `${dots}/gone/../target.log`], `${standIn}\n`);
    expect({ code: gone.code, stdout: gone.stdout, start: gone.stderr.startsWith("sweep incomplete: ENOENT") }).toEqual({ code: 3, stdout: "", start: true });
    // A root that is neither a file nor a directory (a FIFO, as from process substitution) is incomplete, never clean,
    // and is not opened, so the sweep does not block on it.
    const fifo = join(dots, "pipe");
    expect(Bun.spawnSync(["mkfifo", fifo]).exitCode).toBe(0);
    const special = sweep(["--root", fifo], `${standIn}\n`);
    expect({ code: special.code, stdout: special.stdout, start: special.stderr.startsWith("sweep incomplete: ") }).toEqual({ code: 3, stdout: "", start: true });

    // Exported callers that omit the new option (both live adapters) keep today's behavior: a missing root is skipped.
    for (const extra of [{}, { strictRoots: false }]) {
      await expect(sweepCanary({ canary: standIn, roots: [hitRoot, missing], ...extra })).resolves.toEqual([{ path: join(hitRoot, "capture.log"), transform: "sha256_literal" }]);
    }
  } finally {
    await rm(parent, { recursive: true, force: true });
  }
}, 120000);
